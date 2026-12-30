/// The protocol side of one connection to a kv4p HT radio: parses what the
/// radio sends, keeps the desired state, applies flow control and encodes voice.
/// It doesn't know about Bluetooth or audio hardware; the app feeds it bytes
/// and gets bytes and events back. Not thread-safe: call from one queue.
public final class RadioSession {

    public enum Event: Equatable {
        case connected(Hello)
        case deviceState(DeviceState)
        /// One decoded block of 16 kHz mono receive audio.
        case rxAudio([Int16])
        /// The radio only accepts paired phones, and this link isn't paired.
        /// Once the phone pairs, the radio sends HELLO again and `connected` follows.
        case pairingRequired
        case radioModuleNotFound
        case firmwareMessage(String)
        /// An AX.25 frame the radio decoded (APRS and other packet traffic).
        case ax25([UInt8])
        /// What the radio says about pairing (see RadioSecurity).
        case security(RadioSecurity.State)
        /// Firmware update progress, 0...100.
        case firmwareProgress(Int)
        /// The radio accepted the new firmware and is restarting into it.
        case firmwareUpdated
        case firmwareUpdateFailed(FirmwareUpdate.Problem)
    }

    /// The firmware version this code was written against (FirmwareUtils.PACKAGED_FIRMWARE_VER).
    public static let expectedFirmwareVersion: UInt16 = 19
    static let resendAfter: Double = 1.0
    static let maxResends = 3

    public private(set) var hello: Hello?
    public private(set) var desired = HostDesiredState()
    public private(set) var lastDeviceState: DeviceState?
    public var bandPlan = BandPlan() { didSet { updateTxAllowed() } }
    /// What the radio last said about pairing; nil until it answers, or if it can't pair.
    public private(set) var security: RadioSecurity.State?
    /// The custom build label the radio reported, or nil (official firmware, or not known yet).
    public private(set) var buildLabel: String?
    /// The radio's latest HELLO, even a redacted one (so pairing knows the firmware).
    public private(set) var lastHello: Hello?

    /// Allow transmitting anywhere in the radio module's range instead of only the
    /// ham bands in `bandPlan` (for MARS/CAP and similar authorizations). Off by default.
    public var extendedTxRange = false { didSet { updateTxAllowed() } }

    /// Whether this session may transmit on `mhz`.
    public func allowsTx(_ mhz: Float) -> Bool {
        if extendedTxRange, let fw = hello?.firmware, fw.maxFreq > fw.minFreq {
            return mhz >= fw.minFreq && mhz <= fw.maxFreq
        }
        return bandPlan.allowsTx(mhz)
    }

    private let send: ([UInt8]) -> Void
    private let onEvent: (Event) -> Void
    private var parser = Kiss.Parser()
    private var encoder = ImaAdpcm.Encoder()
    private var window: Int = 0
    private var pendingDesiredFrame: [UInt8]?
    /// AX.25 frames waiting for flow-control credit (the firmware queues two at most).
    private var pendingPackets: [[UInt8]] = []
    static let maxPendingPackets = 4
    private var lastSentAt: Double = 0
    private var resends = 0

    public init(send: @escaping ([UInt8]) -> Void, onEvent: @escaping (Event) -> Void) {
        self.send = send
        self.onEvent = onEvent
    }

    private func wireFrame(kissCommand: UInt8, payload: [UInt8]) -> [UInt8] {
        Kiss.encodeFrame(kissCommand: kissCommand, payload: payload)
    }

    private func wireVendor(_ command: HostCommand, _ payload: [UInt8]) -> [UInt8] {
        Kiss.encodeVendorFrame(command: command.rawValue, payload: payload)
    }

    public var isReady: Bool { hello != nil }
    public var isPttRequested: Bool { desired.flags.contains(.pttRequested) }
    public var isFreeDv: Bool { desired.flags.contains(.freeDv2400b) }
    public var supportsFreeDv: Bool { hello?.firmware.hasFreeDv2400b ?? false }
    /// Whether the radio's firmware supports pairing (and firmware updates over the link).
    public var supportsPairing: Bool { lastHello?.firmware.hasBlePairing ?? false }

    // MARK: FreeDV digital voice

    private lazy var freeDvVoice = FreeDvVoicePath()
    private var freeDvTxCipher: FreeDvCipherBox?
    private var freeDvRxCipher: FreeDvCipherBox?

    #if canImport(CryptoKit)
    /// Group keys for on-air encryption, or nil for plain FreeDV (only set while it's turned on).
    public var airKeys: AirKeys? {
        didSet {
            freeDvTxCipher = airKeys.map { FreeDvCipherBox(FreeDvCipher(keys: $0)) }
            freeDvRxCipher = airKeys.map { FreeDvCipherBox(FreeDvCipher(keys: $0)) }
        }
    }
    #endif

    /// Switches the radio between analog FM and FreeDV 2400B digital voice.
    public func setFreeDv(_ on: Bool, now: Double) {
        guard !on || supportsFreeDv else { return }
        freeDvVoice?.reset()
        change(now: now) {
            if on { $0.flags.insert(.freeDv2400b) } else { $0.flags.remove(.freeDv2400b) }
        }
    }
    public var isTxAllowed: Bool { desired.flags.contains(.txAllowed) }

    /// Call when the Bluetooth link drops or is replaced.
    public func reset() {
        parser.reset()
        encoder.reset()
        hello = nil
        lastHello = nil
        lastDeviceState = nil
        security = nil
        buildLabel = nil
        if let update = firmwareUpdate, update.isActive { update.disconnected() }
        firmwareUpdate = nil
        window = 0
        pendingDesiredFrame = nil
        pendingPackets.removeAll()
        resends = 0
    }

    // MARK: Incoming

    public func receive<C: Sequence>(_ bytes: C, now: Double) where C.Element == UInt8 {
        for frame in parser.feed(bytes) {
            switch frame {
            case .data(let ax25):
                if isReady { onEvent(.ax25(ax25)) }
            case .vendor(let command, let payload):
                guard let cmd = DeviceCommand(rawValue: command) else { continue }
                handle(cmd, payload, now: now)
            }
        }
    }

    private func handle(_ cmd: DeviceCommand, _ payload: [UInt8], now: Double) {
        switch cmd {
        case .hello:
            guard let hello = Hello(payload) else { return }
            handleHello(hello, now: now)
        case .security:
            guard let reply = RadioSecurity.Reply(payload) else { return }
            security = reply.state
            if let label = reply.buildLabel { buildLabel = label }
            onEvent(.security(reply.state))
        case .ota:
            firmwareUpdate?.handleReply(payload, now: now)
        case .windowUpdate:
            guard let size = WindowUpdate.size(payload) else { return }
            window += Int(size)
            flushPendingDesired()
            flushPendingPackets()
        case .deviceState:
            guard let state = DeviceState(payload[...]) else { return }
            handleDeviceState(state)
        case .rxAudio:
            guard isReady else { return }
            let pcm = ImaAdpcm.decodeBlock(payload, maxSamples: Audio.frameSamples)
            if !pcm.isEmpty { onEvent(.rxAudio(pcm)) }
        case .debugInfo, .debugError, .debugWarn, .debugDebug, .debugTrace:
            onEvent(.firmwareMessage(String(decoding: payload, as: UTF8.self)))
        case .rxDigital:
            guard isReady, isFreeDv, payload.count == Codec2Voice.frameBytes, let voice = freeDvVoice else { return }
            var frame = payload
            if let cipher = freeDvRxCipher {
                guard let plain = cipher.decrypt(payload, now: now) else { return } // lead-in: mute
                frame = plain
            }
            onEvent(.rxAudio(voice.decode16k(frame)))
        }
    }

    private func handleHello(_ hello: Hello, now: Double) {
        lastHello = hello
        if hello.requiresPairing {
            // Nothing else gets through until this phone pairs; the radio then sends HELLO again.
            self.hello = nil
            window = Int(hello.firmware.windowSize)
            onEvent(.pairingRequired)
            return
        }
        if hello.firmware.moduleStatus == .notFound {
            onEvent(.radioModuleNotFound)
            return
        }
        self.hello = hello
        lastDeviceState = hello.deviceState
        window = Int(hello.firmware.windowSize)
        pendingDesiredFrame = nil
        encoder.reset()
        var state = HostDesiredState(seededFrom: hello.deviceState)
        state.flags.formUnion([.rxAudioOpen, .enableStatusReports])
        desired = state
        onEvent(.connected(hello))
        updateTxAllowed(forceSend: true, now: now)
        if hello.firmware.hasBlePairing { requestSecurityStatus() }
    }

    private func handleDeviceState(_ state: DeviceState) {
        lastDeviceState = state
        if state.appliedSequence > desired.sequence {
            // Another host (or the radio itself) moved ahead; adopt its settings
            // but keep this connection's own session flags and PTT request.
            var adopted = HostDesiredState(seededFrom: state)
            let keep = desired.flags.intersection(StateFlags.session.union(.pttRequested))
            adopted.flags = adopted.flags.subtracting(StateFlags.session).union(keep)
            desired = adopted
        }
        if state.appliedSequence >= desired.sequence { resends = 0 }
        onEvent(.deviceState(state))
    }

    // MARK: Pairing settings (see RadioSecurity)

    /// Asks the radio for its pairing status (answered with `.security`).
    public func requestSecurityStatus() {
        sendSecurity(RadioSecurity.get)
    }

    /// Only a paired phone (or USB) may change these; the radio answers either way.
    public func setRequirePairing(_ on: Bool) {
        sendSecurity(RadioSecurity.setRequire(on))
    }

    /// Makes the radio forget every paired phone, this one included.
    public func forgetAllPairedPhones() {
        sendSecurity(RadioSecurity.forgetAll)
    }

    /// Lets another phone pair for 2 minutes; the radio blinks a new passkey.
    public func openPairingWindow() {
        sendSecurity(RadioSecurity.openWindow)
    }

    private func sendSecurity(_ payload: [UInt8]) {
        guard supportsPairing else { return }
        let frame = wireVendor(.security, payload)
        window -= frame.count
        send(frame)
    }

    // MARK: Firmware update (only from a paired phone)

    private var firmwareUpdate: FirmwareUpdate?
    public var isUpdatingFirmware: Bool { firmwareUpdate?.isActive ?? false }
    /// Whether the radio will accept a firmware update from this link.
    public var canUpdateFirmware: Bool { supportsPairing && (security?.trusted ?? false) }

    /// Sends a firmware image (an ESP32 app .bin) to the radio. The radio checks it
    /// and its SHA-256, restarts into it, and rolls back if it fails to start.
    public func startFirmwareUpdate(_ image: [UInt8], now: Double) {
        guard canUpdateFirmware else {
            onEvent(.firmwareUpdateFailed(.notAuthorized))
            return
        }
        let update = FirmwareUpdate(
            send: { [weak self] payload in
                guard let self else { return }
                let frame = self.wireVendor(.ota, payload)
                self.window -= frame.count
                self.send(frame)
            },
            onProgress: { [weak self] in self?.onEvent(.firmwareProgress($0)) },
            onFinished: { [weak self] in self?.onEvent(.firmwareUpdated) },
            onFailed: { [weak self] in self?.onEvent(.firmwareUpdateFailed($0)) })
        firmwareUpdate = update
        update.start(image, now: now)
    }

    public func cancelFirmwareUpdate() {
        firmwareUpdate?.abort()
        firmwareUpdate = nil
    }

    /// Call about once a second; resends the desired state if the radio hasn't applied it.
    public func tick(now: Double) {
        firmwareUpdate?.tick(now: now)
        guard isReady, let device = lastDeviceState,
              device.appliedSequence < desired.sequence,
              now - lastSentAt >= RadioSession.resendAfter,
              resends < RadioSession.maxResends else { return }
        resends += 1
        transmitDesired(now: now)
    }

    // MARK: Controls

    /// Tunes the radio. Pass `txMHz` for a repeater split; nil means simplex.
    public func tune(rxMHz: Float, txMHz: Float? = nil, now: Double) {
        change(now: now) {
            $0.freqRx = rxMHz
            $0.freqTx = txMHz ?? rxMHz
            $0.memoryId = -1
            $0.flags.insert(.radioConfigValid)
        }
    }

    /// Tunes to a saved channel in one update: frequencies, offset and tones,
    /// plus an optional squelch override (used while scanning).
    public func tune(memory: ChannelMemory, squelch: UInt8? = nil, now: Double) {
        change(now: now) {
            $0.freqRx = Float(memory.frequency)
            $0.freqTx = Float(memory.txFrequency)
            $0.ctcssTx = memory.txTone
            $0.ctcssRx = memory.rxTone
            $0.memoryId = memory.id
            if let squelch { $0.squelch = min(squelch, 8) }
            $0.flags.insert(.radioConfigValid)
        }
    }

    /// The radio's tunable range in MHz, from its HELLO.
    public var tunableRange: ClosedRange<Double> {
        guard let fw = hello?.firmware, fw.maxFreq > fw.minFreq else { return 0...0 }
        return Double(fw.minFreq)...Double(fw.maxFreq)
    }

    public func setTones(tx: UInt8, rx: UInt8, now: Double) {
        change(now: now) { $0.ctcssTx = tx; $0.ctcssRx = rx; $0.flags.insert(.radioConfigValid) }
    }

    public func setSquelch(_ level: UInt8, now: Double) {
        change(now: now) { $0.squelch = min(level, 8); $0.flags.insert(.radioConfigValid) }
    }

    public func setBandwidth(_ bw: Bandwidth, now: Double) {
        change(now: now) { $0.bandwidth = bw; $0.flags.insert(.radioConfigValid) }
    }

    public func setHighPower(_ high: Bool, now: Double) {
        change(now: now) {
            if high { $0.flags.insert(.highPower) } else { $0.flags.remove(.highPower) }
        }
    }

    /// Requests transmit. Returns false (and does nothing) outside the band plan.
    @discardableResult
    public func pttDown(now: Double) -> Bool {
        guard isReady, isTxAllowed else { return false }
        encoder.reset()
        change(now: now) { $0.flags.insert(.pttRequested) }
        return true
    }

    public func pttUp(now: Double) {
        change(now: now) { $0.flags.remove(.pttRequested) }
    }

    /// Sends one 249-sample block of 16 kHz mono microphone audio while PTT is requested.
    /// Blocks are dropped when the radio's flow-control window is full, like on Android.
    public func sendTxAudio(_ block: ArraySlice<Int16>, now: Double = 0) {
        guard isReady, isPttRequested, block.count == Audio.frameSamples else { return }
        if isFreeDv {
            sendFreeDv(block, now: now)
            return
        }
        let adpcm = encoder.encodeBlock(block)
        let frame = wireVendor(.txAudio, adpcm)
        guard pendingDesiredFrame == nil, window >= frame.count else { return }
        window -= frame.count
        send(frame)
    }

    private func sendFreeDv(_ block: ArraySlice<Int16>, now: Double) {
        guard let voice = freeDvVoice else { return }
        for frame in voice.encode16k(block) {
            var out = frame
            if let cipher = freeDvTxCipher {
                if let lead = cipher.lead(now: now) { sendDigital(lead) }
                out = cipher.encrypt(frame)
            }
            sendDigital(out)
        }
    }

    private func sendDigital(_ frame: [UInt8]) {
        let wire = wireVendor(.txDigital, frame)
        guard pendingDesiredFrame == nil, window >= wire.count else { return } // drop, like audio
        window -= wire.count
        send(wire)
    }

    // MARK: Packets

    /// Queues an AX.25 frame (no FCS) for transmission. With `frequency`, the
    /// radio switches to it just for this packet, then returns to the channel.
    /// Returns false if not connected, the frequency isn't allowed, or the queue is full.
    @discardableResult
    public func sendAx25(_ frame: [UInt8], frequency: Float? = nil) -> Bool {
        guard isReady, frame.count <= Kv4pLimits.ax25MaxLength,
              pendingPackets.count < RadioSession.maxPendingPackets else { return false }
        let wire: [UInt8]
        if let frequency {
            guard allowsTx(frequency) else { return false }
            var w = ByteWriter()
            w.float(frequency)
            w.uint8(desired.bandwidth.rawValue)
            w.uint8(0) // no CTCSS on the APRS channel
            wire = wireVendor(.txAx25, w.bytes + frame)
        } else {
            guard isTxAllowed else { return false }
            wire = wireFrame(kissCommand: Kiss.cmdData, payload: frame)
        }
        pendingPackets.append(wire)
        flushPendingPackets()
        return true
    }

    private func flushPendingPackets() {
        while pendingDesiredFrame == nil, let next = pendingPackets.first, window >= next.count {
            pendingPackets.removeFirst()
            window -= next.count
            send(next)
        }
    }

    // MARK: Desired state

    private func change(now: Double, _ mutate: (inout HostDesiredState) -> Void) {
        var next = desired
        mutate(&next)
        guard next != desired else { return }
        desired = next
        updateTxAllowed(forceSend: true, now: now)
    }

    private func updateTxAllowed(forceSend: Bool = false, now: Double = 0) {
        let allowed = desired.flags.contains(.radioConfigValid) && allowsTx(desired.freqTx)
        if allowed != desired.flags.contains(.txAllowed) {
            if allowed { desired.flags.insert(.txAllowed) } else {
                desired.flags.remove(.txAllowed)
                desired.flags.remove(.pttRequested)
            }
            transmitDesired(now: now)
        } else if forceSend {
            transmitDesired(now: now)
        }
    }

    private func transmitDesired(now: Double) {
        guard isReady else { return }
        desired.sequence &+= 1
        lastSentAt = now
        let frame = wireVendor(.desiredState, desired.encode())
        // Only the newest desired state matters; it waits for window credit if needed.
        pendingDesiredFrame = frame
        flushPendingDesired()
    }

    private func flushPendingDesired() {
        guard let frame = pendingDesiredFrame, window >= frame.count else { return }
        pendingDesiredFrame = nil
        window -= frame.count
        send(frame)
        flushPendingPackets()
    }
}

/// Keeps RadioSession compiling where CryptoKit isn't available (Linux tests).
final class FreeDvCipherBox {
    #if canImport(CryptoKit)
    let cipher: FreeDvCipher
    init(_ cipher: FreeDvCipher) { self.cipher = cipher }
    func lead(now: Double) -> [UInt8]? { cipher.leadFrameIfNewTransmission(now: now) }
    func encrypt(_ f: [UInt8]) -> [UInt8] { cipher.encrypt(f) }
    func decrypt(_ f: [UInt8], now: Double) -> [UInt8]? { cipher.decrypt(f, now: now) }
    #else
    func lead(now: Double) -> [UInt8]? { nil }
    func encrypt(_ f: [UInt8]) -> [UInt8] { f }
    func decrypt(_ f: [UInt8], now: Double) -> [UInt8]? { f }
    #endif
}
