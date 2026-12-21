#if canImport(CryptoKit)
import CryptoKit
#endif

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
        /// The radio wants an encrypted link; the iPhone app can't do that yet.
        case linkEncryptionRequired
        case radioModuleNotFound
        case firmwareMessage(String)
        /// An AX.25 frame the radio decoded (APRS and other packet traffic).
        case ax25([UInt8])
        /// The link to the radio is now encrypted (true) or plaintext (false).
        case linkEncrypted(Bool)
        /// This phone's link key for the radio was refused, or the radio didn't answer.
        case linkKeyRejected(radioName: String)
        /// The radio requires an encrypted link but this phone has no key for it.
        case linkKeyMissing(radioName: String)
        /// Bluetooth pairing progress.
        case pairing(PairingEvent)
        /// The radio's answer to a key change: whether it has a key and requires encryption.
        case linkKeyStatus(ok: Bool, keySet: Bool, requireBluetooth: Bool)
        /// Firmware update progress, 0...100.
        case firmwareProgress(Int)
        /// The radio accepted the new firmware and is restarting into it.
        case firmwareUpdated
        case firmwareUpdateFailed(FirmwareUpdate.Problem)
    }

    public enum PairingEvent: Equatable {
        case started
        /// Ask the user whether the radio's LED shows these colours (0...5, see LinkPairing.colourNames).
        case showColours([UInt8], needsButton: Bool)
        /// The colours matched but the radio wants its button pressed first.
        case needsButton([UInt8])
        /// Save this key for the radio; the session goes straight on to encrypt the link.
        case paired(radioName: String, linkKey: [UInt8])
        case failed(PairingProblem)
    }

    public enum PairingProblem: Equatable {
        case windowClosed, unsupported, rejected, timeout, busy, storage
    }

    /// The firmware version this code was written against (FirmwareUtils.PACKAGED_FIRMWARE_VER).
    public static let expectedFirmwareVersion: UInt16 = 19
    static let resendAfter: Double = 1.0
    static let maxResends = 3

    public private(set) var hello: Hello?
    public private(set) var desired = HostDesiredState()
    public private(set) var lastDeviceState: DeviceState?
    public var bandPlan = BandPlan() { didSet { updateTxAllowed() } }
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

    // MARK: Link encryption state

    /// Returns this phone's 32-byte link key for a radio name, if it has one.
    public var linkKeyFor: ((String) -> [UInt8]?)?
    public private(set) var isLinkEncrypted = false
    static let handshakeTimeout: Double = 3
    #if canImport(CryptoKit)
    private var linkCipher: LinkCipher?
    #endif
    private var handshake: (hello: Hello, key: [UInt8], nonce: [UInt8], startedAt: Double)?
    /// The radio's latest HELLO, even one that couldn't be used yet (for pairing).
    private var linkHello: Hello?
    #if canImport(CryptoKit)
    private enum PairStage { case committed, revealed, showing, confirming }
    private var pairing: (priv: P256.KeyAgreement.PrivateKey, pub: [UInt8], stage: PairStage,
                          devicePub: [UInt8], keys: LinkPairing.Keys?, deadline: Double)?
    #endif
    static let pairReplyTimeout: Double = 5
    static let pairConfirmTimeout: Double = 85
    public var isPairing: Bool {
        #if canImport(CryptoKit)
        return pairing != nil
        #else
        return false
        #endif
    }

    /// Builds a wire frame, sealing it when the link is encrypted.
    private func wireFrame(kissCommand: UInt8, payload: [UInt8]) -> [UInt8] {
        #if canImport(CryptoKit)
        if let cipher = linkCipher {
            let sealed = cipher.seal([kissCommand] + payload)
            return Kiss.encodeVendorFrame(command: HostCommand.encrypted.rawValue, payload: sealed)
        }
        #endif
        return Kiss.encodeFrame(kissCommand: kissCommand, payload: payload)
    }

    private func wireVendor(_ command: HostCommand, _ payload: [UInt8]) -> [UInt8] {
        let inner = Kiss.vendorInner(command: command.rawValue, payload: payload)
        return wireFrame(kissCommand: inner[0], payload: Array(inner.dropFirst()))
    }

    public var isReady: Bool { hello != nil }
    public var isPttRequested: Bool { desired.flags.contains(.pttRequested) }
    public var isFreeDv: Bool { desired.flags.contains(.freeDv2400b) }
    public var supportsFreeDv: Bool { hello?.firmware.hasFreeDv2400b ?? false }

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
        lastDeviceState = nil
        handshake = nil
        linkHello = nil
        if let update = firmwareUpdate, update.isActive { update.disconnected() }
        firmwareUpdate = nil
        #if canImport(CryptoKit)
        pairing = nil
        #endif
        setCipher(nil)
        window = 0
        pendingDesiredFrame = nil
        pendingPackets.removeAll()
        resends = 0
    }

    // MARK: Incoming

    public func receive<C: Sequence>(_ bytes: C, now: Double) where C.Element == UInt8 {
        for frame in parser.feed(bytes) {
            dispatch(frame, now: now, encrypted: false)
        }
    }

    private func dispatch(_ frame: Kiss.Frame, now: Double, encrypted: Bool) {
        // Once encrypted, only sealed frames count, except a plaintext HELLO
        // (the radio restarted and the link must be re-keyed).
        if isLinkEncrypted && !encrypted {
            guard case let .vendor(cmd, _) = frame,
                  cmd == DeviceCommand.hello.rawValue || cmd == DeviceCommand.encrypted.rawValue else { return }
        }
        switch frame {
        case .data(let ax25):
            if isReady { onEvent(.ax25(ax25)) }
        case .vendor(let command, let payload):
            guard let cmd = DeviceCommand(rawValue: command) else { return }
            handle(cmd, payload, now: now, encrypted: encrypted)
        }
    }

    private func handle(_ cmd: DeviceCommand, _ payload: [UInt8], now: Double, encrypted: Bool = false) {
        switch cmd {
        case .hello:
            guard let hello = Hello(payload) else { return }
            linkHello = hello
            if isLinkEncrypted && !encrypted {
                setCipher(nil) // radio restarted
            }
            if !encrypted, beginHandshakeIfPossible(hello, now: now) { return }
            handleHello(hello, now: now)
        case .encrypted:
            #if canImport(CryptoKit)
            guard !encrypted, let cipher = linkCipher, let inner = cipher.open(payload),
                  let frame = Kiss.Parser.decode(inner) else { return }
            if case .vendor(let c, _) = frame, c == DeviceCommand.encrypted.rawValue { return }
            dispatch(frame, now: now, encrypted: true)
            #endif
        case .linkHello:
            handleLinkHelloReply(payload, now: now)
        case .linkKeyStatus:
            guard payload.count == 3 else { return }
            onEvent(.linkKeyStatus(ok: payload[0] == 0, keySet: payload[1] != 0, requireBluetooth: payload[2] & 1 != 0))
        case .pair:
            handlePairReply(payload, now: now)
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
        if hello.requiresLinkEncryption {
            onEvent(.linkEncryptionRequired)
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

    // MARK: Link handshake

    /// Starts a handshake if the radio has a key and this phone knows it.
    /// Returns true when connection setup must wait for the handshake.
    private func beginHandshakeIfPossible(_ hello: Hello, now: Double) -> Bool {
        #if canImport(CryptoKit)
        guard hello.firmware.hasLinkCrypto, hello.firmware.linkKeySet else { return false }
        guard let key = linkKeyFor?(hello.name), key.count == LinkCrypto.keyLength else {
            if hello.requiresLinkEncryption { onEvent(.linkKeyMissing(radioName: hello.name)) }
            return hello.requiresLinkEncryption
        }
        startHandshake(hello, key: key, now: now)
        return true
        #else
        return false
        #endif
    }

    #if canImport(CryptoKit)
    private func startHandshake(_ hello: Hello, key: [UInt8], now: Double) {
        setCipher(nil)
        window = Int(hello.firmware.windowSize)
        pendingDesiredFrame = nil
        pendingPackets.removeAll()
        let nonce = LinkCrypto.randomBytes(LinkCrypto.nonceLength)
        handshake = (hello, key, nonce, now)
        // The handshake itself is always plaintext.
        let frame = Kiss.encodeVendorFrame(command: HostCommand.linkHello.rawValue, payload: nonce)
        window -= frame.count
        send(frame)
    }
    #endif

    // MARK: Bluetooth pairing

    /// Starts pairing with the connected radio, which must be in its pairing window
    /// (2 minutes after power-on, or after holding its button 5 s with no phone connected).
    public func startPairing(now: Double) {
        #if canImport(CryptoKit)
        guard let hello = linkHello, hello.firmware.hasLinkCrypto else {
            onEvent(.pairing(.failed(.unsupported)))
            return
        }
        handshake = nil
        if !isReady { window = Int(hello.firmware.windowSize) }
        if pairing != nil { sendPair([LinkPairing.Op.cancel.rawValue]) }
        let priv = P256.KeyAgreement.PrivateKey()
        let pub = Array(priv.publicKey.x963Representation)
        pairing = (priv, pub, .committed, [], nil, now + RadioSession.pairReplyTimeout)
        sendPair([LinkPairing.Op.commit.rawValue] + LinkPairing.commit(hostPub: pub))
        onEvent(.pairing(.started))
        #else
        onEvent(.pairing(.failed(.unsupported)))
        #endif
    }

    /// The user says the radio's LED shows the same colours.
    public func confirmPairing(now: Double) {
        #if canImport(CryptoKit)
        guard var p = pairing, let keys = p.keys else { return }
        p.stage = .confirming
        p.deadline = now + RadioSession.pairReplyTimeout + 1
        pairing = p
        sendPair([LinkPairing.Op.confirm.rawValue] + LinkPairing.hostConfirm(keys))
        #endif
    }

    /// The user says the colours differ, or closed the pairing screen.
    public func cancelPairing() {
        #if canImport(CryptoKit)
        guard pairing != nil else { return }
        pairing = nil
        sendPair([LinkPairing.Op.cancel.rawValue])
        #endif
    }

    private func sendPair(_ payload: [UInt8]) {
        // Pairing goes out even before the radio is "ready" (it may refuse plaintext otherwise).
        let frame = wireVendor(.pair, payload)
        window -= frame.count
        send(frame)
    }

    private func handlePairReply(_ payload: [UInt8], now: Double) {
        #if canImport(CryptoKit)
        guard var p = pairing, payload.count >= 2, let reply = LinkPairing.Reply(rawValue: payload[0]) else { return }
        let status = LinkPairing.Status(rawValue: payload[1]) ?? .badRequest
        func fail(_ problem: PairingProblem) {
            pairing = nil
            onEvent(.pairing(.failed(problem)))
        }
        func problem(_ s: LinkPairing.Status) -> PairingProblem {
            switch s {
            case .windowClosed: return .windowClosed
            case .busy: return .busy
            case .timeout: return .timeout
            case .storageError: return .storage
            default: return .rejected
            }
        }
        switch (reply, p.stage) {
        case (.key, .committed):
            guard status == .ok, payload.count == 2 + LinkPairing.pubLength else { return fail(problem(status)) }
            p.devicePub = Array(payload[2...])
            p.stage = .revealed
            p.deadline = now + RadioSession.pairReplyTimeout
            pairing = p
            sendPair([LinkPairing.Op.reveal.rawValue] + p.pub)
        case (.showing, .revealed):
            guard status == .ok, payload.count == 3,
                  let shared = LinkPairing.sharedSecret(p.priv, peerPub: p.devicePub) else {
                return fail(problem(status == .ok ? .badRequest : status))
            }
            let keys = LinkPairing.deriveKeys(shared: shared, hostPub: p.pub, devicePub: p.devicePub)
            p.keys = keys
            p.stage = .showing
            p.deadline = now + RadioSession.pairConfirmTimeout
            pairing = p
            onEvent(.pairing(.showColours(LinkPairing.colours(keys), needsButton: payload[2] != 0)))
        case (.result, .confirming), (.result, .showing):
            guard let keys = p.keys else { return }
            if status == .buttonRequired {
                p.stage = .showing
                p.deadline = now + RadioSession.pairConfirmTimeout
                pairing = p
                onEvent(.pairing(.needsButton(LinkPairing.colours(keys))))
                return
            }
            guard status == .ok, p.stage == .confirming, let hello = linkHello else { return fail(problem(status)) }
            pairing = nil
            onEvent(.pairing(.paired(radioName: hello.name, linkKey: keys.linkKey)))
            startHandshake(hello, key: keys.linkKey, now: now)
        default:
            break
        }
        #endif
    }

    // MARK: Firmware update (only over an encrypted link)

    private var firmwareUpdate: FirmwareUpdate?
    public var isUpdatingFirmware: Bool { firmwareUpdate?.isActive ?? false }

    /// Sends a firmware image (an ESP32 app .bin) to the radio. The radio checks it
    /// and its SHA-256, restarts into it, and rolls back if it fails to start.
    public func startFirmwareUpdate(_ image: [UInt8], now: Double) {
        guard isLinkEncrypted else {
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

    // MARK: Key management (only over an encrypted link)

    /// Requires (or stops requiring) encryption for Bluetooth connections to this radio.
    @discardableResult
    public func setRequireEncryption(_ on: Bool) -> Bool {
        guard isLinkEncrypted else { return false }
        let frame = wireVendor(.setLinkKey, [2, on ? 1 : 0])
        window -= frame.count
        send(frame)
        return true
    }

    /// Removes the radio's link key, turning link encryption off for every phone.
    @discardableResult
    public func clearRadioLinkKey() -> Bool {
        guard isLinkEncrypted else { return false }
        let frame = wireVendor(.setLinkKey, [0, 0])
        window -= frame.count
        send(frame)
        return true
    }

    private func handleLinkHelloReply(_ payload: [UInt8], now: Double) {
        #if canImport(CryptoKit)
        guard let h = handshake, payload.count == 1 + LinkCrypto.nonceLength + LinkCrypto.confirmLength else { return }
        handshake = nil
        switch LinkCrypto.Status(rawValue: payload[0]) {
        case .noKey:
            if h.hello.requiresLinkEncryption {
                onEvent(.linkKeyRejected(radioName: h.hello.name))
            } else {
                handleHello(h.hello, now: now)
            }
        case .ok:
            let deviceNonce = Array(payload[1...16])
            let confirm = Array(payload[17...32])
            if let keys = LinkCrypto.deriveSessionKeys(linkKey: h.key, hostNonce: h.nonce, deviceNonce: deviceNonce),
               LinkCrypto.equal(confirm, keys.confirm) {
                setCipher(LinkCipher(txKey: keys.hostToDevice, rxKey: keys.deviceToHost))
                // The radio now re-sends HELLO encrypted; setup continues from there.
            } else {
                onEvent(.linkKeyRejected(radioName: h.hello.name))
            }
        default:
            onEvent(.linkKeyRejected(radioName: h.hello.name))
        }
        #endif
    }

    #if canImport(CryptoKit)
    private func setCipher(_ cipher: LinkCipher?) {
        linkCipher = cipher
        let now = cipher != nil
        if now != isLinkEncrypted {
            isLinkEncrypted = now
            onEvent(.linkEncrypted(now))
        }
    }
    #else
    private func setCipher(_ cipher: Any?) {}
    #endif

    /// Call about once a second; resends the desired state if the radio hasn't applied it.
    public func tick(now: Double) {
        if let h = handshake, now - h.startedAt > RadioSession.handshakeTimeout {
            handshake = nil
            onEvent(.linkKeyRejected(radioName: h.hello.name))
        }
        firmwareUpdate?.tick(now: now)
        #if canImport(CryptoKit)
        if let p = pairing, now > p.deadline {
            pairing = nil
            sendPair([LinkPairing.Op.cancel.rawValue])
            onEvent(.pairing(.failed(p.stage == .committed ? .unsupported : .timeout)))
        }
        #endif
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
