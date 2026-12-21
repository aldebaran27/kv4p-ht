import Foundation
import KV4PKit
import Combine

/// Ties Bluetooth, the protocol session, audio and the headset button together
/// and publishes what the screens show.
@MainActor
final class RadioController: ObservableObject {

    enum Link: Equatable {
        case disconnected
        case scanning
        case connecting(String)
        case connected(String)
        case problem(String)
    }

    // Connection
    @Published private(set) var link: Link = .disconnected
    @Published private(set) var nearbyRadios: [BLETransport.Discovered] = []
    @Published private(set) var bandLabel = ""
    @Published private(set) var firmwareWarning: String?

    // Radio state as the radio reports it
    @Published private(set) var rxMHz: Float = 0
    @Published private(set) var txMHz: Float = 0
    @Published private(set) var isTransmitting = false
    @Published private(set) var isSquelched = true
    @Published private(set) var sMeter = 0
    @Published private(set) var txAllowed = false

    // Controls (sent to the radio on change)
    @Published var rxTone: UInt8 = 0 { didSet { if rxTone != oldValue { sendTones() } } }
    @Published var txTone: UInt8 = 0 { didSet { if txTone != oldValue { sendTones() } } }
    @Published var squelch: UInt8 = 1 { didSet { if squelch != oldValue { session.setSquelch(squelch, now: now) } } }
    @Published var wideBandwidth = true { didSet { if wideBandwidth != oldValue { session.setBandwidth(wideBandwidth ? .wide : .narrow, now: now) } } }
    @Published var freeDv = false {
        didSet { if freeDv != oldValue && !applyingRadioState { session.setFreeDv(freeDv, now: now) } }
    }
    @Published private(set) var supportsFreeDv = false
    private var cancellables = Set<AnyCancellable>()
    @Published var highPower = true { didSet { if highPower != oldValue { session.setHighPower(highPower, now: now) } } }

    // App settings
    @Published var stickyPtt = UserDefaults.standard.bool(forKey: "stickyPtt") {
        didSet { UserDefaults.standard.set(stickyPtt, forKey: "stickyPtt") }
    }
    @Published var headsetButtonPtt = UserDefaults.standard.bool(forKey: "headsetButtonPtt") {
        didSet {
            UserDefaults.standard.set(headsetButtonPtt, forKey: "headsetButtonPtt")
            headsetButton.setEnabled(headsetButtonPtt)
        }
    }
    /// Transmit anywhere the module can tune, not just the ham bands (MARS/CAP). Off by default.
    @Published var extendedTxRange = UserDefaults.standard.bool(forKey: "extendedTxRange") {
        didSet {
            UserDefaults.standard.set(extendedTxRange, forKey: "extendedTxRange")
            session.extendedTxRange = extendedTxRange
            txAllowed = session.isTxAllowed
        }
    }
    @Published var useHeadsetMic = (UserDefaults.standard.object(forKey: "useHeadsetMic") as? Bool) ?? true {
        didSet {
            UserDefaults.standard.set(useHeadsetMic, forKey: "useHeadsetMic")
            if isConnected { audio.start(useHeadsetMic: useHeadsetMic) }
        }
    }

    // Memories and scanning
    @Published private(set) var activeMemoryId: Int32?
    @Published private(set) var isMemoryScanning = false
    private var scanList: [ChannelMemory] = []
    private var scanBaseSquelch: UInt8?
    private var scanAdvance: Task<Void, Never>?

    @Published private(set) var audioRoute = ""
    /// True while this app has asked the radio to transmit.
    @Published private(set) var pttActive = false
    @Published var notice: String?

    static let runawayTxSeconds: TimeInterval = 180

    private let ble = BLETransport()
    private let audio = AudioEngine()
    private lazy var headsetButton = HeadsetButton { [weak self] in self?.toggleHeadsetPtt() }
    private lazy var session = RadioSession(
        send: { [weak self] bytes in self?.ble.write(bytes) },
        onEvent: { [weak self] event in self?.handle(event) })
    private var ticker: Timer?
    private var runawayTimer: Timer?
    private var applyingRadioState = false
    private let clock = Date()
    private var now: Double { Date().timeIntervalSince(clock) }

    var isConnected: Bool { if case .connected = link { return true } else { return false } }

    private let aprs: AprsStore
    private let keys: KeyStore
    /// The radio's name from its HELLO (also set when the link can't be opened).
    @Published private(set) var radioName: String?
    @Published private(set) var linkEncrypted = false

    /// What the pairing sheet shows; nil = no sheet.
    enum PairingScreen: Equatable {
        /// Instructions; `reason` explains why pairing is needed (nil when the user chose to pair).
        case offer(reason: String?)
        case working
        case colours([UInt8], needsButton: Bool, buttonReminder: Bool)
        case done
        case failed(String)
    }
    @Published var pairingScreen: PairingScreen?
    /// True while a radio that can't be used without pairing is waiting for the user.
    private var pairingRequired = false

    init(aprs: AprsStore, keys: KeyStore) {
        self.aprs = aprs
        self.keys = keys
        ble.onStateChange = { [weak self] state in self?.bleStateChanged(state) }
        ble.onDiscovered = { [weak self] radios in self?.nearbyRadios = radios }
        ble.onBytes = { [weak self] bytes in
            guard let self else { return }
            self.session.receive(bytes, now: self.now)
        }
        audio.onTxBlock = { [weak self] block in
            guard let self else { return }
            self.session.sendTxAudio(block, now: self.now)
        }
        // FreeDV voice is encrypted only while on-air encryption is turned on.
        keys.$airEncryptionEnabled.combineLatest(keys.$airKeys)
            .sink { [weak self] on, airKeys in self?.session.airKeys = on ? airKeys : nil }
            .store(in: &cancellables)
        audio.onRouteChange = { [weak self] route in self?.audioRoute = route }
        headsetButton.setEnabled(headsetButtonPtt)
        session.extendedTxRange = extendedTxRange
        session.linkKeyFor = { [weak self] name in self?.keys.linkKey(for: name) }
        aprs.sendFrame = { [weak self] frame, frequency in
            guard let self, self.isConnected else { return false }
            if frequency != nil && self.isMemoryScanning { return false } // like Android: no beacons mid-scan
            if self.pttActive { return false }
            return self.session.sendAx25(frame, frequency: frequency)
        }
        ticker = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.session.tick(now: self.now)
            }
        }
        if ble.lastRadioIdentifier != nil { ble.reconnectLast() }
    }

    // MARK: Connecting

    func startScan() { ble.startScan() }
    func stopScan() { ble.stopScan() }
    func connect(_ radio: BLETransport.Discovered) { ble.connect(radio.id) }

    func disconnect() {
        stopMemoryScan()
        endPtt()
        ble.disconnect()
        session.reset()
        audio.stop()
    }

    private func bleStateChanged(_ state: BLETransport.State) {
        switch state {
        case .bluetoothOff: link = .problem("Turn on Bluetooth to reach the radio.")
        case .unauthorized: link = .problem("Allow Bluetooth for kv4p HT in Settings.")
        case .idle: link = .disconnected
        case .scanning: link = .scanning
        case .connecting(let name):
            if pttActive { endPtt() }
            session.reset()
            link = .connecting(name)
        case .ready(let name): link = .connecting(name) // waiting for HELLO
        case .failed(let message): link = .problem(message)
        }
    }

    private func handle(_ event: RadioSession.Event) {
        switch event {
        case .connected(let hello):
            radioName = hello.name
            if case .connecting(let name) = link { link = .connected(name) } else { link = .connected(hello.name) }
            bandLabel = hello.firmware.moduleType == .vhf ? "VHF" : "UHF"
            firmwareWarning = hello.firmware.version == RadioSession.expectedFirmwareVersion ? nil
                : "Radio firmware v\(hello.firmware.version); this app expects v\(RadioSession.expectedFirmwareVersion)."
            applyRadioState(hello.deviceState)
            audio.start(useHeadsetMic: useHeadsetMic)
        case .deviceState(let state):
            applyRadioState(state)
            scanStep(state)
        case .rxAudio(let pcm):
            audio.play(pcm)
        case .linkEncryptionRequired:
            link = .problem("This radio only accepts paired phones, and its firmware can't pair with this app. "
                + "Update the radio's firmware, or turn off \"Require pairing\" from a paired phone or USB.")
            ble.disconnect()
        case .radioModuleNotFound:
            link = .problem("The radio's RF module didn't respond. Check the hardware.")
        case .firmwareMessage:
            break
        case .ax25(let bytes):
            aprs.receive(bytes)
        case .linkEncrypted(let on):
            linkEncrypted = on
        case .linkKeyMissing(let name):
            radioName = name
            pairingRequired = true
            pairingScreen = .offer(reason: "\(name) only accepts paired phones, and this phone isn't paired with it yet.")
        case .linkKeyRejected(let name):
            radioName = name
            pairingRequired = true
            pairingScreen = .offer(reason: "\(name) didn't accept this phone's pairing. It may have been paired with another phone since.")
        case .pairing(let event):
            handlePairing(event)
        case .firmwareProgress(let percent):
            firmwareScreen = .sending(percent)
        case .firmwareUpdated:
            firmwareScreen = .done
        case .firmwareUpdateFailed(let problem):
            firmwareScreen = .failed(Self.describe(problem))
        case .linkKeyStatus(let ok, let keySet, let requireBluetooth):
            if let name = radioName {
                if !keySet { keys.removeLinkKey(for: name) }
                keys.setRequireEncryption(keySet && requireBluetooth, for: name)
            }
            if !ok { notice = "The radio couldn't change its pairing settings." }
        }
    }

    private func applyRadioState(_ s: DeviceState) {
        applyingRadioState = true
        defer { applyingRadioState = false }
        rxMHz = s.freqRx
        txMHz = s.freqTx
        activeMemoryId = session.desired.memoryId >= 0 ? session.desired.memoryId : nil
        isTransmitting = s.isTransmitting
        isSquelched = s.isSquelched
        sMeter = SMeter.value(rssi: s.rssi)
        txAllowed = session.isTxAllowed
        // Mirror the radio's settings into the controls without echoing them back.
        let desired = session.desired
        if rxTone != desired.ctcssRx { rxTone = desired.ctcssRx }
        if txTone != desired.ctcssTx { txTone = desired.ctcssTx }
        if squelch != desired.squelch { squelch = desired.squelch }
        if wideBandwidth != (desired.bandwidth == .wide) { wideBandwidth = desired.bandwidth == .wide }
        let hp = desired.flags.contains(.highPower)
        if highPower != hp { highPower = hp }
        supportsFreeDv = session.supportsFreeDv
        if freeDv != session.isFreeDv { freeDv = session.isFreeDv }
    }

    // MARK: Pairing

    /// Bumped to ask open Settings sheets to close (only one sheet can show at a time).
    @Published private(set) var closeSettingsRequest = 0

    /// Shows the pairing instructions (from Settings › Pairing and encryption).
    func offerPairing() {
        pairingRequired = false
        closeSettingsRequest += 1
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 700_000_000) // let the Settings sheet finish closing
            self.pairingScreen = .offer(reason: nil)
        }
    }

    func startPairing() {
        pairingScreen = .working
        session.startPairing(now: now)
    }

    func confirmPairing() {
        pairingScreen = .working
        session.confirmPairing(now: now)
    }

    /// The code didn't match, or the user closed the sheet.
    func cancelPairing(mismatch: Bool = false) {
        session.cancelPairing()
        if mismatch {
            pairingScreen = .failed("Pairing cancelled. If the code didn't match, someone nearby may be interfering: "
                + "turn the radio off and on and pair again somewhere private.")
        } else {
            closePairing()
        }
    }

    /// Dismisses the sheet; a radio that needs pairing is disconnected if it didn't happen.
    func closePairing() {
        pairingScreen = nil
        if pairingRequired && !linkEncrypted {
            pairingRequired = false
            let name = radioName ?? "The radio"
            disconnect()
            link = .problem("\(name) needs this phone to be paired before it can connect.")
        }
    }

    private func handlePairing(_ event: RadioSession.PairingEvent) {
        switch event {
        case .started:
            pairingScreen = .working
        case .showColours(let colours, let needsButton):
            pairingScreen = .colours(colours, needsButton: needsButton, buttonReminder: false)
        case .needsButton(let colours):
            pairingScreen = .colours(colours, needsButton: true, buttonReminder: true)
        case .paired(let name, let key):
            keys.saveLinkKey(key, for: name)
            pairingRequired = false
            pairingScreen = .done
        case .failed(let problem):
            pairingScreen = .failed(Self.describe(problem))
        }
    }

    private static func describe(_ problem: RadioSession.PairingProblem) -> String {
        switch problem {
        case .windowClosed:
            return "The radio isn't accepting pairing right now. Turn it off and on again (or hold its button for "
                + "5 seconds with no phone connected), then pair within 2 minutes."
        case .unsupported: return "The radio didn't answer the pairing request. Its firmware may need updating."
        case .rejected: return "The radio didn't accept the pairing. Try again."
        case .timeout: return "Pairing took too long. Try again."
        case .busy: return "Another phone is pairing with this radio right now."
        case .storage: return "The radio couldn't save the key."
        }
    }

    // MARK: Firmware update over the link

    enum FirmwareScreen: Equatable {
        case sending(Int)
        case done
        case failed(String)
    }
    @Published var firmwareScreen: FirmwareScreen?

    /// Sends a firmware .bin chosen in Files to the radio.
    func updateFirmware(from url: URL) {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        guard let data = try? Data(contentsOf: url) else {
            notice = "Couldn't read that file."
            return
        }
        let image = [UInt8](data)
        guard FirmwareUpdate.looksLikeAppImage(image) else {
            notice = "That file isn't a kv4p HT firmware image (an ESP32 app .bin)."
            return
        }
        guard linkEncrypted else {
            notice = "Firmware can only be sent from a paired phone. Pair this phone with the radio first."
            return
        }
        closeSettingsRequest += 1
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 700_000_000) // let the Settings sheet close
            self.firmwareScreen = .sending(0)
            self.session.startFirmwareUpdate(image, now: self.now)
        }
    }

    func cancelFirmwareUpdate() {
        session.cancelFirmwareUpdate()
        firmwareScreen = nil
    }

    private static func describe(_ problem: FirmwareUpdate.Problem) -> String {
        switch problem {
        case .unsupported: return "The radio's firmware doesn't support updates over Bluetooth. Update it by USB once."
        case .notAuthorized: return "Firmware can only be sent from a paired phone. Pair this phone with the radio first."
        case .busy: return "The radio is transmitting or another phone is updating it. Try again in a moment."
        case .tooLarge: return "This firmware is too big for the radio."
        case .verifyFailed: return "The radio rejected the firmware image. Nothing was changed."
        case .flashError: return "The radio couldn't write the firmware. Nothing was changed."
        case .timeout: return "The radio stopped answering during the update. Nothing was changed; try again."
        case .disconnected: return "The connection dropped during the update. Nothing was changed; reconnect and try again."
        }
    }

    // MARK: Link key settings (need an encrypted link)

    func setRequireEncryption(_ on: Bool) {
        if !session.setRequireEncryption(on) { notice = "Connect from the paired phone to change this." }
    }

    func turnOffLinkEncryption() {
        if !session.clearRadioLinkKey() { notice = "Connect from the paired phone to change this." }
    }

    // MARK: Tuning

    /// Tunes to `rx`, with a repeater offset in MHz (0 for simplex).
    func tune(rx: Float, offset: Float) {
        stopMemoryScan()
        session.tune(rxMHz: rx, txMHz: offset == 0 ? nil : rx + offset, now: now)
        txAllowed = session.isTxAllowed
        if !txAllowed {
            notice = String(format: "%.4f MHz is outside the transmit band; receive only.", rx + offset)
        }
    }

    func tune(memory: ChannelMemory) {
        stopMemoryScan()
        session.tune(memory: memory, now: now)
        activeMemoryId = memory.id
        txAllowed = session.isTxAllowed
    }

    // MARK: Memory scan

    /// Scans `memories` in order, pausing on any channel whose squelch opens.
    func startMemoryScan(_ memories: [ChannelMemory]) {
        guard isConnected, !memories.isEmpty else { return }
        if pttActive { endPtt() }
        scanList = memories
        scanBaseSquelch = session.desired.squelch
        isMemoryScanning = true
        advanceScan()
    }

    func stopMemoryScan() {
        guard isMemoryScanning else { return }
        isMemoryScanning = false
        scanAdvance?.cancel()
        scanAdvance = nil
        if let base = scanBaseSquelch { session.setSquelch(base, now: now) }
        scanBaseSquelch = nil
    }

    private func advanceScan() {
        scanAdvance = nil
        guard isMemoryScanning else { return }
        guard let next = MemoryScanner.next(after: activeMemoryId, in: scanList,
                                            tunable: session.tunableRange) else {
            stopMemoryScan()
            notice = "Every channel in this list is skipped or out of the radio's range."
            return
        }
        let base = scanBaseSquelch ?? 0
        session.tune(memory: next, squelch: base > 0 ? base : MemoryScanner.defaultScanSquelch, now: now)
        activeMemoryId = next.id
    }

    /// Moves on when the current channel has stayed quiet; holds while it's busy.
    private func scanStep(_ state: DeviceState) {
        guard isMemoryScanning else { return }
        guard state.appliedSequence >= session.desired.sequence else { return } // not tuned yet
        if state.isSquelched {
            guard scanAdvance == nil else { return }
            scanAdvance = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(MemoryScanner.squelchedAdvanceDelay * 1e9))
                guard !Task.isCancelled else { return }
                self?.advanceScan()
            }
        } else {
            scanAdvance?.cancel()
            scanAdvance = nil
        }
    }

    private func sendTones() {
        guard !applyingRadioState else { return }
        session.setTones(tx: txTone, rx: rxTone, now: now)
    }

    // MARK: PTT

    func pttPressed() {
        if stickyPtt { pttActive ? endPtt() : beginPtt() } else if !pttActive { beginPtt() }
    }

    func pttReleased() {
        if !stickyPtt { endPtt() }
    }

    func toggleHeadsetPtt() {
        pttActive ? endPtt() : beginPtt()
    }

    private func beginPtt() {
        guard isConnected else { return }
        stopMemoryScan()
        guard session.pttDown(now: now) else {
            notice = "Can't transmit on this frequency."
            return
        }
        pttActive = true
        audio.setCapturing(true)
        runawayTimer?.invalidate()
        runawayTimer = Timer.scheduledTimer(withTimeInterval: Self.runawayTxSeconds, repeats: false) { [weak self] _ in
            Task { @MainActor in
                self?.endPtt()
                self?.notice = "Transmit stopped after 3 minutes."
            }
        }
    }

    func endPtt() {
        runawayTimer?.invalidate()
        runawayTimer = nil
        guard pttActive else { return }
        pttActive = false
        audio.setCapturing(false)
        session.pttUp(now: now)
    }
}
