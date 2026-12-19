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
    @Published var useHeadsetMic = (UserDefaults.standard.object(forKey: "useHeadsetMic") as? Bool) ?? true {
        didSet {
            UserDefaults.standard.set(useHeadsetMic, forKey: "useHeadsetMic")
            if isConnected { audio.start(useHeadsetMic: useHeadsetMic) }
        }
    }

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

    init() {
        ble.onStateChange = { [weak self] state in self?.bleStateChanged(state) }
        ble.onDiscovered = { [weak self] radios in self?.nearbyRadios = radios }
        ble.onBytes = { [weak self] bytes in
            guard let self else { return }
            self.session.receive(bytes, now: self.now)
        }
        audio.onTxBlock = { [weak self] block in self?.session.sendTxAudio(block) }
        audio.onRouteChange = { [weak self] route in self?.audioRoute = route }
        headsetButton.setEnabled(headsetButtonPtt)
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
            if case .connecting(let name) = link { link = .connected(name) } else { link = .connected(hello.name) }
            bandLabel = hello.firmware.moduleType == .vhf ? "VHF" : "UHF"
            firmwareWarning = hello.firmware.version == RadioSession.expectedFirmwareVersion ? nil
                : "Radio firmware v\(hello.firmware.version); this app expects v\(RadioSession.expectedFirmwareVersion)."
            applyRadioState(hello.deviceState)
            audio.start(useHeadsetMic: useHeadsetMic)
        case .deviceState(let state):
            applyRadioState(state)
        case .rxAudio(let pcm):
            audio.play(pcm)
        case .linkEncryptionRequired:
            link = .problem("This radio requires an encrypted link, which the iPhone app can't do yet. "
                + "Turn off \"Require encryption\" for this radio in the Android app.")
            ble.disconnect()
        case .radioModuleNotFound:
            link = .problem("The radio's RF module didn't respond. Check the hardware.")
        case .firmwareMessage:
            break
        }
    }

    private func applyRadioState(_ s: DeviceState) {
        applyingRadioState = true
        defer { applyingRadioState = false }
        rxMHz = s.freqRx
        txMHz = s.freqTx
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
    }

    // MARK: Tuning

    /// Tunes to `rx`, with a repeater offset in MHz (0 for simplex).
    func tune(rx: Float, offset: Float) {
        session.tune(rxMHz: rx, txMHz: offset == 0 ? nil : rx + offset, now: now)
        txAllowed = session.isTxAllowed
        if !txAllowed {
            notice = String(format: "%.4f MHz is outside the transmit band; receive only.", rx + offset)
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
