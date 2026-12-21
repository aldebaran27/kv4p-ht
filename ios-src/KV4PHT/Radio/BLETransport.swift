import CoreBluetooth
import Foundation

/// Finds kv4p HT radios over Bluetooth Low Energy and moves raw bytes to and
/// from the radio's KISS service. Everything runs on the main queue.
final class BLETransport: NSObject {

    static let serviceUUID = CBUUID(string: "00000001-BA2A-46C9-AE49-01B0961F68BB")
    /// The radio's "TX" characteristic: the phone writes here.
    static let writeUUID = CBUUID(string: "00000002-BA2A-46C9-AE49-01B0961F68BB")
    /// The radio's "RX" characteristic: the radio notifies here.
    static let notifyUUID = CBUUID(string: "00000003-BA2A-46C9-AE49-01B0961F68BB")
    /// kv4p extension, readable only over a link paired with a passkey. Reading it makes
    /// iOS pair with the radio (showing its passkey prompt) or, if already paired,
    /// encrypt the link with the existing pairing.
    static let secureUUID = CBUUID(string: "00000004-BA2A-46C9-AE49-01B0961F68BB")
    private static let pairedRadiosKey = "pairedRadioIdentifiers"
    private static let lastRadioKey = "lastRadioIdentifier"

    struct Discovered: Identifiable, Equatable {
        let id: UUID
        var name: String
        var rssi: Int
    }

    enum State: Equatable {
        case bluetoothOff
        case unauthorized
        case idle
        case scanning
        case connecting(String)
        case ready(String)
        case failed(String)
    }

    var onStateChange: ((State) -> Void)?
    var onDiscovered: (([Discovered]) -> Void)?
    var onBytes: (([UInt8]) -> Void)?

    private lazy var central = CBCentralManager(delegate: self, queue: .main,
                                                options: [CBCentralManagerOptionShowPowerAlertKey: true])
    private var peripherals: [UUID: CBPeripheral] = [:]
    private var discovered: [UUID: Discovered] = [:]
    private var radio: CBPeripheral?
    private var writeChar: CBCharacteristic?
    private var secureChar: CBCharacteristic?
    private var secureDone: ((Bool) -> Void)?
    private var writeType: CBCharacteristicWriteType = .withoutResponse
    private var queue: [Data] = []
    private var writeInFlight = false
    private var wantScan = false
    private var userDisconnected = false

    private(set) var state: State = .idle {
        didSet { if state != oldValue { onStateChange?(state) } }
    }

    var lastRadioIdentifier: UUID? {
        UserDefaults.standard.string(forKey: Self.lastRadioKey).flatMap(UUID.init(uuidString:))
    }

    func startScan() {
        wantScan = true
        _ = central // Creating the manager triggers the Bluetooth permission prompt.
        guard central.state == .poweredOn else { return }
        discovered.removeAll()
        onDiscovered?([])
        central.scanForPeripherals(withServices: [Self.serviceUUID],
                                   options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])
        state = .scanning
    }

    func stopScan() {
        wantScan = false
        if central.state == .poweredOn { central.stopScan() }
        if state == .scanning { state = .idle }
    }

    func connect(_ id: UUID) {
        stopScan()
        guard let peripheral = peripherals[id]
                ?? central.retrievePeripherals(withIdentifiers: [id]).first else {
            state = .failed("That radio is no longer nearby.")
            return
        }
        userDisconnected = false
        if let old = radio, old != peripheral {
            central.cancelPeripheralConnection(old) // e.g. a reconnect to a radio that's switched off
            teardown()
        }
        peripherals[id] = peripheral
        radio = peripheral
        peripheral.delegate = self
        state = .connecting(displayName(peripheral))
        central.connect(peripheral, options: nil)
    }

    /// Reconnects to the radio used last time, if iOS still knows it.
    func reconnectLast() {
        guard let id = lastRadioIdentifier else { return }
        if central.state == .poweredOn { connect(id) } else { pendingReconnect = id }
    }
    private var pendingReconnect: UUID?

    func disconnect() {
        userDisconnected = true
        if let radio { central.cancelPeripheralConnection(radio) }
        teardown()
        state = .idle
    }

    /// Queues one complete KISS frame; it is split to the link's write size.
    func write(_ bytes: [UInt8]) {
        guard let radio, writeChar != nil else { return }
        let chunk = max(20, radio.maximumWriteValueLength(for: writeType))
        var offset = 0
        while offset < bytes.count {
            let end = min(bytes.count, offset + chunk)
            queue.append(Data(bytes[offset..<end]))
            offset = end
        }
        drain()
    }

    private func drain() {
        guard let radio, let writeChar else { return }
        while let next = queue.first {
            if writeType == .withoutResponse {
                guard radio.canSendWriteWithoutResponse else { return } // resumes in peripheralIsReady
            } else if writeInFlight {
                return // resumes in didWriteValueFor
            }
            queue.removeFirst()
            radio.writeValue(next, for: writeChar, type: writeType)
            if writeType == .withResponse { writeInFlight = true }
        }
    }

    private func teardown() {
        queue.removeAll()
        writeInFlight = false
        writeChar = nil
        secureChar = nil
        finishSecureLink(false)
        radio = nil
    }

    // MARK: Pairing

    /// Whether the connected radio's firmware supports pairing.
    var supportsPairing: Bool { secureChar != nil }

    /// Whether this phone paired with the connected radio before (iOS doesn't say).
    var connectedRadioWasPaired: Bool {
        guard let id = radio?.identifier else { return false }
        return (UserDefaults.standard.stringArray(forKey: Self.pairedRadiosKey) ?? []).contains(id.uuidString)
    }

    /// Pairs with the connected radio (iOS shows its passkey prompt), or encrypts the
    /// link with an existing pairing. `done` says whether the link is now paired.
    func requestSecureLink(_ done: @escaping (Bool) -> Void) {
        guard let radio, let secureChar else { return done(false) }
        finishSecureLink(false)
        secureDone = done
        radio.readValue(for: secureChar)
    }

    private func finishSecureLink(_ ok: Bool) {
        let done = secureDone
        secureDone = nil
        if ok, let id = radio?.identifier.uuidString {
            var paired = UserDefaults.standard.stringArray(forKey: Self.pairedRadiosKey) ?? []
            if !paired.contains(id) { paired.append(id) }
            UserDefaults.standard.set(paired, forKey: Self.pairedRadiosKey)
        }
        done?(ok)
    }

    private func displayName(_ p: CBPeripheral) -> String {
        discovered[p.identifier]?.name ?? p.name ?? "kv4p HT"
    }

    private func fail(_ message: String) {
        if let radio { central.cancelPeripheralConnection(radio) }
        teardown()
        state = .failed(message)
    }
}

extension BLETransport: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            if case .bluetoothOff = state { state = .idle }
            if let id = pendingReconnect {
                pendingReconnect = nil
                connect(id)
            } else if wantScan {
                startScan()
            }
        case .poweredOff:
            teardown()
            state = .bluetoothOff
        case .unauthorized:
            state = .unauthorized
        default:
            break
        }
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        let name = (advertisementData[CBAdvertisementDataLocalNameKey] as? String)
            ?? peripheral.name ?? "kv4p HT"
        peripherals[peripheral.identifier] = peripheral
        discovered[peripheral.identifier] = Discovered(id: peripheral.identifier, name: name,
                                                       rssi: RSSI.intValue)
        onDiscovered?(discovered.values.sorted { $0.rssi > $1.rssi })
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard peripheral == radio else { return }
        peripheral.discoverServices([Self.serviceUUID])
    }

    func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral,
                        error: Error?) {
        guard peripheral == radio else { return }
        fail(error?.localizedDescription ?? "Couldn't connect to the radio.")
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral,
                        error: Error?) {
        guard peripheral == radio else { return }
        teardown()
        if userDisconnected {
            state = .idle
        } else {
            // Unexpected drop (out of range, radio power-cycled): keep trying in the background.
            radio = peripheral
            state = .connecting(displayName(peripheral))
            central.connect(peripheral, options: nil)
        }
    }
}

extension BLETransport: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard let service = peripheral.services?.first(where: { $0.uuid == Self.serviceUUID }) else {
            return fail("This device isn't a kv4p HT radio.")
        }
        peripheral.discoverCharacteristics([Self.writeUUID, Self.notifyUUID, Self.secureUUID], for: service)
    }

    func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService,
                    error: Error?) {
        let chars = service.characteristics ?? []
        guard let write = chars.first(where: { $0.uuid == Self.writeUUID }),
              let notify = chars.first(where: { $0.uuid == Self.notifyUUID }) else {
            return fail("The radio's Bluetooth service is incomplete. Update its firmware.")
        }
        writeChar = write
        secureChar = chars.first(where: { $0.uuid == Self.secureUUID })
        writeType = write.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        // The radio sends HELLO as soon as notifications are on.
        peripheral.setNotifyValue(true, for: notify)
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic,
                    error: Error?) {
        guard characteristic.uuid == Self.notifyUUID else { return }
        if let error { return fail(error.localizedDescription) }
        if characteristic.isNotifying {
            UserDefaults.standard.set(peripheral.identifier.uuidString, forKey: Self.lastRadioKey)
            state = .ready(displayName(peripheral))
            drain()
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic,
                    error: Error?) {
        if characteristic.uuid == Self.secureUUID {
            return finishSecureLink(error == nil)
        }
        guard characteristic.uuid == Self.notifyUUID, let value = characteristic.value else { return }
        onBytes?([UInt8](value))
    }

    func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        drain()
    }

    func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic,
                    error: Error?) {
        writeInFlight = false
        drain()
    }
}
