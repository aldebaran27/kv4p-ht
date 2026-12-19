// kv4p command set and payload layouts, from Protocol.java and the firmware's
// protocol.h. All multi-byte fields are little-endian.

public enum HostCommand: UInt8 {
    case txAudio = 0x0C          // IMA ADPCM block(s), 249 samples @ 16 kHz each
    case desiredState = 0x0D     // HostDesiredState
    case txDigital = 0x0E        // 7-byte Codec2 frame (FreeDV)
    case txAx25 = 0x0F
    case linkHello = 0x10        // link encryption: not implemented on iOS yet
    case encrypted = 0x11
    case setLinkKey = 0x12
    case pair = 0x13             // Bluetooth pairing (see LinkPairing)
    case ota = 0x14              // firmware update (see FirmwareUpdate)
}

public enum DeviceCommand: UInt8 {
    case debugInfo = 0x01, debugError = 0x02, debugWarn = 0x03, debugDebug = 0x04, debugTrace = 0x05
    case hello = 0x06
    case windowUpdate = 0x09
    case deviceState = 0x0B
    case rxAudio = 0x0C
    case rxDigital = 0x0E
    case linkHello = 0x10
    case encrypted = 0x11
    case linkKeyStatus = 0x12
    case pair = 0x13
    case ota = 0x14
}

/// Bits shared by HostDesiredState.flags and DeviceState.flags.
public struct StateFlags: OptionSet, Equatable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let radioConfigValid    = StateFlags(rawValue: 1 << 0)
    public static let pttRequested        = StateFlags(rawValue: 1 << 1)
    public static let rxAudioOpen         = StateFlags(rawValue: 1 << 2)
    public static let highPower           = StateFlags(rawValue: 1 << 3)
    public static let rssiEnabled         = StateFlags(rawValue: 1 << 4)
    public static let filterPre           = StateFlags(rawValue: 1 << 5)
    public static let filterHigh          = StateFlags(rawValue: 1 << 6)
    public static let filterLow           = StateFlags(rawValue: 1 << 7)
    public static let physPttDown         = StateFlags(rawValue: 1 << 8)   // device only
    public static let txActive            = StateFlags(rawValue: 1 << 9)   // device only
    public static let squelched           = StateFlags(rawValue: 1 << 10)  // device only
    public static let txAllowed           = StateFlags(rawValue: 1 << 11)
    public static let enableStatusReports = StateFlags(rawValue: 1 << 12)
    public static let freeDv2400b         = StateFlags(rawValue: 1 << 13)
    public static let physPtt2Down        = StateFlags(rawValue: 1 << 14)  // device only
    public static let sqOpenOverride      = StateFlags(rawValue: 1 << 15)

    /// Flags the host may request (RadioModuleController.DESIRED_DEVICE_FLAGS_MASK).
    public static let hostSettable: StateFlags = [
        .radioConfigValid, .pttRequested, .rxAudioOpen, .highPower, .rssiEnabled,
        .filterPre, .filterHigh, .filterLow, .txAllowed, .enableStatusReports,
        .freeDv2400b, .sqOpenOverride,
    ]
    /// Per-connection flags the firmware never restores from storage.
    public static let session: StateFlags = [.rxAudioOpen, .enableStatusReports, .sqOpenOverride]
}

public enum Bandwidth: UInt8, CaseIterable {
    case narrow = 0x00 // 12.5 kHz
    case wide = 0x01   // 25 kHz
}

/// What the host wants the radio to be doing. Sent whole on every change, with
/// a higher sequence number; the radio echoes the sequence it applied.
public struct HostDesiredState: Equatable {
    public static let byteCount = 22
    public var sequence: Int32 = 0
    public var memoryId: Int32 = -1
    public var flags: StateFlags = [.highPower, .rssiEnabled, .enableStatusReports]
    public var bandwidth: Bandwidth = .wide
    public var freqTx: Float = 0
    public var freqRx: Float = 0
    public var ctcssTx: UInt8 = 0   // index into Tones.all, 0 = none
    public var squelch: UInt8 = 0   // 0...8
    public var ctcssRx: UInt8 = 0

    public init() {}

    public func encode() -> [UInt8] {
        var w = ByteWriter()
        w.int32(sequence)
        w.int32(memoryId)
        w.uint16(flags.rawValue)
        w.uint8(bandwidth.rawValue)
        w.float(freqTx)
        w.float(freqRx)
        w.uint8(ctcssTx)
        w.uint8(squelch)
        w.uint8(ctcssRx)
        return w.bytes
    }

    /// Builds the host's starting point from what the radio reports, keeping the
    /// radio's saved settings and dropping device-only bits.
    public init(seededFrom device: DeviceState) {
        sequence = device.appliedSequence
        memoryId = device.memoryId
        flags = device.flags.intersection(StateFlags.hostSettable).subtracting(.pttRequested)
        bandwidth = device.bandwidth
        freqTx = device.freqTx
        freqRx = device.freqRx
        ctcssTx = device.ctcssTx
        squelch = device.squelch
        ctcssRx = device.ctcssRx
    }
}

public enum RadioModuleStatus: Character {
    case unknown = "u", notFound = "x", found = "f"
}

public enum DeviceMode: UInt8 {
    case tx = 0, rx = 1, stopped = 2, unknown = 255
}

public struct DeviceState: Equatable {
    public static let byteCount = 26
    /// DeviceState.lastError in a redacted HELLO from a radio that requires an encrypted link.
    public static let errorLinkEncryptionRequired: UInt8 = 3

    public var appliedSequence: Int32
    public var memoryId: Int32
    public var flags: StateFlags
    public var bandwidth: Bandwidth
    public var freqTx: Float
    public var freqRx: Float
    public var ctcssTx: UInt8
    public var squelch: UInt8
    public var ctcssRx: UInt8
    public var moduleStatus: RadioModuleStatus
    public var mode: DeviceMode
    public var lastError: UInt8
    public var rssi: UInt8

    public init?(_ bytes: ArraySlice<UInt8>) {
        guard bytes.count == DeviceState.byteCount else { return nil }
        var r = ByteReader(bytes)
        appliedSequence = r.int32()
        memoryId = r.int32()
        flags = StateFlags(rawValue: r.uint16())
        bandwidth = Bandwidth(rawValue: r.uint8()) ?? .wide
        freqTx = r.float()
        freqRx = r.float()
        ctcssTx = r.uint8()
        squelch = r.uint8()
        ctcssRx = r.uint8()
        moduleStatus = RadioModuleStatus(rawValue: Character(UnicodeScalar(r.uint8()))) ?? .unknown
        mode = DeviceMode(rawValue: r.uint8()) ?? .unknown
        lastError = r.uint8()
        rssi = r.uint8()
    }

    public var isSquelched: Bool { flags.contains(.squelched) }
    public var isTransmitting: Bool { flags.contains(.txActive) }
}

public enum RfModuleType: UInt8 {
    case vhf = 0, uhf = 1
}

public struct FirmwareVersion: Equatable {
    public static let byteCount = 17
    public var version: UInt16
    public var moduleStatus: RadioModuleStatus
    public var windowSize: UInt32
    public var moduleType: RfModuleType
    public var minFreq: Float
    public var maxFreq: Float
    public var features: UInt8

    public var hasHighLowPower: Bool { features & 0x01 != 0 }
    public var hasPhysicalPtt: Bool { features & 0x02 != 0 }
    public var hasFreeDv2400b: Bool { features & 0x08 != 0 }
    public var hasLinkCrypto: Bool { features & 0x10 != 0 }
    public var nvsMissing: Bool { features & 0x40 != 0 }
    public var linkKeySet: Bool { features & 0x80 != 0 }

    public init?(_ bytes: ArraySlice<UInt8>) {
        guard bytes.count == FirmwareVersion.byteCount else { return nil }
        var r = ByteReader(bytes)
        version = r.uint16()
        moduleStatus = RadioModuleStatus(rawValue: Character(UnicodeScalar(r.uint8()))) ?? .unknown
        windowSize = r.uint32()
        guard let type = RfModuleType(rawValue: r.uint8()) else { return nil }
        moduleType = type
        minFreq = r.float()
        maxFreq = r.float()
        features = r.uint8()
    }
}

public struct Hello: Equatable {
    public static let maxNameLength = 24
    public var firmware: FirmwareVersion
    public var deviceState: DeviceState
    public var name: String

    public init?(_ payload: [UInt8]) {
        let fixed = FirmwareVersion.byteCount + DeviceState.byteCount
        guard payload.count >= fixed + 1 else { return nil }
        let nameLen = Int(payload[fixed])
        guard (1...Hello.maxNameLength).contains(nameLen),
              payload.count == fixed + 1 + nameLen,
              let fw = FirmwareVersion(payload[0..<FirmwareVersion.byteCount]),
              let ds = DeviceState(payload[FirmwareVersion.byteCount..<fixed]) else { return nil }
        firmware = fw
        deviceState = ds
        name = String(decoding: payload[(fixed + 1)...], as: UTF8.self)
    }

    /// The radio requires an encrypted link, which this app can't do yet, so it
    /// sent a HELLO with no radio state.
    public var requiresLinkEncryption: Bool {
        deviceState.lastError == DeviceState.errorLinkEncryptionRequired
    }
}

public enum Kv4pLimits {
    /// Largest AX.25 frame the firmware takes (10 addresses, control, PID, 256 info bytes).
    public static let ax25MaxLength = 10 * 7 + 2 + 256
}

public enum WindowUpdate {
    public static func size(_ payload: [UInt8]) -> UInt32? {
        guard payload.count == 4 else { return nil }
        var r = ByteReader(payload[...])
        return r.uint32()
    }
}

public enum Audio {
    public static let sampleRate: Double = 16_000
    /// One 128-byte IMA ADPCM block (RadioAudioService.AUDIO_FRAME_SAMPLES).
    public static let frameSamples = 249
    public static let frameBytes = ImaAdpcm.encodedSize(samples: frameSamples)
}

public enum SMeter {
    /// 0 = below S1, 1...9 = S1...S9, 10...12 = +20/+40/+60 dB, 13 = overload.
    public static func value(rssi: UInt8) -> Int {
        let dbm = Float(rssi) * 1.2 - 160.8
        if dbm > -30 { return 13 }
        if dbm < -141 { return 0 }
        if dbm <= -93 {
            return max(1, min(9, 1 + Int(((dbm + 141) / 6).rounded(.down))))
        }
        return max(9, min(12, 9 + Int(((dbm + 93) / 20).rounded(.down))))
    }
}

// MARK: - Little-endian helpers

struct ByteWriter {
    var bytes: [UInt8] = []
    mutating func uint8(_ v: UInt8) { bytes.append(v) }
    mutating func uint16(_ v: UInt16) { bytes.append(UInt8(v & 0xFF)); bytes.append(UInt8(v >> 8)) }
    mutating func uint32(_ v: UInt32) { for s in stride(from: 0, to: 32, by: 8) { bytes.append(UInt8((v >> UInt32(s)) & 0xFF)) } }
    mutating func int32(_ v: Int32) { uint32(UInt32(bitPattern: v)) }
    mutating func float(_ v: Float) { uint32(v.bitPattern) }
}

struct ByteReader {
    private let bytes: [UInt8]
    private var pos = 0
    init(_ slice: ArraySlice<UInt8>) { bytes = Array(slice) }
    mutating func uint8() -> UInt8 { defer { pos += 1 }; return bytes[pos] }
    mutating func uint16() -> UInt16 { UInt16(uint8()) | (UInt16(uint8()) << 8) }
    mutating func uint32() -> UInt32 {
        var v: UInt32 = 0
        for s in stride(from: 0, to: 32, by: 8) { v |= UInt32(uint8()) << UInt32(s) }
        return v
    }
    mutating func int32() -> Int32 { Int32(bitPattern: uint32()) }
    mutating func float() -> Float { Float(bitPattern: uint32()) }
}
