// KISS framing with kv4p vendor frames, matching Protocol.java and the
// firmware's protocol.h:
//
//   FEND <kissCmd> <escaped payload> FEND
//   kv4p command:  kissCmd = 0x06 (SETHARDWARE), payload = "KV4P" 0x01 <cmd> <data...>
//   AX.25 packet:  kissCmd = 0x00 (DATA)

public enum Kiss {
    public static let fend: UInt8 = 0xC0
    public static let fesc: UInt8 = 0xDB
    public static let tfend: UInt8 = 0xDC
    public static let tfesc: UInt8 = 0xDD
    public static let cmdData: UInt8 = 0x00
    public static let cmdSetHardware: UInt8 = 0x06
    public static let vendorPrefix: [UInt8] = Array("KV4P".utf8)
    public static let protocolVersion: UInt8 = 0x01
    /// Largest unescaped frame we accept (Protocol.java KISS_MAX_WIRE_FRAME_SIZE, rounded up).
    public static let maxFrame = 2048 + 64

    /// Encodes one kv4p vendor command as a complete KISS frame.
    public static func encodeVendorFrame(command: UInt8, payload: [UInt8]) -> [UInt8] {
        var inner: [UInt8] = vendorPrefix
        inner.append(protocolVersion)
        inner.append(command)
        inner.append(contentsOf: payload)
        return encodeFrame(kissCommand: cmdSetHardware, payload: inner)
    }

    /// The unescaped frame body (type byte + data) of a vendor command, as sealed by link encryption.
    public static func vendorInner(command: UInt8, payload: [UInt8]) -> [UInt8] {
        [cmdSetHardware] + vendorPrefix + [protocolVersion, command] + payload
    }

    public static func encodeFrame(kissCommand: UInt8, payload: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [fend, kissCommand]
        out.reserveCapacity(payload.count + 4)
        for b in payload {
            switch b {
            case fend: out.append(fesc); out.append(tfend)
            case fesc: out.append(fesc); out.append(tfesc)
            default: out.append(b)
            }
        }
        out.append(fend)
        return out
    }

    public enum Frame: Equatable {
        /// A kv4p vendor command and its payload.
        case vendor(command: UInt8, payload: [UInt8])
        /// A standard KISS DATA frame (an AX.25 packet).
        case data([UInt8])
    }

    /// Streaming decoder. Feed it bytes in any chunking (BLE notifications split
    /// frames arbitrarily); it returns each complete frame once.
    public struct Parser {
        private var buffer: [UInt8] = []
        private var inFrame = false
        private var escape = false
        private var overflow = false

        public init() {}

        public mutating func reset() {
            buffer.removeAll(keepingCapacity: true)
            inFrame = false
            escape = false
            overflow = false
        }

        public mutating func feed<C: Sequence>(_ bytes: C) -> [Frame] where C.Element == UInt8 {
            var frames: [Frame] = []
            for b in bytes {
                if b == Kiss.fend {
                    if inFrame, !overflow, !escape, let frame = Parser.decode(buffer) {
                        frames.append(frame)
                    }
                    // A FEND both ends a frame and may start the next one.
                    buffer.removeAll(keepingCapacity: true)
                    inFrame = true
                    escape = false
                    overflow = false
                    continue
                }
                guard inFrame else { continue }
                var value = b
                if escape {
                    escape = false
                    switch b {
                    case Kiss.tfend: value = Kiss.fend
                    case Kiss.tfesc: value = Kiss.fesc
                    default: overflow = true // Protocol error: drop this frame.
                    }
                } else if b == Kiss.fesc {
                    escape = true
                    continue
                }
                if buffer.count >= Kiss.maxFrame {
                    overflow = true
                } else {
                    buffer.append(value)
                }
            }
            return frames
        }

        public static func decode(_ raw: [UInt8]) -> Frame? {
            guard let typeByte = raw.first else { return nil } // Empty: back-to-back FENDs.
            guard typeByte >> 4 == 0 else { return nil }       // Port 0 only.
            switch typeByte & 0x0F {
            case Kiss.cmdData:
                return .data(Array(raw.dropFirst()))
            case Kiss.cmdSetHardware:
                let headerLen = 1 + Kiss.vendorPrefix.count + 2
                guard raw.count >= headerLen,
                      Array(raw[1...4]) == Kiss.vendorPrefix,
                      raw[5] == Kiss.protocolVersion else { return nil }
                return .vendor(command: raw[6], payload: Array(raw[headerLen...]))
            default:
                return nil
            }
        }
    }
}
