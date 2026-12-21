import Foundation

/// AX.25 UI frames as the firmware sends and accepts them in KISS DATA frames:
/// address fields, control 0x03, PID 0xF0, info. No flags or FCS (the firmware
/// adds and checks those).
public struct Ax25Address: Equatable, Hashable, CustomStringConvertible {
    public var call: String
    public var ssid: Int
    /// For digipeaters: has this hop already been used ("H" bit).
    public var repeated: Bool

    public init(call: String, ssid: Int = 0, repeated: Bool = false) {
        self.call = call.uppercased()
        self.ssid = ssid
        self.repeated = repeated
    }

    /// Parses "N0CALL-7" or "WIDE2-1"; returns nil for anything AX.25 can't carry.
    public init?(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespaces).uppercased()
        let repeated = trimmed.hasSuffix("*")
        let body = repeated ? String(trimmed.dropLast()) : trimmed
        let parts = body.split(separator: "-", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count), let callPart = parts.first,
              (1...6).contains(callPart.count),
              callPart.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { return nil }
        var ssid = 0
        if parts.count == 2 {
            guard let s = Int(parts[1]), (0...15).contains(s) else { return nil }
            ssid = s
        }
        self.init(call: String(callPart), ssid: ssid, repeated: repeated)
    }

    public var description: String { ssid == 0 ? call : "\(call)-\(ssid)" }

    func encode(last: Bool, commandBit: Bool = false) -> [UInt8] {
        var bytes = Array(call.utf8.prefix(6)).map { $0 << 1 }
        while bytes.count < 6 { bytes.append(0x20 << 1) }
        var ssidByte: UInt8 = 0x60 | UInt8((ssid & 0x0F) << 1)
        if repeated || commandBit { ssidByte |= 0x80 }
        if last { ssidByte |= 0x01 }
        bytes.append(ssidByte)
        return bytes
    }

    static func decode(_ b: ArraySlice<UInt8>) -> (Ax25Address, last: Bool)? {
        guard b.count == 7 else { return nil }
        let chars = b.prefix(6).map { $0 >> 1 }
        guard chars.allSatisfy({ $0 == 0x20 || (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) })
        else { return nil }
        let call = String(decoding: chars, as: UTF8.self).trimmingCharacters(in: .whitespaces)
        guard !call.isEmpty else { return nil }
        let s = b[b.startIndex + 6]
        return (Ax25Address(call: call, ssid: Int((s >> 1) & 0x0F), repeated: s & 0x80 != 0), s & 0x01 != 0)
    }
}

public struct Ax25Frame: Equatable {
    public static let maxDigipeaters = 8
    public var destination: Ax25Address
    public var source: Ax25Address
    public var path: [Ax25Address]
    public var info: [UInt8]

    public init(destination: Ax25Address, source: Ax25Address, path: [Ax25Address] = [], info: [UInt8]) {
        self.destination = destination
        self.source = source
        self.path = path
        self.info = info
    }

    public func encode() -> [UInt8] {
        var out = destination.encode(last: false, commandBit: true)
        out += source.encode(last: path.isEmpty)
        for (i, digi) in path.enumerated() {
            out += digi.encode(last: i == path.count - 1)
        }
        out += [0x03, 0xF0]
        out += info
        return out
    }

    /// Parses a UI frame; returns nil for other frame types or malformed bytes.
    public init?(_ bytes: [UInt8]) {
        var addrs: [Ax25Address] = []
        var i = 0
        var last = false
        while !last {
            guard i + 7 <= bytes.count, addrs.count < 2 + Ax25Frame.maxDigipeaters,
                  let (addr, isLast) = Ax25Address.decode(bytes[i..<(i + 7)]) else { return nil }
            addrs.append(addr)
            last = isLast
            i += 7
        }
        guard addrs.count >= 2, i + 2 <= bytes.count,
              bytes[i] == 0x03, bytes[i + 1] == 0xF0 else { return nil }
        var dest = addrs[0]
        dest.repeated = false // that bit is the command/response flag, not "repeated"
        var src = addrs[1]
        src.repeated = false
        self.init(destination: dest, source: src, path: Array(addrs.dropFirst(2)),
                  info: Array(bytes[(i + 2)...]))
    }

    /// TNC2 text, e.g. "N0CALL-7>APKVPA,WIDE1-1*:=info".
    public var tnc2: String {
        let pathText = path.map { $0.description + ($0.repeated ? "*" : "") }
        let header = ([source.description + ">" + destination.description] + pathText).joined(separator: ",")
        return header + ":" + String(decoding: info, as: UTF8.self)
    }
}
