import Foundation

/// APRS decoding and encoding for the packet types an HT user meets most:
/// positions (plain, compressed, timestamped), Mic-E, objects and items,
/// messages with acks, and status. Everything else is shown as raw text.
public struct AprsPosition: Equatable {
    public var latitude: Double
    public var longitude: Double
    public var symbolTable: Character
    public var symbolCode: Character

    public init(latitude: Double, longitude: Double, symbolTable: Character = "/", symbolCode: Character = "$") {
        self.latitude = latitude
        self.longitude = longitude
        self.symbolTable = symbolTable
        self.symbolCode = symbolCode
    }

    /// Great-circle distance in kilometres.
    public func distanceKm(to other: AprsPosition) -> Double {
        let r = 6371.0
        let dLat = (other.latitude - latitude) * .pi / 180
        let dLon = (other.longitude - longitude) * .pi / 180
        let a = sin(dLat / 2) * sin(dLat / 2)
            + cos(latitude * .pi / 180) * cos(other.latitude * .pi / 180) * sin(dLon / 2) * sin(dLon / 2)
        return 2 * r * asin(min(1, sqrt(a)))
    }
}

public enum AprsPayload: Equatable {
    case position(AprsPosition, comment: String, messaging: Bool)
    case micE(AprsPosition, speedKnots: Int, course: Int, status: String, comment: String)
    case object(name: String, alive: Bool, AprsPosition, comment: String)
    case message(addressee: String, text: String, id: String?)
    case ack(addressee: String, id: String)
    case reject(addressee: String, id: String)
    case status(String)
    case other(String)
}

public struct AprsPacket: Equatable {
    public var frame: Ax25Frame
    public var payload: AprsPayload

    public init(frame: Ax25Frame) {
        self.frame = frame
        self.payload = Aprs.decode(info: frame.info, destination: frame.destination.call)
    }

    public var position: AprsPosition? {
        switch payload {
        case .position(let p, _, _), .micE(let p, _, _, _, _), .object(_, _, let p, _): return p
        default: return nil
        }
    }
}

public enum Aprs {
    /// The Android app's tocall, so both apps show up the same on aprs.fi.
    public static let tocall = "APKVPA"
    public static let defaultPath = ["WIDE1-1", "WIDE2-1"]
    /// North American APRS frequency (the Android app's default beacon choice).
    public static let defaultFrequency: Float = 144.39

    // MARK: Decoding

    public static func decode(info: [UInt8], destination: String) -> AprsPayload {
        let text = String(decoding: info, as: UTF8.self)
        guard let type = text.first else { return .other("") }
        let body = Substring(text.dropFirst())
        switch type {
        case "!", "=":
            if let (pos, rest) = position(body) {
                return .position(pos, comment: String(rest), messaging: type == "=")
            }
        case "/", "@":
            if body.count > 7, let (pos, rest) = position(body.dropFirst(7)) {
                return .position(pos, comment: String(rest), messaging: type == "@")
            }
        case "`", "'":
            if let decoded = micE(info: Array(info.dropFirst()), destination: destination) { return decoded }
        case ";":
            if body.count > 17 {
                let name = String(body.prefix(9)).trimmingCharacters(in: .whitespaces)
                let alive = body[body.index(body.startIndex, offsetBy: 9)] == "*"
                if let (pos, rest) = position(body.dropFirst(17)) {
                    return .object(name: name, alive: alive, pos, comment: String(rest))
                }
            }
        case ")":
            if let end = body.prefix(10).firstIndex(where: { $0 == "!" || $0 == "_" }),
               let (pos, rest) = position(body[body.index(after: end)...]) {
                return .object(name: String(body[..<end]), alive: body[end] == "!", pos, comment: String(rest))
            }
        case ":":
            if let msg = message(body) { return msg }
        case ">":
            return .status(String(body))
        default:
            break
        }
        return .other(text)
    }

    /// Parses an uncompressed or compressed position; returns it and the text after it.
    static func position(_ s: Substring) -> (AprsPosition, Substring)? {
        guard let first = s.first else { return nil }
        if first.isNumber || first == " " {
            return uncompressed(s)
        }
        return compressed(s)
    }

    private static func uncompressed(_ s: Substring) -> (AprsPosition, Substring)? {
        let c = Array(s.prefix(19))
        guard c.count == 19 else { return nil }
        // Position ambiguity replaces trailing digits with spaces; treat them as zero.
        func num(_ range: Range<Int>) -> Double? {
            Double(String(c[range]).replacingOccurrences(of: " ", with: "0"))
        }
        guard let latDeg = num(0..<2), let latMin = num(2..<7),
              let lonDeg = num(9..<12), let lonMin = num(12..<17),
              latDeg <= 90, latMin < 60, lonDeg <= 180, lonMin < 60 else { return nil }
        var lat = latDeg + latMin / 60
        var lon = lonDeg + lonMin / 60
        switch c[7] { case "N": break; case "S": lat = -lat; default: return nil }
        switch c[17] { case "E": break; case "W": lon = -lon; default: return nil }
        let pos = AprsPosition(latitude: lat, longitude: lon, symbolTable: c[8], symbolCode: c[18])
        return (pos, s.dropFirst(19))
    }

    private static func compressed(_ s: Substring) -> (AprsPosition, Substring)? {
        let c = Array(s.prefix(13))
        guard c.count == 13,
              let y = base91(c[1...4]), let x = base91(c[5...8]) else { return nil }
        let lat = 90 - Double(y) / 380926
        let lon = -180 + Double(x) / 190463
        let pos = AprsPosition(latitude: lat, longitude: lon, symbolTable: c[0], symbolCode: c[9])
        return (pos, s.dropFirst(13))
    }

    static func base91<C: Collection>(_ chars: C) -> Int? where C.Element == Character {
        var v = 0
        for ch in chars {
            guard let a = ch.asciiValue, (33...123).contains(a) else { return nil }
            v = v * 91 + Int(a - 33)
        }
        return v
    }

    static func message(_ body: Substring) -> AprsPayload? {
        guard body.count >= 10, body[body.index(body.startIndex, offsetBy: 9)] == ":" else { return nil }
        let addressee = String(body.prefix(9)).trimmingCharacters(in: .whitespaces)
        var text = String(body.dropFirst(10))
        if text.hasPrefix("ack"), text.count <= 8 { return .ack(addressee: addressee, id: String(text.dropFirst(3))) }
        if text.hasPrefix("rej"), text.count <= 8 { return .reject(addressee: addressee, id: String(text.dropFirst(3))) }
        var id: String?
        if let brace = text.lastIndex(of: "{") {
            var raw = String(text[text.index(after: brace)...])
            if let close = raw.firstIndex(of: "}") { raw = String(raw[..<close]) } // reply-ack form {MM}AA
            if (1...5).contains(raw.count), raw.allSatisfy({ $0.isLetter || $0.isNumber }) {
                id = raw
                text = String(text[..<brace])
            }
        }
        return .message(addressee: addressee, text: text, id: id)
    }

    static let micEStatus = ["Emergency", "Priority", "Special", "Committed",
                             "Returning", "In Service", "En Route", "Off Duty"]

    static func micE(info: [UInt8], destination: String) -> AprsPayload? {
        let d = Array(destination.uppercased().utf8)
        guard d.count == 6, info.count >= 8 else { return nil }
        var digits: [Int] = []
        var msgBits = 0
        for (i, ch) in d.enumerated() {
            let digit: Int
            switch ch {
            case 0x30...0x39: digit = Int(ch - 0x30)
            case 0x41...0x4A: digit = Int(ch - 0x41); if i < 3 { msgBits |= 1 << (2 - i) }
            case 0x50...0x59: digit = Int(ch - 0x50); if i < 3 { msgBits |= 1 << (2 - i) }
            case 0x4B, 0x4C, 0x5A: digit = 0; if i < 3, ch != 0x4C { msgBits |= 1 << (2 - i) }
            default: return nil
            }
            digits.append(digit)
        }
        let north = (0x50...0x5A).contains(d[3])
        let lonOffset = (0x50...0x5A).contains(d[4])
        let west = (0x50...0x5A).contains(d[5])
        var lat = Double(digits[0] * 10 + digits[1])
            + (Double(digits[2] * 10 + digits[3]) + Double(digits[4] * 10 + digits[5]) / 100) / 60
        if !north { lat = -lat }

        var deg = Int(info[0]) - 28
        if lonOffset { deg += 100 }
        if (180...189).contains(deg) { deg -= 80 } else if (190...199).contains(deg) { deg -= 190 }
        var min = Int(info[1]) - 28
        if min >= 60 { min -= 60 }
        let hundredths = Int(info[2]) - 28
        guard (0...180).contains(deg), (0..<60).contains(min), (0..<100).contains(hundredths) else { return nil }
        var lon = Double(deg) + (Double(min) + Double(hundredths) / 100) / 60
        if west { lon = -lon }

        let sp = Int(info[3]) - 28, dc = Int(info[4]) - 28, se = Int(info[5]) - 28
        var speed = sp * 10 + dc / 10
        if speed >= 800 { speed -= 800 }
        var course = (dc % 10) * 100 + se
        if course >= 400 { course -= 400 }
        let pos = AprsPosition(latitude: lat, longitude: lon,
                               symbolTable: Character(UnicodeScalar(info[7])),
                               symbolCode: Character(UnicodeScalar(info[6])))
        let comment = String(decoding: info.dropFirst(8), as: UTF8.self)
        return .micE(pos, speedKnots: max(0, speed), course: max(0, course),
                     status: micEStatus[msgBits], comment: comment)
    }

    // MARK: Encoding

    /// A compressed, messaging-capable position report ("=" type), as the Android app sends.
    public static func positionReport(_ pos: AprsPosition, comment: String = "") -> [UInt8] {
        let y = Int((380926 * (90 - pos.latitude)).rounded(.down))
        let x = Int((190463 * (180 + pos.longitude)).rounded(.down))
        var s = "=" + String(pos.symbolTable) + base91String(y) + base91String(x) + String(pos.symbolCode)
        s += " sT" // no course/speed or altitude
        s += String(comment.prefix(40))
        return Array(s.utf8)
    }

    static func base91String(_ value: Int) -> String {
        var v = max(0, value)
        var chars = [Character](repeating: "!", count: 4)
        for i in (0..<4).reversed() {
            chars[i] = Character(UnicodeScalar(UInt8(33 + v % 91)))
            v /= 91
        }
        return String(chars)
    }

    /// A message with an id so the recipient acks it. `|`, `~` and `{` aren't allowed in text.
    public static func message(to: String, text: String, id: String?) -> [UInt8] {
        let clean = String(text.map { "|~{".contains($0) ? " " : $0 }.prefix(67))
        var s = ":" + addressee(to) + ":" + clean
        if let id { s += "{" + id }
        return Array(s.utf8)
    }

    public static func ack(to: String, id: String) -> [UInt8] {
        Array((":" + addressee(to) + ":ack" + id).utf8)
    }

    static func addressee(_ call: String) -> String {
        let up = String(call.uppercased().prefix(9))
        return up.padding(toLength: 9, withPad: " ", startingAt: 0)
    }
}
