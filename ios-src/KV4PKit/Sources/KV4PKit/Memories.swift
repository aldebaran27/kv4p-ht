import Foundation

/// A saved channel, with the same fields as the Android app's ChannelMemory.
public struct ChannelMemory: Codable, Identifiable, Equatable, Hashable {
    public enum Offset: Int, Codable, CaseIterable {
        case none = 0, down = 1, up = 2
    }

    public var id: Int32
    public var name: String
    /// Receive frequency in MHz.
    public var frequency: Double
    public var offset: Offset
    public var offsetKhz: Int
    /// Index into `Tones.all` (0 = none).
    public var txTone: UInt8
    public var rxTone: UInt8
    /// Optional group name; empty means ungrouped.
    public var group: String
    public var skipDuringScan: Bool

    public init(id: Int32, name: String, frequency: Double, offset: Offset = .none,
                offsetKhz: Int = 600, txTone: UInt8 = 0, rxTone: UInt8 = 0,
                group: String = "", skipDuringScan: Bool = false) {
        self.id = id
        self.name = name
        self.frequency = frequency
        self.offset = offset
        self.offsetKhz = offsetKhz
        self.txTone = txTone
        self.rxTone = rxTone
        self.group = group
        self.skipDuringScan = skipDuringScan
    }

    /// Transmit frequency in MHz after the repeater offset.
    public var txFrequency: Double {
        switch offset {
        case .none: return frequency
        case .down: return frequency - Double(offsetKhz) / 1000
        case .up: return frequency + Double(offsetKhz) / 1000
        }
    }

    public var frequencyText: String { String(format: "%.4f", frequency) }
}

/// Picks the next channel to scan, like RadioAudioService.nextScan(): the first
/// memory after the current one that isn't skipped and the radio can tune.
public enum MemoryScanner {
    /// The firmware's squelch is 0 when open; scanning needs it closed to tell
    /// busy from quiet channels (RadioAudioService.DEFAULT_SCAN_SQUELCH).
    public static let defaultScanSquelch: UInt8 = 7
    /// How long a channel must stay squelched before moving on.
    public static let squelchedAdvanceDelay: Double = 0.25

    public static func next(after currentId: Int32?, in memories: [ChannelMemory],
                            tunable: ClosedRange<Double>) -> ChannelMemory? {
        guard !memories.isEmpty else { return nil }
        let currentIndex = memories.firstIndex { $0.id == currentId } ?? -1
        for step in 1...memories.count {
            let candidate = memories[(currentIndex + step) % memories.count]
            if !candidate.skipDuringScan && tunable.contains(candidate.frequency) {
                return candidate
            }
        }
        return nil
    }
}

/// Reads and writes memories as CSV in the column layout CHIRP uses, so channel
/// lists can be shared with other radios and apps.
public enum MemoryCSV {
    static let header = ["Location", "Name", "Frequency", "Duplex", "Offset", "Tone",
                         "rToneFreq", "cToneFreq", "Mode", "Skip", "Comment"]

    public static func export(_ memories: [ChannelMemory]) -> String {
        var lines = [header.joined(separator: ",")]
        for (i, m) in memories.enumerated() {
            let duplex = m.offset == .none ? "" : (m.offset == .up ? "+" : "-")
            let toneMode: String
            switch (m.txTone, m.rxTone) {
            case (0, _): toneMode = ""
            case (_, 0): toneMode = "Tone"
            default: toneMode = "TSQL"
            }
            let tx = m.txTone == 0 ? "88.5" : Tones.name(m.txTone)
            let rx = m.rxTone == 0 ? tx : Tones.name(m.rxTone)
            let fields = [
                String(i + 1), quote(m.name), String(format: "%.6f", m.frequency), duplex,
                String(format: "%.6f", Double(m.offsetKhz) / 1000), toneMode, tx, rx, "FM",
                m.skipDuringScan ? "S" : "", quote(m.group),
            ]
            lines.append(fields.joined(separator: ","))
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// Parses CHIRP-style CSV. Rows without a usable frequency are skipped.
    /// The Comment column is used as the group name.
    public static func parse(_ text: String, firstId: Int32) -> [ChannelMemory] {
        let rows = text.split(whereSeparator: \.isNewline).map { splitRow(String($0)) }
        guard let head = rows.first else { return [] }
        func col(_ name: String) -> Int? { head.firstIndex { $0.caseInsensitiveCompare(name) == .orderedSame } }
        guard let freqCol = col("Frequency") else { return [] }
        let nameCol = col("Name"), duplexCol = col("Duplex"), offsetCol = col("Offset")
        let toneCol = col("Tone"), rToneCol = col("rToneFreq"), cToneCol = col("cToneFreq")
        let skipCol = col("Skip"), commentCol = col("Comment")

        var result: [ChannelMemory] = []
        var nextId = firstId
        for row in rows.dropFirst() {
            func field(_ c: Int?) -> String { c.flatMap { $0 < row.count ? row[$0] : nil } ?? "" }
            guard let freq = Double(field(freqCol)), freq > 0 else { continue }
            var m = ChannelMemory(id: nextId, name: field(nameCol), frequency: freq)
            switch field(duplexCol) {
            case "+": m.offset = .up
            case "-": m.offset = .down
            default: m.offset = .none
            }
            if let off = Double(field(offsetCol)), off > 0 { m.offsetKhz = Int((off * 1000).rounded()) }
            let mode = field(toneCol)
            if mode == "Tone" || mode == "TSQL" { m.txTone = toneIndex(field(rToneCol)) }
            if mode == "TSQL" { m.rxTone = toneIndex(field(cToneCol)) }
            m.skipDuringScan = field(skipCol) == "S"
            m.group = field(commentCol)
            result.append(m)
            nextId += 1
        }
        return result
    }

    static func toneIndex(_ text: String) -> UInt8 {
        guard let value = Double(text) else { return 0 }
        for (i, name) in Tones.all.enumerated() where i > 0 {
            if let t = Double(name), abs(t - value) < 0.05 { return UInt8(i) }
        }
        return 0
    }

    private static func quote(_ s: String) -> String {
        s.contains(",") || s.contains("\"") ? "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\"" : s
    }

    static func splitRow(_ line: String) -> [String] {
        var fields: [String] = []
        var current = ""
        var inQuotes = false
        var chars = Array(line)[...]
        while let c = chars.popFirst() {
            if inQuotes {
                if c == "\"" {
                    if chars.first == "\"" { current.append("\""); chars.removeFirst() } else { inQuotes = false }
                } else {
                    current.append(c)
                }
            } else if c == "\"" {
                inQuotes = true
            } else if c == "," {
                fields.append(current.trimmingCharacters(in: .whitespaces))
                current = ""
            } else {
                current.append(c)
            }
        }
        fields.append(current.trimmingCharacters(in: .whitespaces))
        return fields
    }
}
