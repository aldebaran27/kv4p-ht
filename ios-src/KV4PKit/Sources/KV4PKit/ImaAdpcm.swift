// IMA ADPCM, ported line for line from the Android app's ImaAdpcm.java so the
// iPhone app produces and accepts exactly the same blocks as the firmware.
//
// Block layout (mono IMA WAV): int16 LE first sample, uint8 step index,
// uint8 reserved (0), then 4-bit codes, low nibble first.

public enum ImaAdpcm {
    static let indexTable: [Int] = [
        -1, -1, -1, -1, 2, 4, 6, 8,
        -1, -1, -1, -1, 2, 4, 6, 8,
    ]

    static let stepTable: [Int] = [
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
        19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
        50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
        130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
        337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
        876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
        2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
        5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
        15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
    ]

    public static func encodedSize(samples: Int) -> Int { 4 + samples / 2 }

    /// Stateful encoder: the step index carries over from block to block.
    public struct Encoder {
        private var stepIndex = 0
        public init() {}

        public mutating func encodeBlock(_ pcm: ArraySlice<Int16>) -> [UInt8] {
            guard let first = pcm.first else { return [] }
            var state = (predictor: Int(first), index: stepIndex)
            let out = ImaAdpcm.encode(pcm, state: &state)
            stepIndex = state.index
            return out
        }

        public mutating func reset() { stepIndex = 0 }
    }

    static func encode(_ pcm: ArraySlice<Int16>, state: inout (predictor: Int, index: Int)) -> [UInt8] {
        guard let first = pcm.first else { return [] }
        state.predictor = Int(first)
        var out: [UInt8] = []
        out.reserveCapacity(encodedSize(samples: pcm.count) + 1)
        out.append(UInt8(truncatingIfNeeded: state.predictor))
        out.append(UInt8(truncatingIfNeeded: state.predictor >> 8))
        out.append(UInt8(truncatingIfNeeded: state.index))
        out.append(0)

        var highNibble = false
        var packed = 0
        for sample in pcm.dropFirst() {
            let code = encodeNibble(sample, &state)
            if !highNibble {
                packed = code & 0x0F
                highNibble = true
            } else {
                out.append(UInt8(truncatingIfNeeded: packed | (code << 4)))
                highNibble = false
            }
        }
        if highNibble {
            out.append(UInt8(truncatingIfNeeded: packed))
        }
        return out
    }

    /// Decodes one block into at most `maxSamples` samples.
    public static func decodeBlock<C: Collection>(_ adpcm: C, maxSamples: Int) -> [Int16]
    where C.Element == UInt8 {
        let bytes = Array(adpcm)
        guard bytes.count >= 4, maxSamples > 0 else { return [] }
        let first = Int16(bitPattern: UInt16(bytes[0]) | (UInt16(bytes[1]) << 8))
        var state = (predictor: Int(first), index: clampIndex(Int(bytes[2])))
        var pcm: [Int16] = [first]
        pcm.reserveCapacity(maxSamples)
        var i = 4
        while i < bytes.count && pcm.count < maxSamples {
            let packed = Int(bytes[i])
            decodeNibble(packed & 0x0F, &state)
            pcm.append(Int16(state.predictor))
            if pcm.count >= maxSamples { break }
            decodeNibble((packed >> 4) & 0x0F, &state)
            pcm.append(Int16(state.predictor))
            i += 1
        }
        return pcm
    }

    private static func encodeNibble(_ sample: Int16, _ state: inout (predictor: Int, index: Int)) -> Int {
        let step = stepTable[state.index]
        let diff = Int(sample) - state.predictor
        // Java integer division truncates toward zero; Swift's does too.
        let magnitude = min(7, abs(diff) * 4 / step)
        let code = magnitude | (diff < 0 ? 8 : 0)
        let delta = step * (2 * magnitude + 1) / 8
        state.predictor = clampInt16(state.predictor + (diff < 0 ? -delta : delta))
        state.index = clampIndex(state.index + indexTable[code])
        return code
    }

    private static func decodeNibble(_ code: Int, _ state: inout (predictor: Int, index: Int)) {
        let step = stepTable[state.index]
        var delta = step >> 3
        if code & 4 != 0 { delta += step }
        if code & 2 != 0 { delta += step >> 1 }
        if code & 1 != 0 { delta += step >> 2 }
        state.predictor = clampInt16(state.predictor + ((code & 8) != 0 ? -delta : delta))
        state.index = clampIndex(state.index + indexTable[code & 0x0F])
    }

    private static func clampInt16(_ v: Int) -> Int { max(Int(Int16.min), min(Int(Int16.max), v)) }
    private static func clampIndex(_ v: Int) -> Int { max(0, min(88, v)) }
}
