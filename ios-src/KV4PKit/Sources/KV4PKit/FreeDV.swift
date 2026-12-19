import Codec2

/// Codec2 at 1300 bit/s, as the radio's FreeDV 2400B mode carries it:
/// 320 samples of 8 kHz audio <-> one 7-byte frame (52 bits) every 40 ms.
public final class Codec2Voice {
    public static let samplesPerFrame = 320
    public static let frameBytes = 7
    private let state: OpaquePointer

    public init?() {
        guard let s = codec2_create(CODEC2_MODE_1300) else { return nil }
        guard codec2_samples_per_frame(s) == Int32(Codec2Voice.samplesPerFrame),
              codec2_bytes_per_frame(s) == Int32(Codec2Voice.frameBytes) else {
            codec2_destroy(s)
            return nil
        }
        state = s
    }

    deinit { codec2_destroy(state) }

    public func encode(_ pcm: [Int16]) -> [UInt8] {
        precondition(pcm.count == Codec2Voice.samplesPerFrame)
        var input = pcm
        var out = [UInt8](repeating: 0, count: Codec2Voice.frameBytes)
        codec2_encode(state, &out, &input)
        return out
    }

    public func decode(_ frame: [UInt8]) -> [Int16] {
        precondition(frame.count == Codec2Voice.frameBytes)
        var input = frame
        var out = [Int16](repeating: 0, count: Codec2Voice.samplesPerFrame)
        codec2_decode(state, &out, &input)
        return out
    }
}

/// Turns 16 kHz microphone blocks into Codec2 frames and back, the way the
/// Android app does: average sample pairs down to 8 kHz on transmit, repeat
/// each sample to get back to 16 kHz on receive.
public final class FreeDvVoicePath {
    private let codec: Codec2Voice
    private var pending: Int16?
    private var frame: [Int16] = []

    public init?() {
        guard let c = Codec2Voice() else { return nil }
        codec = c
        frame.reserveCapacity(Codec2Voice.samplesPerFrame)
    }

    public func reset() {
        pending = nil
        frame.removeAll(keepingCapacity: true)
    }

    /// Feeds 16 kHz samples; returns any complete 7-byte frames.
    public func encode16k<C: Collection>(_ samples: C) -> [[UInt8]] where C.Element == Int16 {
        var frames: [[UInt8]] = []
        for s in samples {
            guard let first = pending else { pending = s; continue }
            pending = nil
            frame.append(Int16((Int(first) + Int(s)) / 2))
            if frame.count == Codec2Voice.samplesPerFrame {
                frames.append(codec.encode(frame))
                frame.removeAll(keepingCapacity: true)
            }
        }
        return frames
    }

    /// Decodes one frame to 640 samples at 16 kHz.
    public func decode16k(_ frame: [UInt8]) -> [Int16] {
        codec.decode(frame).flatMap { [$0, $0] }
    }
}
