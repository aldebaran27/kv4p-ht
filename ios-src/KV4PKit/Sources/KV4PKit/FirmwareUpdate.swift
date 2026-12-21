#if canImport(CryptoKit)
import CryptoKit
#endif
import Foundation

/// Sends a firmware image over the protocol link, as the firmware's otaUpdate.h
/// expects: QUERY, BEGIN(size, SHA-256), DATA chunks in order (each acknowledged
/// with the next offset), FINISH. Mirrors the Android FirmwareOtaController.
public final class FirmwareUpdate {
    public enum Op: UInt8 { case query = 0, begin = 1, data = 2, finish = 3, abort = 4 }
    public enum Status: UInt8 {
        case ok = 0, notAuthorized = 1, busy = 2, badRequest = 3, tooLarge = 4
        case outOfOrder = 5, flashError = 6, verifyFailed = 7, timeout = 8
    }

    public enum Problem: Equatable {
        /// The radio's firmware doesn't support updates over the link (update by USB once).
        case unsupported
        /// The link isn't encrypted: pair this phone first.
        case notAuthorized
        /// The radio is transmitting or another phone is updating it.
        case busy
        case tooLarge
        /// The radio rejected the image (wrong file, or damaged on the way). Nothing changed.
        case verifyFailed
        case flashError
        case timeout
        case disconnected
    }

    static let replyTimeout: Double = 5
    static let finishTimeout: Double = 15
    static let maxRetries = 3

    private enum Stage { case query, begin, data, finish }

    private let send: ([UInt8]) -> Void
    private let onProgress: (Int) -> Void
    private let onFinished: () -> Void
    private let onFailed: (Problem) -> Void
    private var image: [UInt8]?
    private var stage = Stage.query
    private var offset = 0
    private var chunk = 0
    private var retries = 0
    private var lastPercent = -1
    private var lastPayload: [UInt8] = []
    private var deadline: Double = 0
    private var lastTimeout: Double = 0

    public init(send: @escaping ([UInt8]) -> Void, onProgress: @escaping (Int) -> Void,
                onFinished: @escaping () -> Void, onFailed: @escaping (Problem) -> Void) {
        self.send = send
        self.onProgress = onProgress
        self.onFinished = onFinished
        self.onFailed = onFailed
    }

    public var isActive: Bool { image != nil }

    /// A quick check that a file is an ESP32 app image before sending it.
    public static func looksLikeAppImage(_ bytes: [UInt8]) -> Bool {
        bytes.count >= 36 && bytes[0] == 0xE9 && Array(bytes[32..<36]) == [0x32, 0x54, 0xCD, 0xAB]
    }

    public func start(_ firmware: [UInt8], now: Double) {
        guard !firmware.isEmpty else { return onFailed(.verifyFailed) }
        image = firmware
        offset = 0
        retries = 0
        lastPercent = -1
        stage = .query
        transmit([Op.query.rawValue], timeout: Self.replyTimeout, now: now)
    }

    public func abort() {
        guard image != nil else { return }
        send([Op.abort.rawValue])
        image = nil
    }

    func disconnected() {
        guard image != nil else { return }
        image = nil
        onFailed(.disconnected)
    }

    func tick(now: Double) {
        guard image != nil, now > deadline else { return }
        if stage == .query { return fail(.unsupported) } // old firmware ignores the command
        retries += 1
        if retries > Self.maxRetries { return fail(.timeout) }
        transmit(lastPayload, timeout: lastTimeout, now: now) // a dropped frame: send it again
    }

    func handleReply(_ p: [UInt8], now: Double) {
        guard let image, p.count >= 2, let op = Op(rawValue: p[0]) else { return }
        let status = Status(rawValue: p[1]) ?? .badRequest
        if status == .timeout && stage == .data { return fail(.timeout) }
        switch (stage, op) {
        case (.query, .query):
            guard status == .ok, p.count >= 8 else { return fail(problem(status)) }
            chunk = Int(p[2]) | Int(p[3]) << 8
            let slot = Int(u32(p, 4))
            guard chunk > 0 else { return fail(.unsupported) }
            guard image.count <= slot else { return fail(.tooLarge) }
            stage = .begin
            var begin: [UInt8] = [Op.begin.rawValue]
            begin += le32(UInt32(image.count))
            begin += Self.sha256(image)
            transmit(begin, timeout: Self.replyTimeout, now: now)
        case (.begin, .begin):
            guard status == .ok else { return fail(problem(status)) }
            stage = .data
            sendChunk(now: now)
        case (.data, .data):
            guard p.count >= 6 else { return }
            let next = Int(u32(p, 2))
            if status == .outOfOrder, next <= image.count {
                offset = next // the radio says where to continue from
                return sendChunk(now: now)
            }
            guard status == .ok, next > offset, next <= image.count else { return fail(problem(status)) }
            offset = next
            retries = 0
            let percent = offset * 100 / image.count
            if percent != lastPercent {
                lastPercent = percent
                onProgress(percent)
            }
            if offset == image.count {
                stage = .finish
                transmit([Op.finish.rawValue], timeout: Self.finishTimeout, now: now)
            } else {
                sendChunk(now: now)
            }
        case (.finish, .finish):
            guard status == .ok else { return fail(problem(status)) }
            self.image = nil
            onFinished()
        default:
            break
        }
    }

    private func sendChunk(now: Double) {
        guard let image else { return }
        let n = min(chunk, image.count - offset)
        transmit([Op.data.rawValue] + le32(UInt32(offset)) + Array(image[offset..<(offset + n)]),
                 timeout: Self.replyTimeout, now: now)
    }

    private func transmit(_ payload: [UInt8], timeout: Double, now: Double) {
        lastPayload = payload
        lastTimeout = timeout
        deadline = now + timeout
        send(payload)
    }

    private func fail(_ problem: Problem) {
        guard image != nil else { return }
        abort()
        onFailed(problem)
    }

    private func problem(_ s: Status) -> Problem {
        switch s {
        case .notAuthorized: return .notAuthorized
        case .busy: return .busy
        case .tooLarge: return .tooLarge
        case .flashError: return .flashError
        case .timeout: return .timeout
        default: return .verifyFailed
        }
    }

    static func sha256(_ data: [UInt8]) -> [UInt8] {
        #if canImport(CryptoKit)
        return Array(SHA256.hash(data: data))
        #else
        return []
        #endif
    }

    private func u32(_ p: [UInt8], _ i: Int) -> UInt32 {
        UInt32(p[i]) | UInt32(p[i + 1]) << 8 | UInt32(p[i + 2]) << 16 | UInt32(p[i + 3]) << 24
    }

    private func le32(_ v: UInt32) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8(v >> 24)]
    }
}
