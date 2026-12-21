// kv4p HT link encryption, matching the Android app and firmware
// (tools/crypto_vectors.py is the shared reference).
//
// Link (phone <-> radio):
//   keys    = HKDF-SHA256(ikm=linkKey, salt=hostNonce||deviceNonce, info="kv4p link v1", L=96)
//             -> hostToDevice | deviceToHost | confirm
//   confirm = HMAC-SHA256(confirmKey, "kv4p device confirm v1")[0:16]
//   frame   = seq(u64 LE) || AES-256-GCM(key, nonce=00000000||seq(u64 LE), aad="")

#if canImport(CryptoKit)
import CryptoKit
import Foundation

public enum LinkCrypto {
    public static let keyLength = 32
    public static let nonceLength = 16
    public static let confirmLength = 16
    public enum Status: UInt8 { case ok = 0, noKey = 1, refused = 2, storageError = 3 }

    public struct SessionKeys {
        public let hostToDevice: SymmetricKey
        public let deviceToHost: SymmetricKey
        public let confirm: [UInt8]
    }

    public static func randomBytes(_ count: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "No secure random source")
        return bytes
    }

    public static func deriveSessionKeys(linkKey: [UInt8], hostNonce: [UInt8], deviceNonce: [UInt8]) -> SessionKeys? {
        guard linkKey.count == keyLength, hostNonce.count == nonceLength, deviceNonce.count == nonceLength else {
            return nil
        }
        let okm = hkdf(ikm: linkKey, salt: hostNonce + deviceNonce, info: Array("kv4p link v1".utf8), length: 96)
        let confirmKey = Array(okm[64..<96])
        let confirm = Array(hmac(key: confirmKey, Array("kv4p device confirm v1".utf8)).prefix(confirmLength))
        return SessionKeys(hostToDevice: SymmetricKey(data: okm[0..<32]),
                           deviceToHost: SymmetricKey(data: okm[32..<64]),
                           confirm: confirm)
    }

    /// RFC 5869 HKDF-SHA256; empty salt means 32 zero bytes.
    public static func hkdf(ikm: [UInt8], salt: [UInt8]?, info: [UInt8], length: Int) -> [UInt8] {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm),
                                         salt: salt ?? [], info: info, outputByteCount: length)
        return key.withUnsafeBytes { Array($0) }
    }

    public static func hmac(key: [UInt8], _ parts: [UInt8]...) -> [UInt8] {
        var mac = HMAC<SHA256>(key: SymmetricKey(data: key))
        for p in parts { mac.update(data: p) }
        return Array(mac.finalize())
    }

    /// Constant-time comparison.
    public static func equal(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }
}

/// AES-256-GCM framing for one link session, with the firmware's 64-frame replay window.
public final class LinkCipher {
    public static let overhead = 8 + 16
    private let txKey: SymmetricKey
    private let rxKey: SymmetricKey
    private var txSeq: UInt64 = 0
    private var rxHighest: UInt64 = 0
    private var rxBitmap: UInt64 = 0

    public init(txKey: SymmetricKey, rxKey: SymmetricKey) {
        self.txKey = txKey
        self.rxKey = rxKey
    }

    /// For tests: start the send counter so the next frame uses `next`.
    init(txKey: SymmetricKey, rxKey: SymmetricKey, nextTxSeq: UInt64) {
        self.txKey = txKey
        self.rxKey = rxKey
        self.txSeq = nextTxSeq - 1
    }

    public func seal(_ plaintext: [UInt8]) -> [UInt8] {
        txSeq += 1
        let seqBytes = LinkCipher.le64(txSeq)
        let nonce = try! AES.GCM.Nonce(data: [0, 0, 0, 0] + seqBytes)
        let box = try! AES.GCM.seal(plaintext, using: txKey, nonce: nonce)
        return seqBytes + Array(box.ciphertext) + Array(box.tag)
    }

    /// Returns nil for malformed, replayed or forged frames.
    public func open(_ frame: [UInt8]) -> [UInt8]? {
        guard frame.count >= LinkCipher.overhead else { return nil }
        var seq: UInt64 = 0
        for i in (0..<8).reversed() { seq = (seq << 8) | UInt64(frame[i]) }
        guard replayCheck(seq),
              let nonce = try? AES.GCM.Nonce(data: [0, 0, 0, 0] + Array(frame[0..<8])),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: frame[8..<(frame.count - 16)],
                                               tag: frame[(frame.count - 16)...]),
              let plain = try? AES.GCM.open(box, using: rxKey) else { return nil }
        replayAccept(seq)
        return Array(plain)
    }

    private func replayCheck(_ seq: UInt64) -> Bool {
        if seq == 0 { return false }
        if seq > rxHighest { return true }
        let offset = rxHighest - seq
        if offset >= 64 { return false }
        return (rxBitmap >> offset) & 1 == 0
    }

    private func replayAccept(_ seq: UInt64) {
        if seq > rxHighest {
            let shift = seq - rxHighest
            rxBitmap = shift >= 64 ? 0 : (rxBitmap << shift)
            rxBitmap |= 1
            rxHighest = seq
        } else {
            rxBitmap |= 1 << (rxHighest - seq)
        }
    }

    static func le64(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8((v >> (8 * UInt64($0))) & 0xFF) } }
}

extension LinkCrypto {
    /// Short code identifying a key without revealing it, e.g. "9636-5000".
    public static func fingerprint(_ key: [UInt8]) -> String {
        let mac = hmac(key: key, Array("kv4p key fingerprint".utf8))
        let hex = mac.prefix(4).map { String(format: "%02X", $0) }.joined()
        return String(hex.prefix(4)) + "-" + String(hex.suffix(4))
    }
}

/// Bluetooth pairing crypto, matching the firmware's linkPairing.h and
/// tools/crypto_vectors.py (P-256 ECDH, commit/reveal, four-step colour/blink check).
public enum LinkPairing {
    public static let pubLength = 65
    public enum Op: UInt8 { case commit = 1, reveal = 2, confirm = 3, cancel = 4 }
    public enum Reply: UInt8 { case key = 1, showing = 2, result = 3 }
    public enum Status: UInt8 {
        case ok = 0, windowClosed = 1, busy = 2, badRequest = 3, rejected = 4
        case buttonRequired = 5, storageError = 6, timeout = 7
    }
    public static let colourNames = ["Red", "Green", "Blue", "Yellow", "Purple", "White"]

    public struct Keys {
        public let linkKey: [UInt8]
        let sasKey: [UInt8]
        let confirmKey: [UInt8]
    }

    public static func commit(hostPub: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: Array("kv4p pair commit v1".utf8) + hostPub))
    }

    /// ECDH x-coordinate with the peer's 65-byte public key; nil if it isn't a valid point.
    public static func sharedSecret(_ own: P256.KeyAgreement.PrivateKey, peerPub: [UInt8]) -> [UInt8]? {
        guard peerPub.count == pubLength, peerPub.first == 0x04,
              let peer = try? P256.KeyAgreement.PublicKey(x963Representation: peerPub),
              let secret = try? own.sharedSecretFromKeyAgreement(with: peer) else { return nil }
        return secret.withUnsafeBytes { Array($0) }
    }

    public static func deriveKeys(shared: [UInt8], hostPub: [UInt8], devicePub: [UInt8]) -> Keys {
        let okm = LinkCrypto.hkdf(ikm: shared, salt: hostPub + devicePub, info: Array("kv4p pair v1".utf8), length: 96)
        return Keys(linkKey: Array(okm[0..<32]), sasKey: Array(okm[32..<64]), confirmKey: Array(okm[64..<96]))
    }

    /// Four colours (0..5), the same ones the radio's LED flashes.
    public static func colours(_ keys: Keys) -> [UInt8] {
        let mac = LinkCrypto.hmac(key: keys.sasKey, Array("kv4p pair sas v1".utf8))
        let n = ((Int(mac[0]) << 8) | Int(mac[1])) % 1296
        return [n / 216 % 6, n / 36 % 6, n / 6 % 6, n % 6].map(UInt8.init)
    }

    public static func hostConfirm(_ keys: Keys) -> [UInt8] {
        Array(LinkCrypto.hmac(key: keys.confirmKey, Array("kv4p pair host confirm v1".utf8)).prefix(16))
    }
}

#endif
