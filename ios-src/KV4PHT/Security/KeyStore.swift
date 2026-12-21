import Foundation
import KV4PKit
import Security

/// Pairing keys (one per radio name) and the on-air group key, kept in the
/// Keychain, readable only on this device after first unlock.
@MainActor
final class KeyStore: ObservableObject {
    @Published private(set) var airKeys: AirKeys?
    @Published private(set) var airFingerprint: String?
    @Published var airEncryptionEnabled = UserDefaults.standard.bool(forKey: "airEncryption") {
        didSet { UserDefaults.standard.set(airEncryptionEnabled, forKey: "airEncryption") }
    }
    /// Bumped when link keys change, so views refresh.
    @Published private(set) var linkKeysVersion = 0

    private static let service = "com.kv4p.ht.keys"
    private static let groupAccount = "air-group-key"

    init() {
        if let key = Self.read(Self.groupAccount) { setGroupKeyBytes(key) }
        if airKeys == nil { airEncryptionEnabled = false }
    }

    // MARK: Link keys

    func linkKey(for radioName: String) -> [UInt8]? { Self.read("link:" + radioName) }

    func linkKeyFingerprint(for radioName: String) -> String? {
        linkKey(for: radioName).map(LinkCrypto.fingerprint)
    }

    /// Saves the key agreed by Bluetooth pairing.
    func saveLinkKey(_ key: [UInt8], for radioName: String) {
        guard key.count == 32 else { return }
        Self.write(key, "link:" + radioName)
        linkKeysVersion += 1
    }

    /// Whether this phone asks the radio to refuse unpaired Bluetooth connections.
    func requireEncryption(for radioName: String) -> Bool {
        UserDefaults.standard.bool(forKey: "requireLinkEncryption:" + radioName)
    }

    func setRequireEncryption(_ on: Bool, for radioName: String) {
        UserDefaults.standard.set(on, forKey: "requireLinkEncryption:" + radioName)
        linkKeysVersion += 1
    }

    func removeLinkKey(for radioName: String) {
        Self.delete("link:" + radioName)
        linkKeysVersion += 1
    }

    // MARK: Group key

    /// A generated key (43 characters) or a passphrase. Passphrases take about half a second.
    func setGroupKey(_ secret: String) async -> Bool {
        let key = await Task.detached(priority: .userInitiated) { AirKeys.deriveGroupKey(secret) }.value
        guard let key else { return false }
        Self.write(key, Self.groupAccount)
        setGroupKeyBytes(key)
        return true
    }

    func clearGroupKey() {
        Self.delete(Self.groupAccount)
        airKeys = nil
        airFingerprint = nil
        airEncryptionEnabled = false
    }

    private func setGroupKeyBytes(_ key: [UInt8]) {
        airKeys = AirKeys(groupKey: key)
        airFingerprint = airKeys?.fingerprint
    }

    /// Keys to encrypt outgoing digital traffic with, if on-air encryption is on.
    var outgoingAirKeys: AirKeys? { airEncryptionEnabled ? airKeys : nil }

    // MARK: Keychain

    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    private static func read(_ account: String) -> [UInt8]? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return Array(data)
    }

    private static func write(_ bytes: [UInt8], _ account: String) {
        delete(account)
        var q = query(account)
        q[kSecValueData as String] = Data(bytes)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }

    private static func delete(_ account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }
}
