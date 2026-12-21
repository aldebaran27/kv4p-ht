import Foundation
import KV4PKit
import Security

/// Pairing keys (one per radio name), kept in the Keychain, readable only on
/// this device after first unlock.
@MainActor
final class KeyStore: ObservableObject {
    /// Bumped when link keys change, so views refresh.
    @Published private(set) var linkKeysVersion = 0

    private static let service = "com.kv4p.ht.keys"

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
