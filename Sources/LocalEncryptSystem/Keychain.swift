import Foundation
import LocalEncryptCore

#if os(macOS)
import Security

/// Small wrapper around the macOS Keychain (generic password items in the login keychain).
public enum Keychain {
    public static let identityService = "com.localencrypt.identity"
    public static let diskService = "com.localencrypt.disk"
    public static let vaultService = "com.localencrypt.vault"

    static func error(_ status: OSStatus, _ what: String) -> LocalEncryptError {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "error \(status)"
        if status == errSecUserCanceled || status == errSecAuthFailed {
            return .system("Keychain access for \(what) was denied or cancelled.")
        }
        return .system("Keychain error while \(what): \(message)")
    }

    /// Stores (or replaces) a secret.
    public static func setSecret(_ secret: Data, service: String, account: String, label: String,
                                 description: String, generic: Data? = nil) throws {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecValueData as String] = secret
        add[kSecAttrLabel as String] = label
        add[kSecAttrDescription as String] = description
        if let generic { add[kSecAttrGeneric as String] = generic }
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw error(status, "saving \(label)") }
    }

    /// Reads a secret, or nil if there is none.
    public static func secret(service: String, account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw error(status, "reading a saved secret") }
        return result as? Data
    }

    public static func deleteSecret(service: String, account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// Attributes (no secrets) of every item in a service.
    static func attributes(service: String) throws -> [[String: Any]] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess else { throw error(status, "listing saved keys") }
        return (result as? [[String: Any]]) ?? []
    }

    // MARK: Passwords for disks and vaults

    public static func savePassword(_ password: String, service: String, account: String, label: String) throws {
        try setSecret(Data(password.utf8), service: service, account: account, label: label,
                      description: "LocalEncrypt password")
    }

    public static func password(service: String, account: String) throws -> String? {
        guard let data = try secret(service: service, account: account) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public static func hasPassword(service: String, account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        return SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess
    }
}

/// Stores private keys in the login Keychain. The public key, name and creation date are kept
/// in the item's attributes so keys can be listed without unlocking their secrets.
public final class KeychainIdentityStore: IdentityStore {
    struct Info: Codable {
        var name: String
        var publicKey: String
        var created: Date
    }

    public init() {}

    public func list() throws -> [StoredIdentity] {
        let items = try Keychain.attributes(service: Keychain.identityService)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return items.compactMap { attrs -> StoredIdentity? in
            guard let account = attrs[kSecAttrAccount as String] as? String,
                  let generic = attrs[kSecAttrGeneric as String] as? Data,
                  let info = try? decoder.decode(Info.self, from: generic) else { return nil }
            return StoredIdentity(id: account, name: info.name, publicKey: info.publicKey, created: info.created)
        }
        .sorted { $0.created < $1.created }
    }

    public func identity(id: String) throws -> Identity {
        guard let data = try Keychain.secret(service: Keychain.identityService, account: id),
              let text = String(data: data, encoding: .utf8) else {
            throw LocalEncryptError.invalidParameter("Key \(id) is not in the Keychain.")
        }
        return try Identity(string: text)
    }

    public func add(_ identity: Identity, name: String) throws -> StoredIdentity {
        let pub = identity.recipient.stringValue
        if let existing = try list().first(where: { $0.publicKey == pub }) {
            return existing
        }
        let id = UUID().uuidString
        let info = Info(name: name, publicKey: pub, created: Date())
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        try Keychain.setSecret(
            Data(identity.stringValue.utf8),
            service: Keychain.identityService,
            account: id,
            label: "LocalEncrypt key: \(name)",
            description: "LocalEncrypt private key",
            generic: try encoder.encode(info)
        )
        return StoredIdentity(id: id, name: name, publicKey: pub, created: info.created)
    }

    public func delete(id: String) throws {
        Keychain.deleteSecret(service: Keychain.identityService, account: id)
    }
}
#endif

/// The identity store appropriate for this platform.
public enum IdentityStores {
    public static func makeDefault() -> IdentityStore {
        if let path = ProcessInfo.processInfo.environment["LOCALENCRYPT_KEYSTORE"], !path.isEmpty {
            return FileIdentityStore(fileURL: URL(fileURLWithPath: path))
        }
        #if os(macOS)
        return KeychainIdentityStore()
        #else
        return FileIdentityStore(fileURL: ConfigurationStore.shared.directory.appendingPathComponent("identities.json"))
        #endif
    }
}
