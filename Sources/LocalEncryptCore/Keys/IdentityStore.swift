import Foundation

/// A stored private key with a friendly name.
public struct StoredIdentity: Identifiable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var publicKey: String
    public var created: Date

    public init(id: String, name: String, publicKey: String, created: Date) {
        self.id = id
        self.name = name
        self.publicKey = publicKey
        self.created = created
    }

    public var fingerprint: String {
        (try? Recipient(string: publicKey))?.fingerprint ?? "?"
    }
}

/// Where your private keys live. On macOS this is the Keychain; elsewhere a 0600 file.
public protocol IdentityStore: AnyObject {
    func list() throws -> [StoredIdentity]
    func identity(id: String) throws -> Identity
    func add(_ identity: Identity, name: String) throws -> StoredIdentity
    func delete(id: String) throws
}

extension IdentityStore {
    /// Every stored private key (used to decrypt automatically).
    public func allIdentities() -> [Identity] {
        guard let list = try? list() else { return [] }
        return list.compactMap { try? identity(id: $0.id) }
    }

    /// Finds an identity by id, exact name or public key prefix.
    public func find(_ query: String) throws -> StoredIdentity {
        let all = try list()
        if let m = all.first(where: { $0.id == query || $0.publicKey == query }) { return m }
        let byName = all.filter { $0.name.caseInsensitiveCompare(query) == .orderedSame }
        if byName.count == 1 { return byName[0] }
        if byName.count > 1 { throw LocalEncryptError.invalidParameter("More than one key is named “\(query)”; use its id instead.") }
        let byPrefix = all.filter { $0.id.hasPrefix(query) || $0.publicKey.hasPrefix(query) }
        if byPrefix.count == 1 { return byPrefix[0] }
        throw LocalEncryptError.invalidParameter("No key matches “\(query)”. Run `lenc keys list` to see your keys.")
    }
}

/// Stores identities in a JSON file with 0600 permissions (used on Linux and in tests).
public final class FileIdentityStore: IdentityStore {
    struct Entry: Codable {
        var id: String
        var name: String
        var secretKey: String
        var publicKey: String
        var created: Date
    }

    public let fileURL: URL

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    func load() throws -> [Entry] {
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return [] }
        do {
            return try JSONDecoder.localEncrypt.decode([Entry].self, from: Data(contentsOf: fileURL))
        } catch {
            throw LocalEncryptError.io("Cannot read the key store at \(fileURL.path): \(error.localizedDescription)")
        }
    }

    func save(_ entries: [Entry]) throws {
        try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let data = try JSONEncoder.localEncrypt.encode(entries)
        try data.write(to: fileURL, options: .atomic)
        POSIX.changeMode(fileURL.path, 0o600)
    }

    public func list() throws -> [StoredIdentity] {
        try load().map { StoredIdentity(id: $0.id, name: $0.name, publicKey: $0.publicKey, created: $0.created) }
    }

    public func identity(id: String) throws -> Identity {
        guard let e = try load().first(where: { $0.id == id }) else {
            throw LocalEncryptError.invalidParameter("Key \(id) not found.")
        }
        return try Identity(string: e.secretKey)
    }

    public func add(_ identity: Identity, name: String) throws -> StoredIdentity {
        var entries = try load()
        let pub = identity.recipient.stringValue
        if let existing = entries.first(where: { $0.publicKey == pub }) {
            return StoredIdentity(id: existing.id, name: existing.name, publicKey: existing.publicKey, created: existing.created)
        }
        let e = Entry(id: UUID().uuidString, name: name, secretKey: identity.stringValue, publicKey: pub, created: Date())
        entries.append(e)
        try save(entries)
        return StoredIdentity(id: e.id, name: e.name, publicKey: e.publicKey, created: e.created)
    }

    public func delete(id: String) throws {
        var entries = try load()
        entries.removeAll { $0.id == id }
        try save(entries)
    }
}
