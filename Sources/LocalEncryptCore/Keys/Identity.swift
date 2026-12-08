import Crypto
import Foundation

/// A public key that files can be encrypted *to*. Anyone holding the matching
/// `Identity` (private key) can decrypt them — no shared password required.
///
/// Text form: `lenc-pub-` + base64url(32-byte X25519 public key ‖ 4-byte checksum).
public struct Recipient: Hashable, Sendable {
    static let prefix = "lenc-pub-"

    public let publicKey: Curve25519.KeyAgreement.PublicKey

    public init(publicKey: Curve25519.KeyAgreement.PublicKey) {
        self.publicKey = publicKey
    }

    public init(string: String) throws {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        let raw = try KeyText.decode(trimmed, prefix: Self.prefix, kind: "public key")
        do {
            publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw)
        } catch {
            throw LocalEncryptError.invalidKey("not a valid public key")
        }
    }

    public var stringValue: String {
        KeyText.encode(Array(publicKey.rawRepresentation), prefix: Self.prefix)
    }

    /// Short, human-comparable fingerprint (e.g. "3F9A-12BC-77D0-E413").
    public var fingerprint: String {
        let digest = Array(SHA256.hash(data: publicKey.rawRepresentation))
        let hex = digest.prefix(8).map { String(format: "%02X", $0) }.joined()
        var groups: [String] = []
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let end = hex.index(idx, offsetBy: 4)
            groups.append(String(hex[idx..<end]))
            idx = end
        }
        return groups.joined(separator: "-")
    }

    public static func == (lhs: Recipient, rhs: Recipient) -> Bool {
        lhs.publicKey.rawRepresentation == rhs.publicKey.rawRepresentation
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(publicKey.rawRepresentation)
    }
}

/// A private key used to decrypt files that were encrypted to its `Recipient`.
///
/// Text form: `lenc-sec-` + base64url(32-byte X25519 private key ‖ 4-byte checksum).
/// Treat this string like a password: anyone who has it can read your files.
public struct Identity: Sendable {
    static let prefix = "lenc-sec-"

    public let privateKey: Curve25519.KeyAgreement.PrivateKey

    public init() {
        privateKey = Curve25519.KeyAgreement.PrivateKey()
    }

    public init(privateKey: Curve25519.KeyAgreement.PrivateKey) {
        self.privateKey = privateKey
    }

    public init(string: String) throws {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        var raw = try KeyText.decode(trimmed, prefix: Self.prefix, kind: "secret key")
        defer { raw.zeroize() }
        do {
            privateKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
        } catch {
            throw LocalEncryptError.invalidKey("not a valid secret key")
        }
    }

    public var recipient: Recipient {
        Recipient(publicKey: privateKey.publicKey)
    }

    /// The secret key text. Handle with care.
    public var stringValue: String {
        KeyText.encode(Array(privateKey.rawRepresentation), prefix: Self.prefix)
    }

    /// Parses every identity found in a text blob (one per line; `#` comments and blank lines ignored).
    public static func parseAll(from text: String) throws -> [Identity] {
        var result: [Identity] = []
        for line in text.split(whereSeparator: { $0.isNewline }) {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.isEmpty || t.hasPrefix("#") { continue }
            result.append(try Identity(string: t))
        }
        if result.isEmpty {
            throw LocalEncryptError.invalidKey("no secret keys found (expected a line starting with “\(prefix)”)")
        }
        return result
    }
}

enum KeyText {
    static func checksum(_ raw: [UInt8], prefix: String) -> [UInt8] {
        Array(SHA256.hash(data: Array(prefix.utf8) + raw).prefix(4))
    }

    static func encode(_ raw: [UInt8], prefix: String) -> String {
        prefix + Base64URL.encode(raw + checksum(raw, prefix: prefix))
    }

    static func decode(_ text: String, prefix: String, kind: String) throws -> [UInt8] {
        guard text.hasPrefix(prefix) else {
            throw LocalEncryptError.invalidKey("a \(kind) starts with “\(prefix)”")
        }
        let body = String(text.dropFirst(prefix.count))
        guard let data = Base64URL.decode(body), data.count == 36 else {
            throw LocalEncryptError.invalidKey("the \(kind) is malformed or incomplete")
        }
        let bytes = Array(data)
        let raw = Array(bytes[0..<32])
        guard Array(bytes[32..<36]) == checksum(raw, prefix: prefix) else {
            throw LocalEncryptError.invalidKey("the \(kind) contains a typo (checksum mismatch)")
        }
        return raw
    }
}

/// A key file: any file whose contents act as (part of) the secret.
/// Only its SHA-256 digest is used. Generate strong ones with `KeyFile.generate()`.
public struct KeyFile: Sendable, Equatable {
    public static let maximumSize = 64 * 1024 * 1024
    public static let minimumSize = 16

    public let digest: [UInt8]

    public init(contents: Data) throws {
        guard contents.count >= Self.minimumSize else {
            throw LocalEncryptError.invalidParameter("A key file must contain at least \(Self.minimumSize) bytes.")
        }
        digest = Array(SHA256.hash(data: contents))
    }

    public init(url: URL) throws {
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        if let size = attrs?[.size] as? NSNumber, size.intValue > Self.maximumSize {
            throw LocalEncryptError.limitExceeded("key files larger than 64 MiB are not supported")
        }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw LocalEncryptError.io("Cannot read key file “\(url.lastPathComponent)”: \(error.localizedDescription)")
        }
        try self.init(contents: data)
    }

    /// 64 random bytes, suitable for saving as a key file.
    public static func generate() -> Data {
        SecureRandom.data(64)
    }
}
