import Foundation

/// What an encrypted payload contains.
public enum ContentKind: String, Codable, Sendable {
    case file
    case directory
    case text
}

/// Information stored *inside* the encrypted payload (so it is hidden from anyone
/// without the key): original name, size, dates and permissions.
public struct PayloadMetadata: Codable, Equatable, Sendable {
    public var kind: ContentKind
    public var name: String?
    /// Plaintext size in bytes (files: file size; folders: total size of all files).
    public var size: UInt64?
    /// Modification time, seconds since 1970.
    public var modified: Double?
    /// POSIX permission bits (0o777 mask).
    public var permissions: UInt16?
    /// Number of entries (folders only).
    public var itemCount: UInt64?
    /// The LocalEncrypt version that wrote the file.
    public var creator: String?

    public init(kind: ContentKind, name: String? = nil, size: UInt64? = nil, modified: Double? = nil,
                permissions: UInt16? = nil, itemCount: UInt64? = nil, creator: String? = LocalEncryptVersion.string) {
        self.kind = kind
        self.name = name
        self.size = size
        self.modified = modified
        self.permissions = permissions
        self.itemCount = itemCount
        self.creator = creator
    }

    static let maxEncodedSize = 64 * 1024

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let json = try encoder.encode(self)
        guard json.count <= Self.maxEncodedSize else {
            throw LocalEncryptError.limitExceeded("metadata too large")
        }
        var out = Data(BigEndian.bytes(UInt32(json.count)))
        out.append(json)
        return out
    }

    static func read(from source: DecryptingSource) throws -> PayloadMetadata {
        let lenBytes = try source.readFully(4)
        guard lenBytes.count == 4 else { throw LocalEncryptError.truncated }
        let length = Int(BigEndian.uint32(Array(lenBytes)))
        guard length > 0, length <= maxEncodedSize else {
            throw LocalEncryptError.archiveCorrupt("invalid metadata length")
        }
        let json = try source.readFully(length)
        guard json.count == length else { throw LocalEncryptError.truncated }
        do {
            return try JSONDecoder().decode(PayloadMetadata.self, from: json)
        } catch {
            throw LocalEncryptError.archiveCorrupt("metadata is not readable")
        }
    }

    /// A safe single-component file name derived from the stored name, or nil if unusable.
    public var safeName: String? {
        guard let name else { return nil }
        return PathSafety.sanitizedFileName(name)
    }
}

public enum LocalEncryptVersion {
    public static let string = "1.0.0"
    public static let fileExtension = "lenc"
}

public enum PathSafety {
    /// Returns `name` if it is a safe, single path component; otherwise a cleaned-up
    /// version, or nil if nothing usable remains.
    public static func sanitizedFileName(_ name: String) -> String? {
        var cleaned = name
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "\0", with: "")
            .replacingOccurrences(of: ":", with: "_")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        cleaned = String(cleaned.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
        if cleaned.isEmpty || cleaned == "." || cleaned == ".." { return nil }
        while cleaned.utf8.count > 255 { cleaned.removeLast() }
        return cleaned.isEmpty ? nil : cleaned
    }

    /// Validates a relative archive path and returns its components.
    static func components(of path: String) throws -> [String] {
        guard !path.isEmpty, path.utf8.count <= 4096 else {
            throw LocalEncryptError.unsafePath("empty or overlong path")
        }
        guard !path.hasPrefix("/") else { throw LocalEncryptError.unsafePath(path) }
        guard !path.contains("\0") else { throw LocalEncryptError.unsafePath("path contains NUL") }
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        for p in parts {
            if p.isEmpty || p == "." || p == ".." || p.utf8.count > 255 {
                throw LocalEncryptError.unsafePath(path)
            }
        }
        return parts
    }
}
