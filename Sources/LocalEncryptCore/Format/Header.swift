import Crypto
import Foundation

/// The kinds of key slots a .lenc header can contain. Each slot holds a copy of the
/// file key, wrapped (encrypted) under a different secret. Any one slot unlocks the file.
public enum KeySlotKind: UInt8, Sendable, CaseIterable {
    /// Password (optionally combined with a key file), stretched with scrypt.
    case password = 0x01
    /// X25519 public-key recipient.
    case recipient = 0x02
    /// Key file only.
    case keyFile = 0x03

    public var displayName: String {
        switch self {
        case .password: return "Password"
        case .recipient: return "Public key"
        case .keyFile: return "Key file"
        }
    }
}

/// One key slot as stored in the header.
public enum KeySlot: Equatable, Sendable {
    case password(flags: UInt8, parameters: ScryptParameters, salt: [UInt8], wrappedKey: [UInt8])
    case recipient(ephemeralPublicKey: [UInt8], wrappedKey: [UInt8])
    case keyFile(salt: [UInt8], wrappedKey: [UInt8])
    /// A slot type from a future version. Preserved verbatim, never usable.
    case unknown(type: UInt8, body: [UInt8])

    public static let passwordFlagRequiresKeyFile: UInt8 = 0x01

    /// For a password slot: whether a key file is needed together with the password.
    public var requiresKeyFile: Bool {
        if case .password(let flags, _, _, _) = self { return flags & KeySlot.passwordFlagRequiresKeyFile != 0 }
        return false
    }

    public var kind: KeySlotKind? {
        switch self {
        case .password: return .password
        case .recipient: return .recipient
        case .keyFile: return .keyFile
        case .unknown: return nil
        }
    }

    var typeByte: UInt8 {
        switch self {
        case .password: return KeySlotKind.password.rawValue
        case .recipient: return KeySlotKind.recipient.rawValue
        case .keyFile: return KeySlotKind.keyFile.rawValue
        case .unknown(let t, _): return t
        }
    }

    /// A one-line, secret-free description of this slot.
    public var summary: String {
        switch self {
        case .password(let flags, let params, _, _):
            let kf = (flags & Self.passwordFlagRequiresKeyFile) != 0 ? " + key file" : ""
            return "Password\(kf) (scrypt N=2^\(params.logN), r=\(params.r), p=\(params.p), \(params.memoryBytes / (1 << 20)) MiB)"
        case .recipient:
            return "Public key (X25519, recipient hidden)"
        case .keyFile:
            return "Key file"
        case .unknown(let t, _):
            return "Unknown slot type 0x\(String(t, radix: 16)) (needs a newer LocalEncrypt)"
        }
    }

    func encodedBody() -> [UInt8] {
        var w = ByteWriter()
        switch self {
        case .password(let flags, let p, let salt, let wrapped):
            w.write(flags)
            w.write(p.logN)
            w.write(p.r)
            w.write(p.p)
            w.write(contentsOf: salt)
            w.write(contentsOf: wrapped)
        case .recipient(let eph, let wrapped):
            w.write(contentsOf: eph)
            w.write(contentsOf: wrapped)
        case .keyFile(let salt, let wrapped):
            w.write(contentsOf: salt)
            w.write(contentsOf: wrapped)
        case .unknown(_, let body):
            w.write(contentsOf: body)
        }
        return w.bytes
    }

    static func decode(type: UInt8, body: [UInt8]) throws -> KeySlot {
        var r = ByteReader(body, error: .corruptHeader("key slot is malformed"))
        let slot: KeySlot
        switch type {
        case KeySlotKind.password.rawValue:
            let flags = try r.readUInt8()
            let params = ScryptParameters(logN: try r.readUInt8(), r: try r.readUInt8(), p: try r.readUInt8())
            let salt = try r.readBytes(32)
            let wrapped = try r.readBytes(KeyWrap.wrappedSize)
            slot = .password(flags: flags, parameters: params, salt: salt, wrappedKey: wrapped)
        case KeySlotKind.recipient.rawValue:
            slot = .recipient(ephemeralPublicKey: try r.readBytes(32), wrappedKey: try r.readBytes(KeyWrap.wrappedSize))
        case KeySlotKind.keyFile.rawValue:
            slot = .keyFile(salt: try r.readBytes(32), wrappedKey: try r.readBytes(KeyWrap.wrappedSize))
        default:
            return .unknown(type: type, body: body)
        }
        guard r.isAtEnd else { throw LocalEncryptError.corruptHeader("key slot has trailing bytes") }
        return slot
    }
}

/// The .lenc file header.
///
/// ```
/// magic "LENC" (4) | version (1) | cipher (1) | chunkSizeLog2 (1) | slotCount (1)
/// slotCount × [ type (1) | length (2, BE) | body (length) ]
/// payloadSalt (32)
/// headerMAC (32) = HMAC-SHA256(HKDF(fileKey, "LocalEncrypt v1 header"), all preceding bytes)
/// ```
/// See docs/FILE_FORMAT.md for the full specification.
public struct FileHeader: Equatable, Sendable {
    public static let magic: [UInt8] = Array("LENC".utf8)
    public static let currentVersion: UInt8 = 1
    static let maxSlots = 32
    static let maxSlotBodySize = 1024
    static let minChunkLog2: UInt8 = 12  // 4 KiB
    static let maxChunkLog2: UInt8 = 22  // 4 MiB
    public static let defaultChunkLog2: UInt8 = 18 // 256 KiB

    public var version: UInt8
    public var cipher: CipherSuite
    public var chunkSizeLog2: UInt8
    public var slots: [KeySlot]
    public var payloadSalt: [UInt8]
    public var mac: [UInt8]

    public var chunkSize: Int { 1 << Int(chunkSizeLog2) }

    /// Bytes covered by the MAC (everything except the MAC itself).
    func authenticatedBytes() -> [UInt8] {
        var w = ByteWriter(capacity: 128 + slots.count * 96)
        w.write(contentsOf: Self.magic)
        w.write(version)
        w.write(cipher.rawValue)
        w.write(chunkSizeLog2)
        w.write(UInt8(slots.count))
        for slot in slots {
            let body = slot.encodedBody()
            w.write(slot.typeByte)
            w.write(UInt16(body.count))
            w.write(contentsOf: body)
        }
        w.write(contentsOf: payloadSalt)
        return w.bytes
    }

    func encoded() -> [UInt8] {
        authenticatedBytes() + mac
    }

    var encodedSize: Int { authenticatedBytes().count + 32 }

    // MARK: Keys derived from the file key

    static func macKey(fileKey: [UInt8]) -> SymmetricKey {
        KeyDerivation.hkdf(SymmetricKey(data: fileKey), salt: [], info: "LocalEncrypt v1 header")
    }

    static func payloadKey(fileKey: [UInt8], payloadSalt: [UInt8]) -> SymmetricKey {
        KeyDerivation.hkdf(SymmetricKey(data: fileKey), salt: payloadSalt, info: "LocalEncrypt v1 payload")
    }

    mutating func seal(fileKey: [UInt8]) {
        let mac = HMAC<SHA256>.authenticationCode(for: authenticatedBytes(), using: Self.macKey(fileKey: fileKey))
        self.mac = Array(mac)
    }

    func verifyMAC(fileKey: [UInt8]) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(mac, authenticating: authenticatedBytes(), using: Self.macKey(fileKey: fileKey))
    }

    // MARK: Reading

    /// Reads and structurally validates a header from the start of `source`.
    /// Does *not* verify the MAC (that needs the file key).
    static func read(from source: ByteSource) throws -> FileHeader {
        let fixed = try source.readFully(8)
        guard fixed.count == 8, Array(fixed.prefix(4)) == magic else {
            throw LocalEncryptError.notEncryptedFile
        }
        let bytes = Array(fixed)
        let version = bytes[4]
        guard version == currentVersion else {
            throw LocalEncryptError.unsupportedVersion(version)
        }
        guard let cipher = CipherSuite(rawValue: bytes[5]) else {
            throw LocalEncryptError.corruptHeader("unknown cipher 0x\(String(bytes[5], radix: 16))")
        }
        let chunkLog2 = bytes[6]
        guard chunkLog2 >= minChunkLog2, chunkLog2 <= maxChunkLog2 else {
            throw LocalEncryptError.corruptHeader("invalid chunk size")
        }
        let count = Int(bytes[7])
        guard count >= 1, count <= maxSlots else {
            throw LocalEncryptError.corruptHeader("invalid key slot count \(count)")
        }
        var slots: [KeySlot] = []
        for _ in 0..<count {
            let head = try source.readFully(3)
            guard head.count == 3 else { throw LocalEncryptError.truncated }
            let h = Array(head)
            let length = Int(BigEndian.uint16([h[1], h[2]]))
            guard length <= maxSlotBodySize else {
                throw LocalEncryptError.corruptHeader("key slot too large")
            }
            let body = try source.readFully(length)
            guard body.count == length else { throw LocalEncryptError.truncated }
            slots.append(try KeySlot.decode(type: h[0], body: Array(body)))
        }
        let tail = try source.readFully(64)
        guard tail.count == 64 else { throw LocalEncryptError.truncated }
        let t = Array(tail)
        return FileHeader(
            version: version,
            cipher: cipher,
            chunkSizeLog2: chunkLog2,
            slots: slots,
            payloadSalt: Array(t[0..<32]),
            mac: Array(t[32..<64])
        )
    }
}
