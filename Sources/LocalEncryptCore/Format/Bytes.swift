import Foundation

/// Appends big-endian integers and raw bytes to a growing buffer.
struct ByteWriter {
    private(set) var bytes: [UInt8] = []

    init(capacity: Int = 256) {
        bytes.reserveCapacity(capacity)
    }

    mutating func write(_ value: UInt8) {
        bytes.append(value)
    }

    mutating func write(_ value: UInt16) {
        bytes.append(UInt8(truncatingIfNeeded: value >> 8))
        bytes.append(UInt8(truncatingIfNeeded: value))
    }

    mutating func write(_ value: UInt32) {
        for shift in stride(from: 24, through: 0, by: -8) {
            bytes.append(UInt8(truncatingIfNeeded: value >> UInt32(shift)))
        }
    }

    mutating func write(_ value: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            bytes.append(UInt8(truncatingIfNeeded: value >> UInt64(shift)))
        }
    }

    mutating func write<S: Sequence>(contentsOf seq: S) where S.Element == UInt8 {
        bytes.append(contentsOf: seq)
    }

    var data: Data { Data(bytes) }
}

/// Reads big-endian integers and raw bytes from a buffer with strict bounds checking.
/// Every read that would run past the end throws `error`.
struct ByteReader {
    private let bytes: [UInt8]
    private(set) var offset: Int = 0
    private let error: LocalEncryptError

    init<D: DataProtocol>(_ data: D, error: LocalEncryptError) {
        self.bytes = Array(data)
        self.error = error
    }

    var remaining: Int { bytes.count - offset }
    var isAtEnd: Bool { offset >= bytes.count }

    mutating func readBytes(_ count: Int) throws -> [UInt8] {
        guard count >= 0, count <= remaining else { throw error }
        let slice = Array(bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    mutating func readUInt8() throws -> UInt8 {
        guard remaining >= 1 else { throw error }
        let v = bytes[offset]
        offset += 1
        return v
    }

    mutating func readUInt16() throws -> UInt16 {
        let b = try readBytes(2)
        return (UInt16(b[0]) << 8) | UInt16(b[1])
    }

    mutating func readUInt32() throws -> UInt32 {
        let b = try readBytes(4)
        return b.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }

    mutating func readUInt64() throws -> UInt64 {
        let b = try readBytes(8)
        return b.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }
}

enum BigEndian {
    static func uint16(_ b: [UInt8]) -> UInt16 {
        precondition(b.count == 2)
        return (UInt16(b[0]) << 8) | UInt16(b[1])
    }

    static func uint32(_ b: [UInt8]) -> UInt32 {
        precondition(b.count == 4)
        return b.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    }

    static func uint64(_ b: [UInt8]) -> UInt64 {
        precondition(b.count == 8)
        return b.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    }

    static func bytes(_ v: UInt16) -> [UInt8] {
        [UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)]
    }

    static func bytes(_ v: UInt32) -> [UInt8] {
        var w = ByteWriter(capacity: 4)
        w.write(v)
        return w.bytes
    }

    static func bytes(_ v: UInt64) -> [UInt8] {
        var w = ByteWriter(capacity: 8)
        w.write(v)
        return w.bytes
    }
}

/// Cryptographically secure random bytes.
public enum SecureRandom {
    public static func bytes(_ count: Int) -> [UInt8] {
        var rng = SystemRandomNumberGenerator()
        var out = [UInt8](repeating: 0, count: count)
        var i = 0
        while i < count {
            var word = rng.next() as UInt64
            for _ in 0..<8 where i < count {
                out[i] = UInt8(truncatingIfNeeded: word)
                word >>= 8
                i += 1
            }
        }
        return out
    }

    public static func data(_ count: Int) -> Data {
        Data(bytes(count))
    }

    /// Uniform random integer in `0..<upperBound` (no modulo bias).
    public static func uniform(_ upperBound: Int) -> Int {
        precondition(upperBound > 0)
        var rng = SystemRandomNumberGenerator()
        return Int.random(in: 0..<upperBound, using: &rng)
    }
}

extension Array where Element == UInt8 {
    /// Overwrites the array's contents with zeros (best-effort secret hygiene).
    mutating func zeroize() {
        for i in indices { self[i] = 0 }
    }
}

extension Data {
    /// Overwrites the data's contents with zeros (best-effort secret hygiene).
    mutating func zeroize() {
        resetBytes(in: startIndex..<endIndex)
    }
}

/// Base64url without padding (RFC 4648 §5).
enum Base64URL {
    static func encode<D: DataProtocol>(_ data: D) -> String {
        Data(data).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ string: String) -> Data? {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard string.allSatisfy({ allowed.contains($0) }) else { return nil }
        var s = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem == 1 { return nil }
        if rem > 0 { s += String(repeating: "=", count: 4 - rem) }
        return Data(base64Encoded: s)
    }
}
