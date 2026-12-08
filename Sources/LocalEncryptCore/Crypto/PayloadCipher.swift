import Crypto
import Foundation

/// Authenticated cipher used for the payload of a .lenc file.
public enum CipherSuite: UInt8, CaseIterable, Codable, Sendable, Identifiable {
    /// AES-256 in Galois/Counter Mode. Hardware-accelerated on Apple silicon and Intel Macs. Default.
    case aes256gcm = 0x01
    /// ChaCha20-Poly1305. Constant-time in software; a good choice on devices without AES hardware.
    case chacha20poly1305 = 0x02

    public var id: UInt8 { rawValue }

    public var displayName: String {
        switch self {
        case .aes256gcm: return "AES-256-GCM"
        case .chacha20poly1305: return "ChaCha20-Poly1305"
        }
    }
}

/// Encrypts and decrypts individual payload chunks using the STREAM construction
/// (Hoang, Reyhanitabar, Rogaway, Vizár 2015): every chunk has a unique nonce made of
/// an 11-byte big-endian chunk counter and a 1-byte "last chunk" flag. This prevents
/// chunks from being reordered, duplicated, dropped or the stream from being truncated.
struct PayloadCipher {
    static let tagSize = 16

    let suite: CipherSuite
    let key: SymmetricKey

    static func nonce(counter: UInt64, isFinal: Bool) -> [UInt8] {
        var n = [UInt8](repeating: 0, count: 12)
        let c = BigEndian.bytes(counter)
        for i in 0..<8 { n[3 + i] = c[i] }
        n[11] = isFinal ? 0x01 : 0x00
        return n
    }

    func seal(_ plaintext: Data, counter: UInt64, isFinal: Bool) throws -> Data {
        let nonceBytes = Self.nonce(counter: counter, isFinal: isFinal)
        switch suite {
        case .aes256gcm:
            let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: nonceBytes))
            var out = Data(capacity: plaintext.count + Self.tagSize)
            out.append(box.ciphertext)
            out.append(box.tag)
            return out
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(plaintext, using: key, nonce: ChaChaPoly.Nonce(data: nonceBytes))
            var out = Data(capacity: plaintext.count + Self.tagSize)
            out.append(box.ciphertext)
            out.append(box.tag)
            return out
        }
    }

    /// Opens a chunk. Throws `integrityCheckFailed` on any authentication failure.
    func open(_ sealed: Data, counter: UInt64, isFinal: Bool) throws -> Data {
        guard sealed.count >= Self.tagSize else { throw LocalEncryptError.truncated }
        let nonceBytes = Self.nonce(counter: counter, isFinal: isFinal)
        let split = sealed.index(sealed.endIndex, offsetBy: -Self.tagSize)
        let ciphertext = sealed[sealed.startIndex..<split]
        let tag = sealed[split..<sealed.endIndex]
        do {
            switch suite {
            case .aes256gcm:
                let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonceBytes), ciphertext: ciphertext, tag: tag)
                return try AES.GCM.open(box, using: key)
            case .chacha20poly1305:
                let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonceBytes), ciphertext: ciphertext, tag: tag)
                return try ChaChaPoly.open(box, using: key)
            }
        } catch {
            throw LocalEncryptError.integrityCheckFailed
        }
    }
}

/// Wraps (encrypts) a 32-byte file key under a key-encryption key.
/// Each KEK is unique (derived from a fresh random salt or ephemeral key), so a fixed
/// all-zero nonce is safe here — the same design age uses for its stanzas.
enum KeyWrap {
    static let wrappedSize = 32 + 16

    static func wrap(fileKey: [UInt8], kek: SymmetricKey, slotType: UInt8) throws -> [UInt8] {
        precondition(fileKey.count == 32)
        let nonce = try ChaChaPoly.Nonce(data: [UInt8](repeating: 0, count: 12))
        let box = try ChaChaPoly.seal(fileKey, using: kek, nonce: nonce, authenticating: aad(slotType))
        return Array(box.ciphertext) + Array(box.tag)
    }

    /// Returns nil if the KEK is wrong.
    static func unwrap(_ wrapped: [UInt8], kek: SymmetricKey, slotType: UInt8) -> [UInt8]? {
        guard wrapped.count == wrappedSize else { return nil }
        do {
            let nonce = try ChaChaPoly.Nonce(data: [UInt8](repeating: 0, count: 12))
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: wrapped[0..<32], tag: wrapped[32..<48])
            let key = try ChaChaPoly.open(box, using: kek, authenticating: aad(slotType))
            return key.count == 32 ? Array(key) : nil
        } catch {
            return nil
        }
    }

    private static func aad(_ slotType: UInt8) -> [UInt8] {
        Array("LocalEncrypt v1 key slot".utf8) + [slotType]
    }
}
