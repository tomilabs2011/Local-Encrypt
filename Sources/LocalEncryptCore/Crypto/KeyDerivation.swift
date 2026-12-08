import Crypto
import _CryptoExtras
import Foundation

/// scrypt cost parameters (RFC 7914). Memory used ≈ 128 × r × 2^logN bytes.
public struct ScryptParameters: Equatable, Hashable, Sendable, Codable {
    /// log2 of the CPU/memory cost N.
    public var logN: UInt8
    /// Block size r.
    public var r: UInt8
    /// Parallelism p.
    public var p: UInt8

    public init(logN: UInt8, r: UInt8, p: UInt8) {
        self.logN = logN
        self.r = r
        self.p = p
    }

    /// Approximate memory needed to derive a key with these parameters, in bytes.
    public var memoryBytes: Int {
        128 * Int(r) * (1 << Int(logN))
    }

    // Limits enforced when *reading* files, so a malicious file cannot make us
    // allocate gigabytes of memory or spin for minutes.
    static let minLogN: UInt8 = 10
    static let maxLogN: UInt8 = 20
    static let maxR: UInt8 = 32
    static let maxP: UInt8 = 8
    static let maxMemory = 1 << 30 // 1 GiB

    func validate() throws {
        guard logN >= Self.minLogN, logN <= Self.maxLogN else {
            throw LocalEncryptError.corruptHeader("scrypt cost 2^\(logN) out of the allowed range 2^\(Self.minLogN)–2^\(Self.maxLogN)")
        }
        guard r >= 1, r <= Self.maxR else {
            throw LocalEncryptError.corruptHeader("scrypt block size \(r) out of range")
        }
        guard p >= 1, p <= Self.maxP else {
            throw LocalEncryptError.corruptHeader("scrypt parallelism \(p) out of range")
        }
        guard memoryBytes <= Self.maxMemory else {
            throw LocalEncryptError.limitExceeded("the file asks for \(memoryBytes / (1 << 20)) MiB to derive its key (maximum is 1024 MiB)")
        }
    }
}

/// User-facing presets for how hard a password should be to brute-force.
public enum KeyStrength: String, CaseIterable, Codable, Sendable, Identifiable {
    /// ~32 MiB, a fraction of a second. For low-powered devices.
    case fast
    /// ~128 MiB, under a second on modern Macs. The default.
    case standard
    /// ~512 MiB, a couple of seconds. For very sensitive data.
    case strong
    /// ~1 GiB. Maximum protection; needs a machine with plenty of free memory.
    case maximum

    public var id: String { rawValue }

    public var parameters: ScryptParameters {
        switch self {
        case .fast: return ScryptParameters(logN: 15, r: 8, p: 1)
        case .standard: return ScryptParameters(logN: 17, r: 8, p: 1)
        case .strong: return ScryptParameters(logN: 19, r: 8, p: 1)
        case .maximum: return ScryptParameters(logN: 20, r: 8, p: 1)
        }
    }

    public var displayName: String {
        switch self {
        case .fast: return "Fast"
        case .standard: return "Standard"
        case .strong: return "Strong"
        case .maximum: return "Maximum"
        }
    }

    public var explanation: String {
        let mib = parameters.memoryBytes / (1 << 20)
        switch self {
        case .fast: return "Uses \(mib) MiB per unlock attempt. Quickest; fine with long passwords."
        case .standard: return "Uses \(mib) MiB per unlock attempt. Recommended for everyday use."
        case .strong: return "Uses \(mib) MiB per unlock attempt. Slows attackers down 4× more than Standard."
        case .maximum: return "Uses \(mib) MiB per unlock attempt. Strongest; unlocking takes a few seconds."
        }
    }
}

enum KeyDerivation {
    /// Normalises a password so the same text typed on different keyboards /
    /// input methods derives the same key (Unicode NFC, UTF-8).
    static func passwordBytes(_ password: String) -> [UInt8] {
        Array(password.precomposedStringWithCanonicalMapping.utf8)
    }

    /// Derives 32 bytes from a password with scrypt.
    static func scrypt(password: [UInt8], salt: [UInt8], parameters: ScryptParameters) throws -> SymmetricKey {
        guard !password.isEmpty else {
            throw LocalEncryptError.invalidParameter("The password must not be empty.")
        }
        guard !salt.isEmpty else {
            throw LocalEncryptError.invalidParameter("Missing salt.")
        }
        return try scryptRaw(password: password, salt: salt, logN: Int(parameters.logN), r: Int(parameters.r), p: Int(parameters.p), length: 32)
    }

    /// Raw scrypt with arbitrary parameters (used by tests with RFC 7914 vectors).
    static func scryptRaw(password: [UInt8], salt: [UInt8], logN: Int, r: Int, p: Int, length: Int) throws -> SymmetricKey {
        do {
            return try _CryptoExtras.KDF.Scrypt.deriveKey(
                from: password,
                salt: salt,
                outputByteCount: length,
                rounds: 1 << logN,
                blockSize: r,
                parallelism: p
            )
        } catch {
            throw LocalEncryptError.system("Key derivation failed (not enough memory?): \(error)")
        }
    }

    /// HKDF-SHA256.
    static func hkdf(_ ikm: SymmetricKey, salt: [UInt8], info: String, length: Int = 32) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: Array(info.utf8),
            outputByteCount: length
        )
    }
}

extension SymmetricKey {
    var bytes: [UInt8] {
        withUnsafeBytes { Array($0) }
    }
}
