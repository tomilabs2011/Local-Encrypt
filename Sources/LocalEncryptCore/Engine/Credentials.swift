import Crypto
import Foundation

/// A password, optionally combined with a key file (two-factor: something you know + something you have).
public struct PasswordCredential: Sendable {
    public var password: String
    public var keyFile: KeyFile?

    public init(_ password: String, keyFile: KeyFile? = nil) {
        self.password = password
        self.keyFile = keyFile
    }
}

/// How a new file should be locked. Every entry becomes its own key slot,
/// and any single slot can unlock the file.
public struct EncryptionOptions: Sendable {
    public var passwords: [PasswordCredential] = []
    public var keyFiles: [KeyFile] = []
    public var recipients: [Recipient] = []
    public var strength: KeyStrength = .standard
    /// Overrides `strength` (advanced use and tests).
    public var customScrypt: ScryptParameters?
    public var cipher: CipherSuite = .aes256gcm
    public var chunkSizeLog2: UInt8 = FileHeader.defaultChunkLog2
    /// Refuse passwords shorter than `PasswordPolicy.minimumLength`.
    public var enforcePasswordPolicy = true

    public init(passwords: [PasswordCredential] = [], keyFiles: [KeyFile] = [], recipients: [Recipient] = [],
                strength: KeyStrength = .standard, cipher: CipherSuite = .aes256gcm) {
        self.passwords = passwords
        self.keyFiles = keyFiles
        self.recipients = recipients
        self.strength = strength
        self.cipher = cipher
    }

    var scryptParameters: ScryptParameters {
        customScrypt ?? strength.parameters
    }

    var slotCount: Int { passwords.count + keyFiles.count + recipients.count }

    func validate() throws {
        guard slotCount > 0 else {
            throw LocalEncryptError.invalidParameter("Choose at least one way to unlock the file: a password, a key file or a recipient's public key.")
        }
        guard slotCount <= FileHeader.maxSlots else {
            throw LocalEncryptError.invalidParameter("A file can have at most \(FileHeader.maxSlots) passwords, key files and recipients in total.")
        }
        guard chunkSizeLog2 >= FileHeader.minChunkLog2, chunkSizeLog2 <= FileHeader.maxChunkLog2 else {
            throw LocalEncryptError.invalidParameter("Chunk size must be between 4 KiB and 4 MiB.")
        }
        if let custom = customScrypt { try custom.validate() }
        for p in passwords {
            if p.password.isEmpty {
                throw LocalEncryptError.invalidParameter("The password must not be empty.")
            }
            if enforcePasswordPolicy {
                try PasswordPolicy.check(p.password)
            }
        }
    }
}

/// Everything you can offer to unlock a file. All combinations are tried.
public struct DecryptionCredentials: Sendable {
    public var passwords: [String] = []
    public var keyFiles: [KeyFile] = []
    public var identities: [Identity] = []

    public init(passwords: [String] = [], keyFiles: [KeyFile] = [], identities: [Identity] = []) {
        self.passwords = passwords
        self.keyFiles = keyFiles
        self.identities = identities
    }

    public var isEmpty: Bool { passwords.isEmpty && keyFiles.isEmpty && identities.isEmpty }

    /// The passwords to try: each one as typed, plus — when it looks like a recovery key typed
    /// with different case, spacing or dashes — its canonical `XXXXX-XXXXX-…` form.
    var candidatePasswords: [String] {
        var result: [String] = []
        for pw in passwords where !pw.isEmpty {
            if !result.contains(pw) { result.append(pw) }
            if let canonical = PasswordGenerator.normalizeRecoveryKey(pw), !result.contains(canonical) {
                result.append(canonical)
            }
        }
        return result
    }
}

/// Builds and opens key slots.
enum KeySlots {
    static func makeHeader(options: EncryptionOptions) throws -> (header: FileHeader, fileKey: [UInt8]) {
        try options.validate()
        let fileKey = SecureRandom.bytes(32)
        var checked = options
        checked.enforcePasswordPolicy = false // already validated above
        let slots = try makeSlots(fileKey: fileKey, options: checked)

        var header = FileHeader(
            version: FileHeader.currentVersion,
            cipher: options.cipher,
            chunkSizeLog2: options.chunkSizeLog2,
            slots: slots,
            payloadSalt: SecureRandom.bytes(32),
            mac: []
        )
        header.seal(fileKey: fileKey)
        return (header, fileKey)
    }

    static func makeSlots(fileKey: [UInt8], options: EncryptionOptions) throws -> [KeySlot] {
        var slots: [KeySlot] = []
        let params = options.scryptParameters
        for credential in options.passwords {
            if options.enforcePasswordPolicy { try PasswordPolicy.check(credential.password) }
            let salt = SecureRandom.bytes(32)
            let flags: UInt8 = credential.keyFile == nil ? 0 : KeySlot.passwordFlagRequiresKeyFile
            let kek = try passwordKEK(password: credential.password, keyFile: credential.keyFile, salt: salt, parameters: params)
            slots.append(.password(flags: flags, parameters: params, salt: salt,
                                   wrappedKey: try KeyWrap.wrap(fileKey: fileKey, kek: kek, slotType: KeySlotKind.password.rawValue)))
        }
        for keyFile in options.keyFiles {
            let salt = SecureRandom.bytes(32)
            slots.append(.keyFile(salt: salt, wrappedKey: try KeyWrap.wrap(fileKey: fileKey, kek: keyFileKEK(keyFile, salt: salt), slotType: KeySlotKind.keyFile.rawValue)))
        }
        for recipient in options.recipients {
            slots.append(try recipientSlot(fileKey: fileKey, recipient: recipient))
        }
        return slots
    }

    static func passwordKEK(password: String, keyFile: KeyFile?, salt: [UInt8], parameters: ScryptParameters) throws -> SymmetricKey {
        var pw = KeyDerivation.passwordBytes(password)
        defer { pw.zeroize() }
        let stretched = try KeyDerivation.scrypt(password: pw, salt: salt, parameters: parameters)
        guard let keyFile else { return stretched }
        let ikm = SymmetricKey(data: stretched.bytes + keyFile.digest)
        return KeyDerivation.hkdf(ikm, salt: salt, info: "LocalEncrypt v1 password+keyfile")
    }

    static func keyFileKEK(_ keyFile: KeyFile, salt: [UInt8]) -> SymmetricKey {
        KeyDerivation.hkdf(SymmetricKey(data: keyFile.digest), salt: salt, info: "LocalEncrypt v1 keyfile")
    }

    static func recipientKEK(shared: SharedSecret, ephemeral: [UInt8], recipient: [UInt8]) throws -> SymmetricKey {
        let allZero = shared.withUnsafeBytes { raw in raw.allSatisfy { $0 == 0 } }
        guard !allZero else { throw LocalEncryptError.invalidKey("degenerate key agreement") }
        return shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: ephemeral + recipient,
            sharedInfo: Array("LocalEncrypt v1 x25519".utf8),
            outputByteCount: 32
        )
    }

    static func recipientSlot(fileKey: [UInt8], recipient: Recipient) throws -> KeySlot {
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let ephPub = Array(ephemeral.publicKey.rawRepresentation)
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipient.publicKey)
        let kek = try recipientKEK(shared: shared, ephemeral: ephPub, recipient: Array(recipient.publicKey.rawRepresentation))
        let wrapped = try KeyWrap.wrap(fileKey: fileKey, kek: kek, slotType: KeySlotKind.recipient.rawValue)
        return .recipient(ephemeralPublicKey: ephPub, wrappedKey: wrapped)
    }

    /// Recovers the file key from any slot the credentials can open, and verifies the header MAC.
    static func unlock(header: FileHeader, credentials: DecryptionCredentials) throws -> [UInt8] {
        var usableSlotTried = false
        var kinds = Set<KeySlotKind>()

        func accept(_ key: [UInt8]?) throws -> [UInt8]? {
            guard let key else { return nil }
            guard header.verifyMAC(fileKey: key) else {
                throw LocalEncryptError.corruptHeader("header authentication failed")
            }
            return key
        }

        for slot in header.slots {
            if let k = slot.kind { kinds.insert(k) }
            switch slot {
            case .password(let flags, let params, let salt, let wrapped):
                let needsKeyFile = (flags & KeySlot.passwordFlagRequiresKeyFile) != 0
                if credentials.passwords.isEmpty || (needsKeyFile && credentials.keyFiles.isEmpty) { continue }
                try params.validate()
                usableSlotTried = true
                for pw in credentials.candidatePasswords {
                    let keyFiles: [KeyFile?] = needsKeyFile ? credentials.keyFiles.map { Optional($0) } : [nil]
                    for kf in keyFiles {
                        let kek = try passwordKEK(password: pw, keyFile: kf, salt: salt, parameters: params)
                        if let key = try accept(KeyWrap.unwrap(wrapped, kek: kek, slotType: KeySlotKind.password.rawValue)) {
                            return key
                        }
                    }
                }
            case .keyFile(let salt, let wrapped):
                if credentials.keyFiles.isEmpty { continue }
                usableSlotTried = true
                for kf in credentials.keyFiles {
                    if let key = try accept(KeyWrap.unwrap(wrapped, kek: keyFileKEK(kf, salt: salt), slotType: KeySlotKind.keyFile.rawValue)) {
                        return key
                    }
                }
            case .recipient(let eph, let wrapped):
                if credentials.identities.isEmpty { continue }
                usableSlotTried = true
                guard let ephKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: eph) else { continue }
                for identity in credentials.identities {
                    guard let shared = try? identity.privateKey.sharedSecretFromKeyAgreement(with: ephKey),
                          let kek = try? recipientKEK(shared: shared, ephemeral: eph, recipient: Array(identity.privateKey.publicKey.rawRepresentation))
                    else { continue }
                    if let key = try accept(KeyWrap.unwrap(wrapped, kek: kek, slotType: KeySlotKind.recipient.rawValue)) {
                        return key
                    }
                }
            case .unknown:
                continue
            }
        }

        if usableSlotTried { throw LocalEncryptError.wrongCredentials }
        throw LocalEncryptError.noUsableKeySlot(describeNeeded(kinds: kinds, header: header))
    }

    static func describeNeeded(kinds: Set<KeySlotKind>, header: FileHeader) -> String {
        var options: [String] = []
        let needsKeyFileWithPassword = header.slots.contains {
            if case .password(let f, _, _, _) = $0 { return (f & KeySlot.passwordFlagRequiresKeyFile) != 0 }
            return false
        }
        if kinds.contains(.password) { options.append(needsKeyFileWithPassword ? "its password together with its key file" : "its password") }
        if kinds.contains(.keyFile) { options.append("its key file") }
        if kinds.contains(.recipient) { options.append("the secret key of one of its recipients") }
        if options.isEmpty { return "it was made by a newer version of LocalEncrypt." }
        return "it can be opened with " + options.joined(separator: ", or ") + "."
    }
}
