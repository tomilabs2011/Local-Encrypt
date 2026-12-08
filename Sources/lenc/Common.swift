import ArgumentParser
import Foundation
import LocalEncryptCore
import LocalEncryptSystem

extension KeyStrength: ExpressibleByArgument {}

enum CipherChoice: String, ExpressibleByArgument, CaseIterable {
    case aes, chacha

    var suite: CipherSuite { self == .aes ? .aes256gcm : .chacha20poly1305 }
}

enum OnOff: String, ExpressibleByArgument, CaseIterable {
    case on, off
    var bool: Bool { self == .on }
}

/// Exit codes (documented in docs/CLI.md).
enum Exit {
    static let failure: Int32 = 1
    static let wrongCredentials: Int32 = 3
    static let integrity: Int32 = 4
    static let cancelled: Int32 = 130
}

/// Runs a command body, printing friendly errors and mapping them to exit codes.
func guarded(_ body: () throws -> Void) throws {
    do {
        try body()
    } catch let e as ExitCode {
        throw e
    } catch let e as CleanExit {
        throw e
    } catch let e as ValidationError {
        throw e
    } catch {
        let le = LocalEncryptError.wrap(error)
        Term.error(le.localizedDescription)
        switch le {
        case .wrongCredentials:
            Term.info("  Check the password (it is case-sensitive), key file or key, then try again.")
            throw ExitCode(Exit.wrongCredentials)
        case .noUsableKeySlot:
            throw ExitCode(Exit.wrongCredentials)
        case .integrityCheckFailed, .corruptHeader, .truncated:
            throw ExitCode(Exit.integrity)
        case .cancelled:
            throw ExitCode(Exit.cancelled)
        default:
            throw ExitCode(Exit.failure)
        }
    }
}

let activitySource = "cli"

func record(_ level: ActivityEntry.Level, _ message: String) {
    let log = ActivityLog.shared
    log.enabled = ConfigurationStore.shared.load().preferences.keepActivityLog
    log.record(level, message, source: activitySource)
}

func expandPath(_ path: String) -> URL {
    let expanded = (path as NSString).expandingTildeInPath
    return URL(fileURLWithPath: expanded).standardizedFileURL
}

/// Reads a secret from a file (first line, trailing newline removed).
func readSecretFile(_ path: String) throws -> String {
    let data: Data
    do {
        data = try Data(contentsOf: expandPath(path))
    } catch {
        throw LocalEncryptError.io("Cannot read password file “\(path)”: \(error.localizedDescription)")
    }
    guard var text = String(data: data, encoding: .utf8) else {
        throw LocalEncryptError.invalidParameter("The password file is not UTF-8 text.")
    }
    if let nl = text.firstIndex(where: \.isNewline) { text = String(text[..<nl]) }
    return text
}

/// Reads a secret from standard input (first line).
func readSecretStdin() throws -> String {
    guard let line = readLine(strippingNewline: true) else {
        throw LocalEncryptError.invalidParameter("No password was provided on standard input.")
    }
    return line
}

// MARK: - Option groups

/// Ways to provide a password non-interactively.
struct PasswordInput: ParsableArguments {
    @Flag(name: .customLong("password-stdin"), help: "Read the password from the first line of standard input.")
    var passwordStdin = false

    @Option(name: .customLong("password-file"), help: ArgumentHelp("Read the password from the first line of a file.", valueName: "file"))
    var passwordFile: String?

    @Flag(name: .customLong("password-env"), help: "Read the password from the LENC_PASSWORD environment variable (least safe).")
    var passwordEnv = false

    var isProvided: Bool { passwordStdin || passwordFile != nil || passwordEnv }

    /// The non-interactively provided password, if any.
    func provided() throws -> String? {
        if let passwordFile { return try readSecretFile(passwordFile) }
        if passwordStdin { return try readSecretStdin() }
        if passwordEnv {
            guard let v = ProcessInfo.processInfo.environment["LENC_PASSWORD"], !v.isEmpty else {
                throw LocalEncryptError.invalidParameter("LENC_PASSWORD is not set.")
            }
            return v
        }
        return nil
    }
}

/// Options that decide how a new file can be unlocked.
struct LockOptions: ParsableArguments {
    @OptionGroup var password: PasswordInput

    @Flag(name: [.customShort("p"), .customLong("password")], help: "Lock with a password (asked for securely). This is the default when nothing else is chosen.")
    var usePassword = false

    @Option(name: [.customShort("r"), .long], help: ArgumentHelp(
        "Encrypt for a public key (lenc-pub-…), a contact name or a file containing a public key. Repeat for several people.",
        valueName: "key|contact|file"))
    var recipient: [String] = []

    @Flag(name: .customLong("to-self"), help: "Encrypt for your own key(s) in the Keychain, so you can decrypt without a password.")
    var toSelf = false

    @Option(name: .customLong("keyfile"), help: ArgumentHelp("A key file that alone can unlock the file. Repeatable.", valueName: "file"))
    var keyFiles: [String] = []

    @Option(name: .customLong("require-keyfile"), help: ArgumentHelp("Two-factor: the password only works together with this key file.", valueName: "file"))
    var requireKeyFile: String?

    @Flag(name: .customLong("recovery-key"), help: "Also add a randomly generated recovery key (printed once — store it somewhere safe).")
    var recoveryKey = false

    @Option(help: ArgumentHelp("How hard the password is to brute-force: fast, standard, strong, maximum.", valueName: "level"))
    var strength: KeyStrength?

    @Option(help: ArgumentHelp("Cipher: aes (AES-256-GCM, default) or chacha (ChaCha20-Poly1305).", valueName: "cipher"))
    var cipher: CipherChoice?

    @Flag(name: .customLong("allow-weak"), help: "Accept a weak password (not recommended).")
    var allowWeak = false

    /// Builds encryption options, asking for a password when needed. Returns the recovery key if one was generated.
    func build(prefs: Preferences, store: IdentityStore) throws -> (EncryptionOptions, recovery: String?) {
        var options = EncryptionOptions(strength: strength ?? prefs.keyStrength, cipher: cipher?.suite ?? prefs.cipher)
        options.enforcePasswordPolicy = !allowWeak

        options.recipients = try resolveRecipients(recipient, store: store)
        if toSelf {
            let mine = try store.list()
            guard !mine.isEmpty else {
                throw LocalEncryptError.invalidParameter("You have no keys yet. Create one with `lenc keys generate`.")
            }
            options.recipients += mine.compactMap { try? Recipient(string: $0.publicKey) }
        }
        options.keyFiles = try keyFiles.map { try KeyFile(url: expandPath($0)) }
        let required = try requireKeyFile.map { try KeyFile(url: expandPath($0)) }

        let wantsPassword = usePassword || password.isProvided || required != nil
            || (options.recipients.isEmpty && options.keyFiles.isEmpty)
        if wantsPassword {
            let pw: String
            if let given = try password.provided() {
                pw = given
            } else {
                pw = try Term.readNewPassword(allowWeak: allowWeak)
            }
            options.passwords.append(PasswordCredential(pw, keyFile: required))
        }
        var recovery: String?
        if recoveryKey {
            let key = PasswordGenerator.recoveryKey()
            options.passwords.append(PasswordCredential(key))
            recovery = key
        }
        return (options, recovery)
    }
}

/// Everything that can be offered to unlock an existing file.
struct UnlockOptions: ParsableArguments {
    @OptionGroup var password: PasswordInput

    @Option(name: .customLong("keyfile"), help: ArgumentHelp("A key file to try. Repeatable.", valueName: "file"))
    var keyFiles: [String] = []

    @Option(name: [.customShort("i"), .long], help: ArgumentHelp("A file with secret keys (lenc-sec-…) to try. Repeatable.", valueName: "file"))
    var identity: [String] = []

    @Flag(name: .customLong("no-keychain"), help: "Do not try the secret keys stored in your Keychain.")
    var noKeychain = false

    @Flag(name: .customLong("no-prompt"), help: "Never ask for a password interactively.")
    var noPrompt = false

    /// Credentials available without asking.
    func baseCredentials(store: IdentityStore) throws -> DecryptionCredentials {
        var c = DecryptionCredentials()
        if let pw = try password.provided() { c.passwords.append(pw) }
        c.keyFiles = try keyFiles.map { try KeyFile(url: expandPath($0)) }
        for path in identity {
            let text: String
            do {
                text = try String(contentsOf: expandPath(path), encoding: .utf8)
            } catch {
                throw LocalEncryptError.io("Cannot read key file “\(path)”: \(error.localizedDescription)")
            }
            c.identities += try Identity.parseAll(from: text)
        }
        if !noKeychain { c.identities += store.allIdentities() }
        return c
    }

    /// Runs `attempt`, asking for a password (up to 3 times) if the file needs one and none was given.
    func withCredentials<T>(store: IdentityStore, hasPasswordSlot: () -> Bool, _ attempt: (DecryptionCredentials) throws -> T) throws -> T {
        var creds = try baseCredentials(store: store)
        do {
            return try attempt(creds)
        } catch let e as LocalEncryptError {
            switch e {
            case .wrongCredentials, .noUsableKeySlot:
                break
            default:
                throw e
            }
            guard !noPrompt, !password.isProvided, hasPasswordSlot() else { throw e }
            var lastError: Error = e
            for _ in 1...3 {
                let pw = try Term.readSecret("Password: ")
                if pw.isEmpty { continue }
                creds.passwords = [pw]
                do {
                    return try attempt(creds)
                } catch LocalEncryptError.wrongCredentials {
                    Term.warn("That password did not work.")
                    lastError = LocalEncryptError.wrongCredentials
                }
            }
            throw lastError
        }
    }
}

/// Resolves recipients given as public keys, contact names or files containing a public key.
func resolveRecipients(_ items: [String], store: IdentityStore) throws -> [Recipient] {
    let contacts = ConfigurationStore.shared.load().contacts
    var result: [Recipient] = []
    for item in items {
        if item.hasPrefix("lenc-pub-") {
            result.append(try Recipient(string: item))
        } else if let c = contacts.first(where: { $0.name.caseInsensitiveCompare(item) == .orderedSame }) {
            result.append(try Recipient(string: c.publicKey))
        } else if let mine = try? store.find(item) {
            result.append(try Recipient(string: mine.publicKey))
        } else if FileManager.default.fileExists(atPath: expandPath(item).path) {
            let text = try String(contentsOf: expandPath(item), encoding: .utf8)
            let keys = text.split(whereSeparator: \.isNewline)
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { $0.hasPrefix("lenc-pub-") }
            guard !keys.isEmpty else {
                throw LocalEncryptError.invalidKey("“\(item)” does not contain a public key (lenc-pub-…).")
            }
            result += try keys.map { try Recipient(string: $0) }
        } else {
            throw LocalEncryptError.invalidParameter("“\(item)” is not a public key, a contact or a key file. See `lenc contacts list`.")
        }
    }
    return Array(Set(result))
}

/// Destination options shared by encrypt and decrypt.
struct OutputOptions: ParsableArguments {
    @Option(name: [.short, .long], help: ArgumentHelp("Output file (only with a single input). Use - for standard output.", valueName: "path"))
    var output: String?

    @Option(name: .customLong("output-dir"), help: ArgumentHelp("Folder to write results into (default: next to each input).", valueName: "folder"))
    var outputDir: String?

    @Flag(name: [.short, .long], help: "Overwrite existing files.")
    var force = false

    @Flag(name: .customLong("keep-both"), help: "If the destination exists, pick a new name like “Report 2.pdf”.")
    var keepBoth = false

    @Flag(name: [.short, .long], help: "Only print errors.")
    var quiet = false

    var conflict: ConflictPolicy { force ? .overwrite : (keepBoth ? .keepBoth : .fail) }
}
