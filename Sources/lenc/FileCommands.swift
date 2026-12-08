import ArgumentParser
import Foundation
import LocalEncryptCore
import LocalEncryptSystem

struct Encrypt: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Encrypt files or folders into .lenc files.",
        discussion: """
        Each file or folder becomes one .lenc file next to it (or in --output-dir).
        A folder is packed into a single encrypted file, names and all.

        By default you are asked for a password. You can instead (or additionally) lock
        the file to public keys (-r), your own keys (--to-self) or key files (--keyfile).
        Any ONE of the chosen methods can unlock the file.

        EXAMPLES
          lenc encrypt taxes.pdf                      Ask for a password, write taxes.pdf.lenc
          lenc encrypt Photos/ --recovery-key         Encrypt a folder, also print a recovery key
          lenc encrypt report.docx -r alice -r bob    Only Alice and Bob can open it
          lenc encrypt notes.txt --to-self --shred    No password; original securely deleted
          tar c dir | lenc encrypt - -p -o dir.lenc   Encrypt standard input
        """,
        aliases: ["enc", "e"]
    )

    @Argument(help: ArgumentHelp("Files or folders to encrypt (use - for standard input).", valueName: "path"))
    var paths: [String]

    @OptionGroup(title: "How the file can be unlocked") var lock: LockOptions
    @OptionGroup(title: "Output") var output: OutputOptions

    @Flag(name: .customLong("hide-name"), help: "Give the encrypted file a random name (the real name is stored inside, encrypted).")
    var hideName = false

    @Flag(name: [.customLong("shred"), .customLong("delete-original")], help: "Securely delete each original after its encrypted copy has been verified.")
    var shred = false

    @Flag(help: "Write ASCII-armored text instead of binary (for e-mail or chat; files up to 64 MiB).")
    var armor = false

    func validate() throws {
        if paths.isEmpty { throw ValidationError("Give at least one file or folder to encrypt.") }
        if output.output != nil && paths.count > 1 {
            throw ValidationError("--output can only be used with a single input; use --output-dir for several.")
        }
        if paths.contains("-") && paths.count > 1 { throw ValidationError("Standard input (-) cannot be combined with other inputs.") }
        if paths.contains("-") && lock.password.passwordStdin {
            throw ValidationError("--password-stdin cannot be used while encrypting standard input; use --password-file.")
        }
    }

    func run() throws {
        try guarded {
            let config = ConfigurationStore.shared.load()
            let store = IdentityStores.makeDefault()
            let (options, recovery) = try lock.build(prefs: config.preferences, store: store)

            if paths == ["-"] {
                try encryptStdin(options)
            } else {
                var failures = 0
                for path in paths {
                    do {
                        try encryptOne(expandPath(path), options: options, prefs: config.preferences)
                    } catch {
                        failures += 1
                        Term.error("\(path): \(LocalEncryptError.wrap(error).localizedDescription)")
                        record(.error, "Encrypting “\((path as NSString).lastPathComponent)” failed: \(LocalEncryptError.wrap(error).localizedDescription)")
                    }
                }
                if failures > 0 {
                    if let recovery { printRecovery(recovery) }
                    throw ExitCode(Exit.failure)
                }
            }
            if let recovery { printRecovery(recovery) }
        }
    }

    func printRecovery(_ key: String) {
        Term.info("")
        Term.info(Term.style("RECOVERY KEY", .bold, .yellow, forStdout: false) + " (also unlocks the file — store it somewhere safe, it is shown only once):")
        Term.info("  " + Term.style(key, .bold, forStdout: false))
    }

    func encryptStdin(_ options: EncryptionOptions) throws {
        let target = output.output ?? "-"
        if target == "-" && Term.stdoutIsTTY && !armor {
            throw LocalEncryptError.invalidParameter("Refusing to write binary data to the terminal. Use -o <file> or --armor.")
        }
        if armor {
            let input = try FileHandleSource(FileHandle.standardInput).readFully(Armor.maximumSize + 1)
            guard input.count <= Armor.maximumSize else { throw LocalEncryptError.limitExceeded("armored output is limited to 64 MiB of input") }
            let text = Armor.encode(try LocalEncryptor.encrypt(data: input, kind: .file, options: options))
            try writeText(text, to: target)
            return
        }
        if target == "-" {
            try LocalEncryptor.encrypt(stream: FileHandleSource(FileHandle.standardInput), to: FileHandleSink(FileHandle.standardOutput), name: nil, options: options)
        } else {
            let url = expandPath(target)
            if FileManager.default.fileExists(atPath: url.path) && !output.force {
                throw LocalEncryptError.outputExists(url.path)
            }
            let tmp = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).partial-\(UUID().uuidString.prefix(8))")
            guard FileManager.default.createFile(atPath: tmp.path, contents: nil, attributes: [.posixPermissions: 0o600]),
                  let handle = try? FileHandle(forWritingTo: tmp) else {
                throw LocalEncryptError.io("Cannot create \(url.path).")
            }
            do {
                try LocalEncryptor.encrypt(stream: FileHandleSource(FileHandle.standardInput), to: FileHandleSink(handle), name: nil, options: options)
                try handle.close()
                if FileManager.default.fileExists(atPath: url.path) {
                    _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
                } else {
                    try FileManager.default.moveItem(at: tmp, to: url)
                }
            } catch {
                try? handle.close()
                try? FileManager.default.removeItem(at: tmp)
                throw error
            }
            if !output.quiet { Term.success("Encrypted standard input → \(url.path)") }
        }
    }

    func writeText(_ text: String, to target: String) throws {
        if target == "-" {
            FileHandle.standardOutput.write(Data(text.utf8))
        } else {
            let url = expandPath(target)
            if FileManager.default.fileExists(atPath: url.path) && !output.force { throw LocalEncryptError.outputExists(url.path) }
            try Data(text.utf8).write(to: url, options: .atomic)
            if !output.quiet { Term.success("Wrote \(url.path)") }
        }
    }

    func encryptOne(_ input: URL, options: EncryptionOptions, prefs: Preferences) throws {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: input.path, isDirectory: &isDir) else {
            throw LocalEncryptError.io("“\(input.path)” does not exist.")
        }
        if armor {
            guard !isDir.boolValue else { throw LocalEncryptError.invalidParameter("--armor works with files, not folders.") }
            let data = try Data(contentsOf: input)
            guard data.count <= Armor.maximumSize else { throw LocalEncryptError.limitExceeded("--armor is limited to files up to 64 MiB") }
            let text = Armor.encode(try LocalEncryptor.encrypt(data: data, kind: .file, name: input.lastPathComponent, options: options))
            let target = output.output ?? (output.outputDir.map { expandPath($0).appendingPathComponent(input.lastPathComponent + ".lenc.txt").path }
                ?? input.path + ".lenc.txt")
            try writeText(text, to: target)
            if shred { try SecureDelete.remove(input) }
            record(.success, "Encrypted “\(input.lastPathComponent)” (armored)")
            return
        }

        let name = LocalEncryptor.encryptedName(for: input, hideName: hideName || prefs.hideFileNames)
        let destination: URL
        if let o = output.output {
            destination = expandPath(o)
        } else if let dir = output.outputDir {
            destination = expandPath(dir).appendingPathComponent(name)
        } else {
            destination = input.deletingLastPathComponent().appendingPathComponent(name)
        }

        let progress = ProgressLine("Encrypting \(input.lastPathComponent)", quiet: output.quiet)
        let control = progress.makeControl()
        let result: EncryptionResult
        do {
            if shred {
                result = try LocalEncryptor.encryptAndVerify(input, to: destination, options: options, conflict: output.conflict, control: control)
            } else {
                result = try LocalEncryptor.encrypt(input, to: destination, options: options, conflict: output.conflict, control: control)
            }
            progress.finish()
        } catch {
            progress.finish()
            throw error
        }
        if shred {
            try SecureDelete.remove(input)
        }
        if !output.quiet {
            let what = result.kind == .directory ? "folder" : "file"
            Term.success("Encrypted \(what) “\(input.lastPathComponent)” → \(result.output.path)  (\(Term.bytes(result.encryptedBytes)))"
                + (shred ? " — original securely deleted" : ""))
            for s in result.skipped.prefix(5) { Term.warn("Skipped special file: \(s)") }
            if result.skipped.count > 5 { Term.warn("…and \(result.skipped.count - 5) more special files skipped.") }
        }
        record(.success, "Encrypted “\(input.lastPathComponent)” → “\(result.output.lastPathComponent)”" + (shred ? " (original deleted)" : ""))
    }
}

struct Decrypt: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Decrypt .lenc files (and armored messages) back to the original files or folders.",
        discussion: """
        The original name is restored from inside the encrypted file. Your secret keys
        in the Keychain are tried automatically; if the file needs a password you will be
        asked for it. Nothing is written unless the whole file is authentic.

        EXAMPLES
          lenc decrypt taxes.pdf.lenc                   Restore taxes.pdf next to it
          lenc decrypt *.lenc --output-dir ~/Desktop    Decrypt many files into one folder
          lenc decrypt secret.lenc -o - | less          Decrypt to standard output
          lenc decrypt msg.lenc --keyfile ~/key.bin     Unlock with a key file
        """,
        aliases: ["dec", "d"]
    )

    @Argument(help: ArgumentHelp("Encrypted files (use - for standard input).", valueName: "path"))
    var paths: [String]

    @OptionGroup(title: "Unlocking") var unlock: UnlockOptions
    @OptionGroup(title: "Output") var output: OutputOptions

    @Flag(name: .customLong("delete-encrypted"), help: "Delete each .lenc file after it was decrypted successfully.")
    var deleteEncrypted = false

    func validate() throws {
        if paths.isEmpty { throw ValidationError("Give at least one .lenc file to decrypt.") }
        if output.output != nil && paths.count > 1 {
            throw ValidationError("--output can only be used with a single input; use --output-dir for several.")
        }
        if paths.contains("-") && paths.count > 1 { throw ValidationError("Standard input (-) cannot be combined with other inputs.") }
    }

    func run() throws {
        try guarded {
            let store = IdentityStores.makeDefault()
            if paths == ["-"] {
                try decryptStdin(store: store)
                return
            }
            var failures = 0
            for path in paths {
                do {
                    try decryptOne(expandPath(path), store: store)
                } catch {
                    let le = LocalEncryptError.wrap(error)
                    if paths.count == 1 { throw le }
                    failures += 1
                    Term.error("\(path): \(le.localizedDescription)")
                    record(.error, "Decrypting “\((path as NSString).lastPathComponent)” failed: \(le.localizedDescription)")
                }
            }
            if failures > 0 { throw ExitCode(Exit.failure) }
        }
    }

    func decryptStdin(store: IdentityStore) throws {
        let data = try FileHandleSource(FileHandle.standardInput).readFully(Armor.maximumSize * 2)
        let target = output.output ?? "-"
        let creds = try unlock.baseCredentials(store: store)
        let result = try LocalEncryptor.decrypt(data: data, credentials: creds, limit: Int.max)
        if target == "-" {
            FileHandle.standardOutput.write(result.data)
        } else {
            let url = expandPath(target)
            if FileManager.default.fileExists(atPath: url.path) && !output.force { throw LocalEncryptError.outputExists(url.path) }
            try result.data.write(to: url, options: .atomic)
            if !output.quiet { Term.success("Decrypted standard input → \(url.path)") }
        }
    }

    func decryptOne(_ input: URL, store: IdentityStore) throws {
        let info = try LocalEncryptor.inspect(input)
        let hasPasswordSlot = info.slots.contains { $0.kind == .password }

        if output.output == "-" {
            try unlock.withCredentials(store: store, hasPasswordSlot: { hasPasswordSlot }) { creds in
                let source = try LocalEncryptor.openSource(input)
                try LocalEncryptor.decrypt(stream: source, to: FileHandleSink(FileHandle.standardOutput), credentials: creds)
            }
            return
        }

        var directory: URL? = output.outputDir.map(expandPath)
        var name: String?
        if let o = output.output {
            let url = expandPath(o)
            directory = url.deletingLastPathComponent()
            name = url.lastPathComponent
        }
        if let directory {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        }
        let progress = ProgressLine("Decrypting \(input.lastPathComponent)", quiet: output.quiet)
        let result: DecryptionResult
        do {
            result = try unlock.withCredentials(store: store, hasPasswordSlot: { hasPasswordSlot }) { creds in
                try LocalEncryptor.decrypt(input, into: directory, outputName: name, credentials: creds,
                                           conflict: output.conflict, control: progress.makeControl())
            }
            progress.finish()
        } catch {
            progress.finish()
            throw error
        }
        if deleteEncrypted {
            try FileManager.default.removeItem(at: input)
        }
        if !output.quiet {
            let what = result.metadata.kind == .directory ? "folder" : "file"
            Term.success("Decrypted \(what) → \(result.output.path)" + (deleteEncrypted ? " (encrypted copy removed)" : ""))
        }
        record(.success, "Decrypted “\(input.lastPathComponent)” → “\(result.output.lastPathComponent)”")
    }
}

struct Info: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Show what a .lenc file is locked with — no password needed.",
        discussion: "Lists the cipher, key slots (password, key file, public keys) and sizes. Names and contents stay hidden.",
        aliases: ["inspect"]
    )

    @Argument(help: ArgumentHelp("Encrypted files.", valueName: "path"))
    var paths: [String]

    func run() throws {
        try guarded {
            for (i, path) in paths.enumerated() {
                let url = expandPath(path)
                let info = try LocalEncryptor.inspect(url)
                if i > 0 { Term.out() }
                Term.out(Term.style(url.lastPathComponent, .bold))
                Term.out("  Format        LocalEncrypt v\(info.version)")
                Term.out("  Cipher        \(info.cipher.displayName), \(info.chunkSize / 1024) KiB chunks")
                if let total = info.totalSize { Term.out("  File size     \(Term.bytes(total))") }
                if let p = info.approximatePayloadSize { Term.out("  Content size  ≈ \(Term.bytes(p)) (exact size is encrypted)") }
                Term.out("  Unlocks with  \(info.slots.count) key slot\(info.slots.count == 1 ? "" : "s"):")
                for (n, slot) in info.slots.enumerated() {
                    Term.out("    #\(n + 1)  \(slot.summary)")
                }
            }
        }
    }
}

struct Verify: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Check that .lenc files are intact and that you can open them (nothing is written).",
        discussion: "Decrypts every byte in memory and checks its authenticity. Use it before deleting originals or after copying backups."
    )

    @Argument(help: ArgumentHelp("Encrypted files.", valueName: "path"))
    var paths: [String]

    @OptionGroup(title: "Unlocking") var unlock: UnlockOptions

    func run() throws {
        try guarded {
            let store = IdentityStores.makeDefault()
            var failures = 0
            for path in paths {
                let url = expandPath(path)
                do {
                    let info = try LocalEncryptor.inspect(url)
                    let progress = ProgressLine("Verifying \(url.lastPathComponent)")
                    let meta = try unlock.withCredentials(store: store, hasPasswordSlot: { info.slots.contains { $0.kind == .password } }) { creds in
                        try LocalEncryptor.verify(url, credentials: creds, control: progress.makeControl())
                    }
                    progress.finish()
                    var detail = meta.kind == .directory ? "folder" : (meta.kind == .text ? "text" : "file")
                    if let n = meta.name { detail += " “\(n)”" }
                    if let s = meta.size { detail += ", \(Term.bytes(s))" }
                    if let c = meta.itemCount { detail += ", \(c) items" }
                    Term.success("\(url.lastPathComponent): OK — authentic and complete (\(detail))")
                } catch {
                    let le = LocalEncryptError.wrap(error)
                    if paths.count == 1 { throw le }
                    failures += 1
                    Term.error("\(url.lastPathComponent): \(le.localizedDescription)")
                }
            }
            if failures > 0 { throw ExitCode(Exit.integrity) }
        }
    }
}

struct Rekey: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Add or remove passwords, key files and recipients of a .lenc file.",
        discussion: """
        The contents are not re-encrypted, so this is instant even for huge files.
        Slots are numbered as shown by `lenc info`.

        EXAMPLES
          lenc rekey file.lenc --add-password             Add a second password
          lenc rekey file.lenc --add-recipient alice      Let Alice open it too
          lenc rekey file.lenc --remove-slot 2            Remove key slot #2
          lenc rekey file.lenc --add-recovery-key         Add a recovery key

        Note: someone who could already open the file may have kept its internal key.
        To fully revoke access, decrypt and encrypt the file again.
        """
    )

    @Argument(help: ArgumentHelp("The encrypted file.", valueName: "path"))
    var path: String

    @OptionGroup(title: "Unlocking (current credentials)") var unlock: UnlockOptions

    @Flag(name: .customLong("add-password"), help: "Add a new password (asked for securely).")
    var addPassword = false

    @Option(name: .customLong("add-recipient"), help: ArgumentHelp("Add a public key / contact / key file. Repeatable.", valueName: "key"))
    var addRecipient: [String] = []

    @Option(name: .customLong("add-keyfile"), help: ArgumentHelp("Add a key file that can unlock the file. Repeatable.", valueName: "file"))
    var addKeyFile: [String] = []

    @Flag(name: .customLong("add-recovery-key"), help: "Add a newly generated recovery key.")
    var addRecoveryKey = false

    @Option(name: .customLong("remove-slot"), help: ArgumentHelp("Remove key slot number N (see `lenc info`). Repeatable.", valueName: "N"))
    var removeSlot: [Int] = []

    @Option(help: ArgumentHelp("Strength for new passwords: fast, standard, strong, maximum.", valueName: "level"))
    var strength: KeyStrength?

    @Flag(name: .customLong("allow-weak"), help: "Accept a weak password (not recommended).")
    var allowWeak = false

    func run() throws {
        try guarded {
            let url = expandPath(path)
            let store = IdentityStores.makeDefault()
            let info = try LocalEncryptor.inspect(url)
            let prefs = ConfigurationStore.shared.load().preferences
            var add = EncryptionOptions(strength: strength ?? prefs.keyStrength)
            add.enforcePasswordPolicy = !allowWeak
            add.recipients = try resolveRecipients(addRecipient, store: store)
            add.keyFiles = try addKeyFile.map { try KeyFile(url: expandPath($0)) }
            var recovery: String?
            if addRecoveryKey {
                let k = PasswordGenerator.recoveryKey()
                add.passwords.append(PasswordCredential(k))
                recovery = k
            }
            let remove = Set(removeSlot.map { $0 - 1 })
            guard addPassword || !add.recipients.isEmpty || !add.keyFiles.isEmpty || recovery != nil || !remove.isEmpty else {
                throw ValidationError("Nothing to change. Use --add-password, --add-recipient, --add-keyfile, --add-recovery-key or --remove-slot.")
            }
            try unlock.withCredentials(store: store, hasPasswordSlot: { info.slots.contains { $0.kind == .password } }) { creds in
                // Check the credentials before asking for a new password.
                let source = try LocalEncryptor.openSource(url)
                _ = try LocalEncryptor.unlockHeader(source: source, credentials: creds)
                var finalAdd = add
                if addPassword {
                    finalAdd.passwords.insert(PasswordCredential(try Term.readNewPassword("new password", allowWeak: allowWeak)), at: 0)
                }
                try LocalEncryptor.rekey(url, credentials: creds, add: finalAdd, removeSlots: remove)
            }
            Term.success("Updated \(url.lastPathComponent). It now unlocks with:")
            for (n, slot) in try LocalEncryptor.inspect(url).slots.enumerated() {
                Term.out("    #\(n + 1)  \(slot.summary)")
            }
            if let recovery {
                Term.info(Term.style("RECOVERY KEY", .bold, .yellow, forStdout: false) + " (store it somewhere safe, it is shown only once):")
                Term.info("  " + recovery)
            }
            record(.success, "Changed the keys of “\(url.lastPathComponent)”")
        }
    }
}

struct Passwd: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Change the password of a .lenc file (instant; contents are not re-encrypted).",
        discussion: "Replaces every password slot with one new password. Key files and recipients are kept."
    )

    @Argument(help: ArgumentHelp("The encrypted file.", valueName: "path"))
    var path: String

    @OptionGroup(title: "Unlocking (current password)") var unlock: UnlockOptions

    @Option(help: ArgumentHelp("Strength for the new password: fast, standard, strong, maximum.", valueName: "level"))
    var strength: KeyStrength?

    @Flag(name: .customLong("allow-weak"), help: "Accept a weak password (not recommended).")
    var allowWeak = false

    func run() throws {
        try guarded {
            let url = expandPath(path)
            let store = IdentityStores.makeDefault()
            let info = try LocalEncryptor.inspect(url)
            let passwordSlots = Set(info.slots.enumerated().filter { $0.element.kind == .password }.map(\.offset))
            try unlock.withCredentials(store: store, hasPasswordSlot: { !passwordSlots.isEmpty }) { creds in
                let source = try LocalEncryptor.openSource(url)
                _ = try LocalEncryptor.unlockHeader(source: source, credentials: creds)
                let pw = try Term.readNewPassword("new password", allowWeak: allowWeak)
                var add = EncryptionOptions(passwords: [PasswordCredential(pw)],
                                            strength: strength ?? ConfigurationStore.shared.load().preferences.keyStrength)
                add.enforcePasswordPolicy = !allowWeak
                try LocalEncryptor.rekey(url, credentials: creds, add: add, removeSlots: passwordSlots)
            }
            Term.success("Password changed for \(url.lastPathComponent).")
            record(.success, "Changed the password of “\(url.lastPathComponent)”")
        }
    }
}

struct Shred: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Securely delete files or folders (best effort — read the note).",
        discussion: """
        Overwrites each file with random data, then removes it. On SSDs and APFS this cannot
        guarantee the old data is physically gone (the drive may keep copies; snapshots and
        Time Machine may too). The reliable approach is to keep sensitive files encrypted
        from the start and to turn on FileVault.
        """,
        aliases: ["wipe"]
    )

    @Argument(help: ArgumentHelp("Files or folders to delete.", valueName: "path"))
    var paths: [String]

    @Option(help: "Number of overwrite passes (1–7).")
    var passes = 1

    @Flag(name: [.short, .long], help: "Do not ask for confirmation.")
    var yes = false

    func validate() throws {
        if paths.isEmpty { throw ValidationError("Give at least one file or folder.") }
        if !(1...7).contains(passes) { throw ValidationError("--passes must be between 1 and 7.") }
    }

    func run() throws {
        try guarded {
            let urls = paths.map(expandPath)
            for u in urls where !FileManager.default.fileExists(atPath: u.path) {
                throw LocalEncryptError.io("“\(u.path)” does not exist.")
            }
            if !yes {
                let list = urls.map { "  " + $0.path }.joined(separator: "\n")
                guard Term.confirm("Permanently delete:\n\(list)\nThis cannot be undone. Continue?") else {
                    throw LocalEncryptError.cancelled
                }
            }
            for u in urls {
                let progress = ProgressLine("Shredding \(u.lastPathComponent)")
                let control = progress.makeControl()
                control.setTotal(SecureDelete.totalSize(of: u) * Int64(passes))
                try SecureDelete.remove(u, passes: passes, control: control)
                progress.finish()
                Term.success("Deleted \(u.path)")
                record(.info, "Securely deleted “\(u.lastPathComponent)”")
            }
        }
    }
}
