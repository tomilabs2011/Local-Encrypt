import ArgumentParser
import Foundation
import LocalEncryptCore
import LocalEncryptSystem

#if os(macOS)
import AppKit
#endif

enum Clipboard {
    static func read() -> String? {
        #if os(macOS)
        return NSPasteboard.general.string(forType: .string)
        #else
        return nil
        #endif
    }

    /// Copies text. With `sensitive`, the item is marked concealed (nspasteboard.org convention)
    /// so clipboard history managers do not record it.
    static func write(_ text: String, sensitive: Bool = false) -> Bool {
        #if os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        let ok = pb.setString(text, forType: .string)
        if sensitive {
            pb.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        }
        return ok
        #else
        return false
        #endif
    }
}

// MARK: - Text

struct TextCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "text",
        abstract: "Encrypt or decrypt short messages as copy-and-paste text.",
        subcommands: [TextEncrypt.self, TextDecrypt.self]
    )
}

struct TextEncrypt: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "encrypt",
        abstract: "Encrypt a message into an armored text block you can paste anywhere.",
        discussion: """
        EXAMPLES
          lenc text encrypt "meet at 6" -r alice      For Alice's public key
          echo "secret" | lenc text encrypt -p        With a password, from standard input
          lenc text encrypt --clipboard --copy -p     Encrypt the clipboard in place
        """
    )

    @Argument(help: "The message (omit to read standard input).")
    var message: String?

    @Flag(help: "Read the message from the clipboard.")
    var clipboard = false

    @Flag(help: "Copy the result to the clipboard instead of printing it.")
    var copy = false

    @OptionGroup(title: "How the message can be unlocked") var lock: LockOptions

    func run() throws {
        try guarded {
            let text: String
            if let message {
                text = message
            } else if clipboard {
                guard let c = Clipboard.read(), !c.isEmpty else { throw LocalEncryptError.invalidParameter("The clipboard has no text.") }
                text = c
            } else {
                if Term.stdinIsTTY { Term.info("Type the message, then press Ctrl-D:") }
                let data = try FileHandleSource(FileHandle.standardInput).readFully(Armor.maximumSize + 1)
                guard data.count <= Armor.maximumSize else { throw LocalEncryptError.limitExceeded("messages are limited to 64 MiB") }
                text = String(decoding: data, as: UTF8.self)
            }
            if lock.password.passwordStdin && message == nil && !clipboard {
                throw ValidationError("--password-stdin cannot be used while the message also comes from standard input.")
            }
            let (options, recovery) = try lock.build(prefs: ConfigurationStore.shared.load().preferences, store: IdentityStores.makeDefault())
            let armored = try LocalEncryptor.encrypt(text: text, options: options)
            if copy {
                guard Clipboard.write(armored) else { throw LocalEncryptError.unsupportedPlatform("clipboard") }
                Term.success("Encrypted message copied to the clipboard.")
            } else {
                Term.out(armored.trimmingCharacters(in: .newlines))
            }
            if let recovery { Term.info("Recovery key: " + recovery) }
        }
    }
}

struct TextDecrypt: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "decrypt",
        abstract: "Decrypt an armored message (from an argument, standard input or the clipboard)."
    )

    @Argument(help: "The armored message (omit to read standard input).")
    var message: String?

    @Flag(help: "Read the message from the clipboard.")
    var clipboard = false

    @Flag(help: "Copy the decrypted text to the clipboard instead of printing it.")
    var copy = false

    @OptionGroup(title: "Unlocking") var unlock: UnlockOptions

    func run() throws {
        try guarded {
            let input: String
            if let message {
                input = message
            } else if clipboard {
                guard let c = Clipboard.read() else { throw LocalEncryptError.invalidParameter("The clipboard has no text.") }
                input = c
            } else {
                if Term.stdinIsTTY { Term.info("Paste the message, then press Ctrl-D:") }
                input = String(decoding: try FileHandleSource(FileHandle.standardInput).readFully(Armor.maximumSize * 2), as: UTF8.self)
            }
            let data = Armor.looksArmored(input) ? try Armor.decode(input) : Data(input.utf8)
            let info = try LocalEncryptor.inspect(source: DataSource(data))
            let store = IdentityStores.makeDefault()
            let text = try unlock.withCredentials(store: store, hasPasswordSlot: { info.slots.contains { $0.kind == .password } }) { creds in
                try LocalEncryptor.decrypt(text: input, credentials: creds)
            }
            if copy {
                guard Clipboard.write(text, sensitive: true) else { throw LocalEncryptError.unsupportedPlatform("clipboard") }
                Term.success("Decrypted message copied to the clipboard.")
            } else {
                Term.out(text)
            }
        }
    }
}

// MARK: - Keys

struct Keys: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Manage your key pairs (for encrypting without sharing passwords).",
        discussion: """
        A key pair has a PUBLIC key (lenc-pub-…) you can share freely and a SECRET key
        (lenc-sec-…) that stays in your Keychain. Anyone with your public key can encrypt
        files that only you can open — no password needs to be exchanged.
        """,
        subcommands: [KeysGenerate.self, KeysList.self, KeysShow.self, KeysExport.self, KeysImport.self, KeysDelete.self]
    )
}

struct KeysGenerate: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "generate", abstract: "Create a new key pair and store it in the Keychain.", aliases: ["new"])

    @Option(name: .shortAndLong, help: "A name to recognise the key by.")
    var name: String = NSFullUserName().isEmpty ? "My key" : NSFullUserName()

    func run() throws {
        try guarded {
            let store = IdentityStores.makeDefault()
            let stored = try store.add(Identity(), name: name)
            Term.success("Created key “\(stored.name)” (fingerprint \(stored.fingerprint)).")
            Term.out("Your public key — share it with anyone who should be able to encrypt files for you:")
            Term.out()
            Term.out("  " + Term.style(stored.publicKey, .bold, .cyan))
            Term.out()
            Term.info("Back up your secret key with `lenc keys export \"\(stored.name)\" --secret -o key.txt` and keep it offline.")
            record(.success, "Created key “\(stored.name)”")
        }
    }
}

struct KeysList: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List your key pairs.", aliases: ["ls"])

    func run() throws {
        try guarded {
            let keys = try IdentityStores.makeDefault().list()
            if keys.isEmpty {
                Term.out("You have no keys yet. Create one with: lenc keys generate --name \"Your Name\"")
                return
            }
            let df = DateFormatter()
            df.dateStyle = .medium
            for k in keys {
                Term.out(Term.style(k.name, .bold) + "  " + Term.style("(\(k.fingerprint), created \(df.string(from: k.created)))", .dim))
                Term.out("  " + k.publicKey)
            }
        }
    }
}

struct KeysShow: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "show", abstract: "Print a public key (to share it).")

    @Argument(help: "Key name, id or public key prefix (defaults to your only key).")
    var key: String?

    func run() throws {
        try guarded {
            let store = IdentityStores.makeDefault()
            let k = try pickKey(key, store: store)
            Term.out(k.publicKey)
        }
    }
}

func pickKey(_ query: String?, store: IdentityStore) throws -> StoredIdentity {
    if let query { return try store.find(query) }
    let all = try store.list()
    if all.count == 1 { return all[0] }
    if all.isEmpty { throw LocalEncryptError.invalidParameter("You have no keys yet. Create one with `lenc keys generate`.") }
    throw LocalEncryptError.invalidParameter("You have several keys; say which one (see `lenc keys list`).")
}

struct KeysExport: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "export", abstract: "Export a public key, or (with --secret) back up a secret key.")

    @Argument(help: "Key name, id or public key prefix.")
    var key: String?

    @Flag(help: "Export the SECRET key. Anyone who gets it can read your files.")
    var secret = false

    @Option(name: [.short, .long], help: "Write to this file (created with private permissions).")
    var output: String?

    func run() throws {
        try guarded {
            let store = IdentityStores.makeDefault()
            let k = try pickKey(key, store: store)
            var text = "# LocalEncrypt key “\(k.name)” — fingerprint \(k.fingerprint)\n# public: \(k.publicKey)\n"
            if secret {
                text += try store.identity(id: k.id).stringValue + "\n"
            } else {
                text = k.publicKey + "\n"
            }
            if let output {
                let url = expandPath(output)
                guard !FileManager.default.fileExists(atPath: url.path) else { throw LocalEncryptError.outputExists(url.path) }
                guard FileManager.default.createFile(atPath: url.path, contents: Data(text.utf8), attributes: [.posixPermissions: secret ? 0o600 : 0o644]) else {
                    throw LocalEncryptError.io("Cannot write \(url.path).")
                }
                Term.success("Exported \(secret ? "secret" : "public") key to \(url.path)")
                if secret { Term.warn("Keep this file offline (e.g. on a USB stick in a drawer). Anyone with it can decrypt your files.") }
            } else {
                if secret && Term.stdoutIsTTY {
                    Term.warn("Printing a SECRET key to the screen.")
                }
                Term.out(text.trimmingCharacters(in: .newlines))
            }
            if secret { record(.warning, "Exported the secret key “\(k.name)”") }
        }
    }
}

struct KeysImport: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "import", abstract: "Import secret keys from a backup file (or - for standard input).")

    @Argument(help: "File containing lenc-sec-… lines.")
    var file: String

    @Option(name: .shortAndLong, help: "Name for the imported key(s).")
    var name: String = "Imported key"

    func run() throws {
        try guarded {
            let text: String
            if file == "-" {
                text = String(decoding: try FileHandleSource(FileHandle.standardInput).readFully(1 << 20), as: UTF8.self)
            } else {
                text = try String(contentsOf: expandPath(file), encoding: .utf8)
            }
            let store = IdentityStores.makeDefault()
            let ids = try Identity.parseAll(from: text)
            for (i, id) in ids.enumerated() {
                let stored = try store.add(id, name: ids.count > 1 ? "\(name) \(i + 1)" : name)
                Term.success("Imported “\(stored.name)” (\(stored.fingerprint))")
            }
            record(.info, "Imported \(ids.count) key(s)")
        }
    }
}

struct KeysDelete: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "delete", abstract: "Delete a key pair from the Keychain.", aliases: ["rm"])

    @Argument(help: "Key name, id or public key prefix.")
    var key: String

    @Flag(name: [.short, .long], help: "Do not ask for confirmation.")
    var yes = false

    func run() throws {
        try guarded {
            let store = IdentityStores.makeDefault()
            let k = try store.find(key)
            if !yes {
                guard Term.confirm("Delete key “\(k.name)” (\(k.fingerprint))? Files encrypted only to it can never be opened again unless you have a backup.") else {
                    throw LocalEncryptError.cancelled
                }
            }
            try store.delete(id: k.id)
            Term.success("Deleted key “\(k.name)”.")
            record(.warning, "Deleted key “\(k.name)”")
        }
    }
}

// MARK: - Contacts

struct Contacts: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Remember other people's public keys by name.",
        discussion: "Then encrypt for them with `lenc encrypt file -r <name>`.",
        subcommands: [ContactsAdd.self, ContactsList.self, ContactsRemove.self]
    )
}

struct ContactsAdd: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add", abstract: "Add a contact.")

    @Argument(help: "Their name.")
    var name: String

    @Argument(help: "Their public key (lenc-pub-…).")
    var publicKey: String

    func run() throws {
        try guarded {
            let recipient = try Recipient(string: publicKey)
            try ConfigurationStore.shared.update { config in
                if config.contacts.contains(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) {
                    throw LocalEncryptError.invalidParameter("A contact named “\(name)” already exists.")
                }
                config.contacts.append(Contact(name: name, publicKey: recipient.stringValue))
            }
            Term.success("Added \(name) (fingerprint \(recipient.fingerprint)). Compare the fingerprint with them to be sure the key is really theirs.")
        }
    }
}

struct ContactsList: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List contacts.", aliases: ["ls"])

    func run() throws {
        try guarded {
            let contacts = ConfigurationStore.shared.load().contacts
            if contacts.isEmpty {
                Term.out("No contacts yet. Add one with: lenc contacts add \"Alice\" lenc-pub-…")
            }
            for c in contacts.sorted(by: { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }) {
                Term.out(Term.style(c.name, .bold) + "  " + Term.style("(\(c.recipient?.fingerprint ?? "invalid key"))", .dim))
                Term.out("  " + c.publicKey)
            }
        }
    }
}

struct ContactsRemove: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "remove", abstract: "Remove a contact.", aliases: ["rm"])

    @Argument(help: "The contact's name.")
    var name: String

    func run() throws {
        try guarded {
            var removed = false
            try ConfigurationStore.shared.update { config in
                let before = config.contacts.count
                config.contacts.removeAll { $0.name.caseInsensitiveCompare(name) == .orderedSame }
                removed = config.contacts.count < before
            }
            guard removed else { throw LocalEncryptError.invalidParameter("No contact named “\(name)”.") }
            Term.success("Removed \(name).")
        }
    }
}

// MARK: - Passwords & key files

struct PasswordCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "password",
        abstract: "Generate strong passwords or check how strong one is.",
        subcommands: [PasswordGenerate.self, PasswordCheck.self]
    )
}

struct PasswordGenerate: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "generate", abstract: "Generate random passwords.", aliases: ["gen"])

    @Option(name: .shortAndLong, help: "Length in characters.")
    var length = 20

    @Option(name: .shortAndLong, help: "How many to generate.")
    var count = 1

    @Flag(name: .customLong("no-symbols"), help: "Only letters and digits.")
    var noSymbols = false

    @Flag(help: "Generate a recovery-key style code (XXXXX-XXXXX-…) instead.")
    var recovery = false

    func validate() throws {
        if !(8...256).contains(length) { throw ValidationError("--length must be between 8 and 256.") }
        if !(1...100).contains(count) { throw ValidationError("--count must be between 1 and 100.") }
    }

    func run() throws {
        for _ in 0..<count {
            if recovery {
                Term.out(PasswordGenerator.recoveryKey())
            } else {
                Term.out(PasswordGenerator.generate(.init(length: length, symbols: !noSymbols)))
            }
        }
    }
}

struct PasswordCheck: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "check", abstract: "Estimate a password's strength (asked for securely; nothing is stored or sent).")

    func run() throws {
        try guarded {
            let pw = try Term.readSecret("Password to check: ")
            let s = PasswordStrength.evaluate(pw)
            Term.out("Strength: \(s.level.label) (~\(Int(s.bits)) bits)")
            for tip in s.feedback { Term.out("  • " + tip) }
            if s.feedback.isEmpty { Term.out("  • Looks good.") }
        }
    }
}

struct KeyFileCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "keyfile",
        abstract: "Create a random key file (use with --keyfile or --require-keyfile).",
        discussion: "Keep key files off the computer when possible (e.g. on a USB stick). Losing the key file means losing access."
    )

    @Argument(help: "Where to save the new key file.")
    var path: String

    func run() throws {
        try guarded {
            let url = expandPath(path)
            guard !FileManager.default.fileExists(atPath: url.path) else { throw LocalEncryptError.outputExists(url.path) }
            guard FileManager.default.createFile(atPath: url.path, contents: KeyFile.generate(), attributes: [.posixPermissions: 0o600]) else {
                throw LocalEncryptError.io("Cannot write \(url.path).")
            }
            Term.success("Created key file \(url.path) (64 random bytes). Back it up — without it, files locked to it cannot be opened.")
        }
    }
}
