import ArgumentParser
import Foundation
import LocalEncryptCore
import LocalEncryptSystem

@main
struct Lenc: ParsableCommand {
    static var platformGroups: [CommandGroup] {
        #if os(macOS)
        return [
            CommandGroup(name: "Vaults & disks (macOS)", subcommands: [VaultCommand.self, DiskCommand.self, LockAll.self]),
            CommandGroup(name: "Automation (macOS)", subcommands: [WatchCommand.self, AgentCommand.self]),
        ]
        #else
        return []
        #endif
    }

    static let configuration = CommandConfiguration(
        commandName: "lenc",
        abstract: "LocalEncrypt — encrypt files, folders, messages, vaults and disks. Everything stays on your Mac.",
        discussion: """
        New here? Run `lenc intro` for a two-minute tour, or `lenc demo` to watch a safe
        demonstration. Every command explains itself with `lenc help <command>`.
        """,
        version: LocalEncryptVersion.string,
        groupedSubcommands: [
            CommandGroup(name: "Getting started", subcommands: [Intro.self, Demo.self, Guide.self]),
            CommandGroup(name: "Files & folders", subcommands: [Encrypt.self, Decrypt.self, Info.self, Verify.self, Rekey.self, Passwd.self, Shred.self]),
            CommandGroup(name: "Messages", subcommands: [TextCommand.self]),
            CommandGroup(name: "Keys & passwords", subcommands: [Keys.self, Contacts.self, PasswordCommand.self, KeyFileCommand.self]),
        ] + platformGroups + [
            CommandGroup(name: "Settings", subcommands: [ConfigCommand.self, LogCommand.self]),
        ]
    )

    func run() throws {
        // `lenc` with no arguments: show the introduction the first time, the overview afterwards.
        var config = ConfigurationStore.shared.load()
        if !config.preferences.cliIntroShown {
            Intro.printIntro()
            config.preferences.cliIntroShown = true
            try? ConfigurationStore.shared.save(config)
            return
        }
        Overview.print()
    }
}

enum Overview {
    static func print() {
        let b: (String) -> String = { Term.style($0, .bold) }
        let d: (String) -> String = { Term.style($0, .dim) }
        Term.out(b("LocalEncrypt \(LocalEncryptVersion.string)") + d(" — private, local encryption"))
        Term.out()
        Term.out(b("Everyday commands"))
        Term.out("  lenc encrypt <file|folder>      " + d("lock with a password (or -r person, --to-self)"))
        Term.out("  lenc decrypt <file.lenc>        " + d("restore the original"))
        Term.out("  lenc text encrypt \"message\"     " + d("make a paste-able encrypted message"))
        Term.out("  lenc info <file.lenc>           " + d("see how a file is locked (no password)"))
        Term.out("  lenc verify <file.lenc>         " + d("check a file is intact"))
        #if os(macOS)
        Term.out("  lenc vault create ~/Private     " + d("an encrypted drive in a single file"))
        Term.out("  lenc disk list                  " + d("encrypt / unlock / auto-unlock external disks"))
        Term.out("  lenc watch add <folder>         " + d("auto-encrypt anything dropped in a folder"))
        Term.out("  lenc lock                       " + d("lock every encrypted disk and close every vault now"))
        #endif
        Term.out()
        Term.out(b("Learn more"))
        Term.out("  lenc intro                      " + d("the friendly two-minute tour"))
        Term.out("  lenc demo                       " + d("a safe, live demonstration"))
        Term.out("  lenc guide <topic>              " + d("files, text, keys, vaults, disks, automation, security"))
        Term.out("  lenc help                       " + d("every command, grouped"))
        Term.out("  lenc help <command>             " + d("details and examples for one command"))
    }
}

struct Intro: ParsableCommand {
    static let configuration = CommandConfiguration(abstract: "A friendly introduction to LocalEncrypt (shown on first use).", aliases: ["welcome", "tour"])

    func run() throws {
        Self.printIntro()
        var config = ConfigurationStore.shared.load()
        if !config.preferences.cliIntroShown {
            config.preferences.cliIntroShown = true
            try? ConfigurationStore.shared.save(config)
        }
    }

    static func printIntro() {
        let b: (String) -> String = { Term.style($0, .bold) }
        let c: (String) -> String = { Term.style($0, .cyan) }
        let d: (String) -> String = { Term.style($0, .dim) }
        Term.out(b("""

          ╭──────────────────────────────────────────────╮
          │   🔐  Welcome to LocalEncrypt (lenc)          │
          ╰──────────────────────────────────────────────╯
        """))
        Term.out("""
          LocalEncrypt protects your files with strong, modern encryption.
          Nothing is uploaded anywhere — everything happens on this computer.

        \(b("1. Encrypt a file or folder"))
             \(c("lenc encrypt taxes.pdf"))
             You choose a password; you get \(c("taxes.pdf.lenc")). Without the password it is
             unreadable — names, sizes and contents included. Folders become one file.

        \(b("2. Open it again"))
             \(c("lenc decrypt taxes.pdf.lenc"))
             The original comes back, with its name and dates. If anything was damaged or
             tampered with, LocalEncrypt refuses and writes nothing.

        \(b("3. Skip passwords with keys"))
             \(c("lenc keys generate"))          creates your key pair (kept in the Keychain)
             \(c("lenc encrypt notes.txt --to-self"))   only you can open it, no password
             \(c("lenc encrypt plan.pdf -r alice"))    only Alice can open it (after
                                                 \(c("lenc contacts add alice lenc-pub-…")))

        \(b("4. Messages"))
             \(c("lenc text encrypt \"see you at 6\" -r alice"))  → paste the block anywhere
        """)
        #if os(macOS)
        Term.out("""

        \(b("5. Vaults and disks"))
             \(c("lenc vault create ~/Private --size 5G"))   an encrypted drive in one file
             \(c("lenc disk encrypt \"My Passport\""))         encrypt an external disk
             \(c("lenc disk auto \"My Passport\" --unlock on --lock-on-sleep on"))

        \(b("6. Automation"))
             \(c("lenc watch add ~/Secure-Inbox --to-self"))  auto-encrypt dropped files
             \(c("lenc agent install"))                      keep automation running
        """)
        #endif
        Term.out("""

        \(b("Golden rules"))
             • There is no back door. A forgotten password cannot be recovered —
               add a recovery key with \(c("--recovery-key")) or use a key pair.
             • Use long passwords: four or more random words beat short complicated ones.
               \(c("lenc password generate")) makes one for you.

        \(d("Next: try `lenc demo` (safe, uses a temporary folder) or `lenc help`."))
        \(d("Show this again any time with `lenc intro`."))

        """)
    }
}

struct Demo: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Watch a safe, live demonstration in a temporary folder (touches none of your files)."
    )

    @Flag(help: "Run without pauses.")
    var fast = false

    func run() throws {
        try guarded {
            let b: (String) -> String = { Term.style($0, .bold) }
            let c: (String) -> String = { Term.style($0, .cyan) }
            func pause() {
                if !fast && Term.stdinIsTTY {
                    Term.info(Term.style("   (press Return to continue)", .dim, forStdout: false))
                    _ = readLine()
                }
            }
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lenc-demo-\(UUID().uuidString.prefix(8))")
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: dir) }

            Term.out(b("\nLocalEncrypt demo") + " — working in a temporary folder that is deleted afterwards.\n")

            let original = dir.appendingPathComponent("diary.txt")
            let secretText = "Dear diary, today I learned how to encrypt files.\n"
            try Data(secretText.utf8).write(to: original)
            Term.out(b("Step 1.") + " A private file: " + c(original.lastPathComponent))
            Term.out("   “\(secretText.trimmingCharacters(in: .newlines))”")
            pause()

            let password = "correct-horse-battery-staple"
            var options = EncryptionOptions(passwords: [PasswordCredential(password)], strength: .fast)
            options.enforcePasswordPolicy = false
            let result = try LocalEncryptor.encrypt(original, options: options)
            Term.out(b("Step 2.") + " Encrypt it with the password " + c("\"\(password)\"") + ":")
            Term.out("   " + c("lenc encrypt diary.txt"))
            Term.out("   → \(result.output.lastPathComponent) (\(result.encryptedBytes) bytes). Here is what anyone else sees:")
            let bytes = try Data(contentsOf: result.output)
            let hex = bytes.prefix(48).map { String(format: "%02x", $0) }.joined(separator: " ")
            Term.out("   " + Term.style(hex + " …", .dim))
            pause()

            Term.out(b("Step 3.") + " Without the password, nothing can be learned — even the name is hidden:")
            Term.out("   " + c("lenc info diary.txt.lenc"))
            let info = try LocalEncryptor.inspect(result.output)
            for slot in info.slots { Term.out("   • unlocks with: \(slot.summary)") }
            do {
                _ = try LocalEncryptor.decrypt(data: bytes, credentials: DecryptionCredentials(passwords: ["wrong guess"]))
            } catch {
                Term.out("   A wrong password is rejected: " + Term.style(LocalEncryptError.wrap(error).localizedDescription, .red))
            }
            pause()

            Term.out(b("Step 4.") + " Tampering is detected. Changing a single byte:")
            var tampered = bytes
            tampered[tampered.count - 20] ^= 0x01
            do {
                _ = try LocalEncryptor.decrypt(data: tampered, credentials: DecryptionCredentials(passwords: [password]))
            } catch {
                Term.out("   → " + Term.style(LocalEncryptError.wrap(error).localizedDescription, .red))
            }
            pause()

            try FileManager.default.removeItem(at: original)
            let restored = try LocalEncryptor.decrypt(result.output, credentials: DecryptionCredentials(passwords: [password]))
            Term.out(b("Step 5.") + " Decrypt with the right password:")
            Term.out("   " + c("lenc decrypt diary.txt.lenc"))
            Term.out("   → restored “\(restored.output.lastPathComponent)”: “\(try String(contentsOf: restored.output, encoding: .utf8).trimmingCharacters(in: .newlines))”")
            pause()

            let me = Identity()
            let message = try LocalEncryptor.encrypt(text: "Lunch at noon?", options: EncryptionOptions(recipients: [me.recipient]))
            Term.out(b("Step 6.") + " Public keys: encrypt a message for someone without sharing a password.")
            Term.out("   " + c("lenc text encrypt \"Lunch at noon?\" -r alice"))
            Term.out(Term.style(message.split(separator: "\n").prefix(3).map { "   " + String($0) }.joined(separator: "\n") + "\n   …", .dim))
            let back = try LocalEncryptor.decrypt(text: message, credentials: DecryptionCredentials(identities: [me]))
            Term.out("   Alice's key opens it: “\(back)”")

            Term.out("\n" + b("That's it!") + " The demo folder has been removed. Next steps:")
            Term.out("   " + c("lenc keys generate") + "     create your own key pair")
            Term.out("   " + c("lenc encrypt <file>") + "    protect a real file")
            Term.out("   " + c("lenc help") + "              see everything\n")
        }
    }
}

struct Guide: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Short guides on each topic: files, text, keys, vaults, disks, automation, security.",
        aliases: ["howto"]
    )

    enum Topic: String, ExpressibleByArgument, CaseIterable {
        case files, text, keys, vaults, disks, automation, security
    }

    @Argument(help: "The topic (leave out to list topics).")
    var topic: Topic?

    func run() throws {
        guard let topic else {
            Term.out("Topics: " + Topic.allCases.map(\.rawValue).joined(separator: ", "))
            Term.out("Example: lenc guide keys")
            return
        }
        Term.out(Self.text(topic))
    }

    static func text(_ topic: Topic) -> String {
        switch topic {
        case .files:
            return """
            FILES & FOLDERS
              lenc encrypt report.pdf                 → report.pdf.lenc (asks for a password)
              lenc encrypt "Tax 2026/"                → Tax 2026.lenc (whole folder in one file)
              lenc encrypt *.jpg --output-dir ~/Safe  many files at once
              lenc encrypt report.pdf --hide-name     random file name; real name stored inside
              lenc encrypt report.pdf --shred         securely delete the original afterwards
              lenc decrypt report.pdf.lenc            restores report.pdf (never overwrites unless --force)
              lenc verify backup.lenc                 confirm a backup is intact and opens
              lenc passwd report.pdf.lenc             change its password instantly
              lenc rekey report.pdf.lenc --add-recovery-key
            Tip: --strength strong makes password guessing 4× slower for attackers.
            """
        case .text:
            return """
            MESSAGES
              lenc text encrypt "the code is 4471" -p      password-protected message
              lenc text encrypt -r alice < note.txt         for Alice's public key
              lenc text decrypt                             paste the block, then Ctrl-D
              lenc text decrypt --clipboard --copy          decrypt what you copied, in place
            The result is plain text (-----BEGIN LOCALENCRYPT MESSAGE-----), safe to e-mail or chat.
            """
        case .keys:
            return """
            KEYS (no shared passwords needed)
              lenc keys generate --name "Sam"          your key pair; secret part stays in the Keychain
              lenc keys show                           print your PUBLIC key to share
              lenc contacts add alice lenc-pub-…       remember someone's public key
              lenc encrypt file -r alice -r bob        both can open it, nobody else
              lenc encrypt file --to-self              only you can open it
              lenc keys export --secret -o backup.txt  back up your secret key (keep it offline!)
            Compare fingerprints (lenc contacts list) over a call to be sure a key is genuine.
            """
        case .vaults:
            return """
            VAULTS (macOS) — an encrypted drive stored as one file
              lenc vault create ~/Private --size 10G --remember
              lenc vault open Private                  appears in Finder like a USB stick
              lenc vault close Private                 everything inside is locked again
              lenc vault set Private --close-on-sleep on --idle-minutes 10
            Vaults grow as you fill them and are safe to back up or sync (only changed parts upload).
            """
        case .disks:
            return """
            DISKS (macOS)
              lenc disk list                            what is connected and whether it is encrypted
              lenc disk encrypt "Backup" --remember     encrypt an APFS disk without erasing it
              lenc disk erase-encrypt disk4 --name Safe ERASE a FAT/exFAT disk as encrypted APFS
              lenc disk unlock "Backup" / lenc disk lock --all
              lenc disk auto "Backup" --unlock on       unlock automatically whenever it is plugged in
              lenc lock                                 lock every disk and close every vault right now
            For your Mac's internal disk use FileVault (System Settings › Privacy & Security).
            """
        case .automation:
            return """
            AUTOMATION (macOS)
              • Auto-unlock known disks when connected:   lenc disk auto <disk> --unlock on
              • Lock disks when the Mac sleeps/locks:      lenc disk auto <disk> --lock-on-sleep on
              • Close vaults when idle:                    lenc vault set <vault> --idle-minutes 15
              • Encrypt anything dropped in a folder:      lenc watch add ~/Secure-Inbox --to-self
            Rules run while the app is open (menu bar), or always after:  lenc agent install
            """
        case .security:
            return """
            SECURITY IN ONE MINUTE
              • Files: AES-256-GCM (or ChaCha20-Poly1305) in authenticated 256 KiB chunks; any change,
                reordering or truncation is detected and nothing is written.
              • Passwords are stretched with scrypt (128 MiB by default) to slow down guessing.
              • Public keys use X25519; the recipients of a file are not visible in it.
              • File names, sizes and dates are encrypted inside the file.
              • Secret keys and remembered passwords live in your macOS Keychain.
              • There is no back door and no cloud. Lose every password/key → the data is gone.
            Full details: docs/SECURITY.md and docs/FILE_FORMAT.md in the source repository.
            """
        }
    }
}
