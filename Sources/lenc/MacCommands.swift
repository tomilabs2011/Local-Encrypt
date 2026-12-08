import ArgumentParser
import Foundation
import LocalEncryptCore
import LocalEncryptSystem

// MARK: - Settings & log (all platforms)

struct ConfigCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "config",
        abstract: "View or change preferences (shared with the app).",
        discussion: """
        KEYS
          strength            fast | standard | strong | maximum   (default for new passwords)
          cipher              aes | chacha
          hide-names          on | off   (random names for encrypted files)
          delete-originals    on | off   (default for “delete originals” in the app)
          lock-on-sleep       on | off   (lock disks/vaults that have the rule when the Mac sleeps)
          lock-on-screen-lock on | off
          offer-encrypt-disks on | off   (offer to encrypt unencrypted external disks)
          activity-log        on | off   (record operations — never contents or secrets)
          app-lock            on | off   (require Touch ID / password to open the app)
          app-lock-minutes    N          (re-lock the app after N idle minutes, 0 = never)
          menu-bar            on | off   (show the app's menu bar icon)

        EXAMPLES
          lenc config show
          lenc config set strength strong
        """,
        subcommands: [ConfigShow.self, ConfigSet.self, ConfigPath.self]
    )
}

struct ConfigShow: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "show", abstract: "Show current preferences.")

    func run() throws {
        let c = ConfigurationStore.shared.load()
        let p = c.preferences
        func onoff(_ b: Bool) -> String { b ? "on" : "off" }
        Term.out("strength            \(p.keyStrength.rawValue)")
        Term.out("cipher              \(p.cipher == .aes256gcm ? "aes" : "chacha")")
        Term.out("hide-names          \(onoff(p.hideFileNames))")
        Term.out("delete-originals    \(onoff(p.deleteOriginalsAfterEncrypting))")
        Term.out("lock-on-sleep       \(onoff(p.lockOnSleep))")
        Term.out("lock-on-screen-lock \(onoff(p.lockOnScreenLock))")
        Term.out("offer-encrypt-disks \(onoff(p.offerToEncryptNewDisks))")
        Term.out("activity-log        \(onoff(p.keepActivityLog))")
        Term.out("app-lock            \(onoff(p.requireAuthenticationToOpenApp))")
        Term.out("app-lock-minutes    \(p.appLockAfterIdleMinutes)")
        Term.out("menu-bar            \(onoff(p.showMenuBarIcon))")
        Term.out()
        Term.out(Term.style("\(c.contacts.count) contacts · \(c.vaults.count) vaults · \(c.diskRules.count) disk rules · \(c.watchFolders.count) watch folders", .dim))
    }
}

struct ConfigSet: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "set", abstract: "Change a preference.")

    @Argument(help: "The preference (see `lenc config --help`).")
    var key: String

    @Argument(help: "The new value.")
    var value: String

    func run() throws {
        try guarded {
            func bool() throws -> Bool {
                switch value.lowercased() {
                case "on", "yes", "true", "1": return true
                case "off", "no", "false", "0": return false
                default: throw ValidationError("Use on or off.")
                }
            }
            try ConfigurationStore.shared.update { c in
                switch key.lowercased() {
                case "strength":
                    guard let s = KeyStrength(rawValue: value.lowercased()) else { throw ValidationError("Use fast, standard, strong or maximum.") }
                    c.preferences.keyStrength = s
                case "cipher":
                    guard let s = CipherChoice(rawValue: value.lowercased()) else { throw ValidationError("Use aes or chacha.") }
                    c.preferences.cipher = s.suite
                case "hide-names": c.preferences.hideFileNames = try bool()
                case "delete-originals": c.preferences.deleteOriginalsAfterEncrypting = try bool()
                case "lock-on-sleep": c.preferences.lockOnSleep = try bool()
                case "lock-on-screen-lock": c.preferences.lockOnScreenLock = try bool()
                case "offer-encrypt-disks": c.preferences.offerToEncryptNewDisks = try bool()
                case "activity-log": c.preferences.keepActivityLog = try bool()
                case "app-lock": c.preferences.requireAuthenticationToOpenApp = try bool()
                case "app-lock-minutes":
                    guard let n = Int(value), (0...1440).contains(n) else { throw ValidationError("Use a number of minutes from 0 to 1440.") }
                    c.preferences.appLockAfterIdleMinutes = n
                case "menu-bar": c.preferences.showMenuBarIcon = try bool()
                default: throw ValidationError("Unknown preference “\(key)”. See `lenc config --help`.")
                }
            }
            Term.success("\(key) = \(value)")
        }
    }
}

struct ConfigPath: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "path", abstract: "Print where settings and the activity log are stored.")

    func run() throws {
        Term.out(ConfigurationStore.shared.fileURL.path)
        Term.out(ActivityLog.shared.fileURL.path)
    }
}

struct LogCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "log",
        abstract: "Show recent activity (from the app, the CLI and the background agent)."
    )

    @Option(name: .shortAndLong, help: "How many entries to show.")
    var limit = 30

    @Flag(help: "Delete the activity log.")
    var clear = false

    func run() throws {
        if clear {
            ActivityLog.shared.clear()
            Term.success("Activity log cleared.")
            return
        }
        let entries = ActivityLog.shared.entries(limit: limit)
        if entries.isEmpty { Term.out("No activity recorded yet."); return }
        let df = DateFormatter()
        df.dateStyle = .short
        df.timeStyle = .short
        for e in entries.reversed() {
            let mark: String
            switch e.level {
            case .success: mark = Term.style("✔", .green)
            case .info: mark = Term.style("•", .blue)
            case .warning: mark = Term.style("!", .yellow)
            case .error: mark = Term.style("✖", .red)
            }
            Term.out("\(mark) \(Term.style(df.string(from: e.date), .dim)) \(Term.style("[\(e.source)]", .dim)) \(e.message)")
        }
    }
}

#if os(macOS)

// MARK: - Vaults

struct VaultCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "vault",
        abstract: "Encrypted vaults: password-protected drives stored as a single file.",
        discussion: """
        A vault is an AES-256 encrypted disk image. Open it and it appears as a drive in
        Finder; close it and everything inside is locked. It only takes up the space you use.

        EXAMPLES
          lenc vault create ~/Documents/Private --size 5G --remember
          lenc vault open Private
          lenc vault close --all
          lenc vault set Private --close-on-sleep on --idle-minutes 15
        """,
        subcommands: [VaultCreate.self, VaultOpen.self, VaultClose.self, VaultList.self, VaultAdd.self,
                      VaultRemove.self, VaultPasswd.self, VaultSet.self]
    )
}

func parseSize(_ text: String) throws -> Int {
    let t = text.trimmingCharacters(in: .whitespaces).uppercased()
    let units: [(String, Double)] = [("TB", 1024 * 1024), ("T", 1024 * 1024), ("GB", 1024), ("G", 1024), ("MB", 1), ("M", 1)]
    for (suffix, factor) in units where t.hasSuffix(suffix) {
        if let n = Double(t.dropLast(suffix.count).trimmingCharacters(in: .whitespaces)), n > 0 {
            return Int(n * factor)
        }
    }
    if let n = Int(t), n > 0 { return n }
    throw ValidationError("Size must look like 500M, 5G or 1T.")
}

func findVault(_ query: String) throws -> VaultRecord {
    let vaults = ConfigurationStore.shared.load().vaults
    if let v = vaults.first(where: { $0.name.caseInsensitiveCompare(query) == .orderedSame || $0.id.uuidString == query }) { return v }
    let path = expandPath(query).path
    if let v = vaults.first(where: { URL(fileURLWithPath: $0.path).standardizedFileURL.path == path }) { return v }
    throw LocalEncryptError.invalidParameter("No vault named “\(query)”. Run `lenc vault list`, or `lenc vault add <path>` to register an existing one.")
}

struct VaultCreate: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "create", abstract: "Create a new encrypted vault.", aliases: ["new"])

    @Argument(help: "Where to create it (\".sparsebundle\" is added).")
    var path: String

    @Option(name: .shortAndLong, help: "Name shown in Finder (default: the file name).")
    var name: String?

    @Option(name: .shortAndLong, help: "Maximum size, e.g. 500M, 5G, 1T. Space is only used as you fill it.")
    var size = "1G"

    @Flag(help: "Save the password in your Keychain (needed for opening automatically).")
    var remember = false

    @Flag(name: .customLong("open"), help: "Open the vault right away.")
    var openNow = false

    @OptionGroup var password: PasswordInput

    @Flag(name: .customLong("allow-weak"), help: "Accept a weak password (not recommended).")
    var allowWeak = false

    func run() throws {
        try guarded {
            let url = expandPath(path)
            let volName = name ?? url.deletingPathExtension().lastPathComponent
            let mb = try parseSize(size)
            let pw = try password.provided() ?? Term.readNewPassword("vault password", allowWeak: allowWeak)
            Term.info("Creating vault “\(volName)” (up to \(Term.bytes(Int64(mb) * 1_048_576)))…")
            let created = try VaultManager.shared.create(at: url, volumeName: volName, sizeMB: mb, password: pw)
            let record = VaultRecord(name: volName, path: created.path, rememberPassword: remember)
            try ConfigurationStore.shared.update { $0.vaults.append(record) }
            if remember { try VaultManager.shared.savePassword(pw, for: record) }
            Term.success("Created \(created.path)")
            if openNow {
                let mp = try VaultManager.shared.open(created, password: pw)
                Term.success("Opened at \(mp)")
            }
            LencLog.record(.success, "Created vault “\(volName)”")
        }
    }
}

struct VaultOpen: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "open", abstract: "Open (unlock and mount) a vault.", aliases: ["unlock", "mount"])

    @Argument(help: "Vault name or path.")
    var vault: String

    @Flag(help: "Save the password in your Keychain for next time.")
    var remember = false

    @Flag(name: .customLong("read-only"), help: "Open read-only.")
    var readOnly = false

    @OptionGroup var password: PasswordInput

    func run() throws {
        try guarded {
            let record = try? findVault(vault)
            let url = record.map { URL(fileURLWithPath: $0.path) } ?? expandPath(vault)
            var pw = try password.provided()
            if pw == nil, let record { pw = try? VaultManager.shared.savedPassword(for: record) }
            if pw == nil { pw = try Term.readSecret("Password for \(url.lastPathComponent): ") }
            let mp = try VaultManager.shared.open(url, password: pw ?? "", readOnly: readOnly)
            if remember, let record, let pw { try VaultManager.shared.savePassword(pw, for: record) }
            Term.success("Opened at \(mp)")
            LencLog.record(.info, "Opened vault “\(record?.name ?? url.lastPathComponent)”")
        }
    }
}

struct VaultClose: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "close", abstract: "Close (unmount and lock) a vault.", aliases: ["lock"])

    @Argument(help: "Vault name or path.")
    var vault: String?

    @Flag(help: "Close every open vault.")
    var all = false

    @Flag(name: .shortAndLong, help: "Close even if files are open (unsaved changes in apps may be lost).")
    var force = false

    func run() throws {
        try guarded {
            var targets: [(String, URL)] = []
            if all {
                targets = ConfigurationStore.shared.load().vaults.map { ($0.name, URL(fileURLWithPath: $0.path)) }
            } else if let vault {
                let record = try? findVault(vault)
                targets = [(record?.name ?? vault, record.map { URL(fileURLWithPath: $0.path) } ?? expandPath(vault))]
            } else {
                throw ValidationError("Name a vault or use --all.")
            }
            for (name, url) in targets where VaultManager.shared.status(of: url).isOpen {
                try VaultManager.shared.close(url, force: force)
                Term.success("Closed \(name)")
                LencLog.record(.info, "Closed vault “\(name)”")
            }
        }
    }
}

struct VaultList: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List vaults and whether they are open.", aliases: ["ls"])

    func run() throws {
        let vaults = ConfigurationStore.shared.load().vaults
        if vaults.isEmpty { Term.out("No vaults yet. Create one with: lenc vault create ~/Private --size 2G"); return }
        for v in vaults {
            let st = VaultManager.shared.status(of: URL(fileURLWithPath: v.path))
            let state = !st.exists ? Term.style("missing", .red) : (st.isOpen ? Term.style("open at \(st.mountPoint ?? "?")", .green) : Term.style("closed", .dim))
            var flags: [String] = []
            if v.rememberPassword { flags.append("password in Keychain") }
            if v.openAtLaunch { flags.append("opens at launch") }
            if v.closeOnSleep { flags.append("closes on sleep") }
            if v.closeAfterIdleMinutes > 0 { flags.append("closes after \(v.closeAfterIdleMinutes) idle min") }
            Term.out(Term.style(v.name, .bold) + "  " + state)
            Term.out("  " + v.path)
            if !flags.isEmpty { Term.out("  " + Term.style(flags.joined(separator: " · "), .dim)) }
        }
    }
}

struct VaultAdd: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add", abstract: "Register an existing encrypted disk image as a vault.")

    @Argument(help: "Path to the .sparsebundle / .dmg.")
    var path: String

    @Option(name: .shortAndLong, help: "Display name.")
    var name: String?

    func run() throws {
        try guarded {
            let url = expandPath(path)
            guard FileManager.default.fileExists(atPath: url.path) else { throw LocalEncryptError.io("\(url.path) does not exist.") }
            guard VaultManager.shared.isEncrypted(url) else {
                throw LocalEncryptError.invalidParameter("That disk image is not encrypted, so it cannot be used as a vault.")
            }
            let record = VaultRecord(name: name ?? url.deletingPathExtension().lastPathComponent, path: url.path)
            try ConfigurationStore.shared.update { $0.vaults.append(record) }
            Term.success("Added vault “\(record.name)”.")
        }
    }
}

struct VaultRemove: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "remove", abstract: "Forget a vault (the vault file itself is NOT deleted).", aliases: ["rm", "forget"])

    @Argument(help: "Vault name or path.")
    var vault: String

    func run() throws {
        try guarded {
            let record = try findVault(vault)
            try ConfigurationStore.shared.update { $0.vaults.removeAll { $0.id == record.id } }
            VaultManager.shared.forgetPassword(for: record)
            Term.success("Forgot vault “\(record.name)”. The file is still at \(record.path).")
        }
    }
}

struct VaultPasswd: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "passwd", abstract: "Change a vault's password.")

    @Argument(help: "Vault name or path.")
    var vault: String

    @Flag(name: .customLong("allow-weak"), help: "Accept a weak password (not recommended).")
    var allowWeak = false

    func run() throws {
        try guarded {
            let record = try? findVault(vault)
            let url = record.map { URL(fileURLWithPath: $0.path) } ?? expandPath(vault)
            let old = try Term.readSecret("Current password: ")
            let new = try Term.readNewPassword("new password", allowWeak: allowWeak)
            try VaultManager.shared.changePassword(url, old: old, new: new)
            if let record, record.rememberPassword { try VaultManager.shared.savePassword(new, for: record) }
            Term.success("Password changed.")
            LencLog.record(.success, "Changed the password of vault “\(record?.name ?? url.lastPathComponent)”")
        }
    }
}

struct VaultSet: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "set", abstract: "Change a vault's automation settings.")

    @Argument(help: "Vault name or path.")
    var vault: String

    @Option(name: .customLong("open-at-launch"), help: "Open automatically when the app or agent starts (needs a saved password).")
    var openAtLaunch: OnOff?

    @Option(name: .customLong("close-on-sleep"), help: "Close when the Mac sleeps or the screen locks.")
    var closeOnSleep: OnOff?

    @Option(name: .customLong("idle-minutes"), help: "Close after this many idle minutes (0 = never).")
    var idleMinutes: Int?

    @Flag(help: "Save the password in the Keychain (asked for securely).")
    var remember = false

    @Flag(help: "Remove the saved password from the Keychain.")
    var forget = false

    func run() throws {
        try guarded {
            var record = try findVault(vault)
            if let openAtLaunch { record.openAtLaunch = openAtLaunch.bool }
            if let closeOnSleep { record.closeOnSleep = closeOnSleep.bool }
            if let idleMinutes { record.closeAfterIdleMinutes = max(0, idleMinutes) }
            if remember {
                try VaultManager.shared.savePassword(try Term.readSecret("Vault password: "), for: record)
                record.rememberPassword = true
            }
            if forget {
                VaultManager.shared.forgetPassword(for: record)
                record.rememberPassword = false
                record.openAtLaunch = false
            }
            let updated = record
            try ConfigurationStore.shared.update { c in
                if let i = c.vaults.firstIndex(where: { $0.id == updated.id }) { c.vaults[i] = updated }
            }
            Term.success("Updated “\(record.name)”.")
        }
    }
}

// MARK: - Disks

struct DiskCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "disk",
        abstract: "Encrypt, unlock and lock external disks; auto-unlock them when connected.",
        discussion: """
        External APFS disks are encrypted in place (your data stays; encryption finishes in
        the background). Other formats (exFAT, FAT, HFS+) must be erased as encrypted APFS.
        For your Mac's internal disk, use FileVault in System Settings.

        EXAMPLES
          lenc disk list
          lenc disk encrypt "My Passport" --remember
          lenc disk auto "My Passport" --unlock on --lock-on-sleep on
          lenc disk lock --all
        """,
        subcommands: [DiskList.self, DiskEncrypt.self, DiskEraseEncrypt.self, DiskUnlock.self, DiskLock.self,
                      DiskEject.self, DiskDecrypt.self, DiskAuto.self, DiskForget.self]
    )
}

struct DiskList: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List disks and their encryption status.", aliases: ["ls"])

    @Flag(help: "Include internal volumes.")
    var all = false

    func run() throws {
        try guarded {
            let config = ConfigurationStore.shared.load()
            let volumes = try DiskManager.shared.listVolumes(includeInternal: all)
            if volumes.isEmpty {
                Term.out("No external disks found. Connect one, or use --all to include internal volumes.")
                return
            }
            for v in volumes {
                let color: Term.Style = v.isEncrypted ? .green : .yellow
                Term.out(Term.style(v.name, .bold) + "  " + Term.style(v.statusText, color) + Term.style("  (\(v.deviceIdentifier), \(v.fileSystem)\(v.isInternal ? ", internal" : ""))", .dim))
                if let mp = v.mountPoint { Term.out("  mounted at \(mp)") }
                if let uuid = v.volumeUUID, let rule = config.rule(forVolume: uuid) {
                    var flags: [String] = []
                    if rule.autoUnlock { flags.append("auto-unlock") }
                    if rule.lockOnSleep { flags.append("lock on sleep") }
                    if rule.lockAfterIdleMinutes > 0 { flags.append("lock after \(rule.lockAfterIdleMinutes) idle min") }
                    if !flags.isEmpty { Term.out("  " + Term.style(flags.joined(separator: " · "), .dim)) }
                }
                if v.canEncryptInPlace { Term.out(Term.style("  → encrypt with: lenc disk encrypt \(v.deviceIdentifier)", .dim)) }
                if v.needsEraseToEncrypt, let whole = v.wholeDisk {
                    Term.out(Term.style("  → \(v.fileSystem) cannot be encrypted in place; to erase it as encrypted APFS: lenc disk erase-encrypt \(whole)", .dim))
                }
            }
        }
    }
}

struct DiskEncrypt: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "encrypt", abstract: "Encrypt an external APFS disk in place (keeps your data).")

    @Argument(help: "Disk name, device (disk4s1), mount point or volume UUID.")
    var disk: String

    @Flag(help: "Save the password in your Keychain (enables auto-unlock).")
    var remember = false

    @OptionGroup var password: PasswordInput

    @Flag(name: .customLong("allow-weak"), help: "Accept a weak password (not recommended).")
    var allowWeak = false

    func run() throws {
        try guarded {
            let v = try DiskManager.shared.volume(matching: disk)
            let pw = try password.provided() ?? Term.readNewPassword("disk password", allowWeak: allowWeak)
            Term.warn("If you forget this password, the data on “\(v.name)” cannot be recovered.")
            try DiskManager.shared.encrypt(v, password: pw)
            if remember { try DiskManager.shared.savePassword(pw, for: v) }
            Term.success("Encryption of “\(v.name)” started. You can keep using the disk while it finishes in the background.")
            LencLog.record(.success, "Started encrypting disk “\(v.name)”")
        }
    }
}

struct DiskEraseEncrypt: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "erase-encrypt",
        abstract: "ERASE an entire external disk and format it as encrypted APFS.",
        discussion: "Use this for exFAT/FAT/HFS+ disks, which cannot be encrypted in place. ALL DATA ON THE DISK IS DESTROYED."
    )

    @Argument(help: "Whole-disk identifier, e.g. disk4 (see `lenc disk list`).")
    var wholeDisk: String

    @Option(name: .shortAndLong, help: "Name for the new encrypted volume.")
    var name = "Encrypted"

    @Flag(help: "Save the password in your Keychain (enables auto-unlock).")
    var remember = false

    @OptionGroup var password: PasswordInput

    func run() throws {
        try guarded {
            guard Term.confirmTyping("ERASE", question: Term.style("This will permanently destroy ALL data on \(wholeDisk).", .red, .bold, forStdout: false)) else {
                throw LocalEncryptError.cancelled
            }
            let pw = try password.provided() ?? Term.readNewPassword("disk password")
            Term.info("Erasing and encrypting \(wholeDisk)…")
            let v = try DiskManager.shared.eraseAndEncrypt(wholeDisk: wholeDisk, newName: name, password: pw)
            if remember { try DiskManager.shared.savePassword(pw, for: v) }
            Term.success("“\(v.name)” is now an encrypted APFS disk.")
            LencLog.record(.warning, "Erased \(wholeDisk) and encrypted it as “\(v.name)”")
        }
    }
}

struct DiskUnlock: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "unlock", abstract: "Unlock and mount an encrypted disk.")

    @Argument(help: "Disk name, device, mount point or volume UUID.")
    var disk: String

    @Flag(help: "Save the password in your Keychain.")
    var remember = false

    @OptionGroup var password: PasswordInput

    func run() throws {
        try guarded {
            let v = try DiskManager.shared.volume(matching: disk)
            if !v.isLocked && v.isMounted { Term.success("“\(v.name)” is already unlocked."); return }
            var pw = try password.provided()
            if pw == nil, let uuid = v.volumeUUID { pw = try? DiskManager.shared.savedPassword(for: uuid) }
            if pw == nil { pw = try Term.readSecret("Password for “\(v.name)”: ") }
            try DiskManager.shared.unlock(v, password: pw ?? "")
            if remember, let pw { try DiskManager.shared.savePassword(pw, for: v) }
            Term.success("Unlocked “\(v.name)”.")
            LencLog.record(.info, "Unlocked disk “\(v.name)”")
        }
    }
}

struct DiskLock: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "lock", abstract: "Unmount and lock encrypted disks.")

    @Argument(help: "Disk name, device, mount point or volume UUID.")
    var disk: String?

    @Flag(help: "Lock every unlocked encrypted external disk.")
    var all = false

    @Flag(name: .shortAndLong, help: "Force unmount even if files are open.")
    var force = false

    func run() throws {
        try guarded {
            let targets: [DiskVolume]
            if all {
                targets = try DiskManager.shared.listVolumes(includeInternal: false).filter { $0.isEncrypted && !$0.isLocked }
            } else if let disk {
                targets = [try DiskManager.shared.volume(matching: disk)]
            } else {
                throw ValidationError("Name a disk or use --all.")
            }
            if targets.isEmpty { Term.out("Nothing to lock."); return }
            for v in targets {
                try DiskManager.shared.lock(v, force: force)
                Term.success("Locked “\(v.name)”.")
                LencLog.record(.info, "Locked disk “\(v.name)”")
            }
        }
    }
}

struct DiskEject: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "eject", abstract: "Eject a disk.")

    @Argument(help: "Disk name, device, mount point or volume UUID.")
    var disk: String

    func run() throws {
        try guarded {
            let v = try DiskManager.shared.volume(matching: disk)
            try DiskManager.shared.eject(v)
            Term.success("Ejected “\(v.name)”. It is safe to unplug.")
        }
    }
}

struct DiskDecrypt: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "decrypt", abstract: "Remove encryption from an external disk (runs in the background).")

    @Argument(help: "Disk name, device, mount point or volume UUID.")
    var disk: String

    @OptionGroup var password: PasswordInput

    func run() throws {
        try guarded {
            let v = try DiskManager.shared.volume(matching: disk)
            guard Term.confirm("Remove encryption from “\(v.name)”? Anyone with the disk will be able to read it.") else {
                throw LocalEncryptError.cancelled
            }
            let pw = try password.provided() ?? Term.readSecret("Current password for “\(v.name)”: ")
            try DiskManager.shared.decrypt(v, password: pw)
            if let uuid = v.volumeUUID { DiskManager.shared.forgetPassword(for: uuid) }
            Term.success("Decryption of “\(v.name)” started.")
            LencLog.record(.warning, "Started removing encryption from “\(v.name)”")
        }
    }
}

struct DiskAuto: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "auto",
        abstract: "Set automation for an encrypted disk (auto-unlock on connect, lock on sleep/idle).",
        discussion: "Automation runs while the LocalEncrypt app is open, or always with `lenc agent install`."
    )

    @Argument(help: "Disk name, device, mount point or volume UUID.")
    var disk: String

    @Option(help: "Unlock automatically when connected (saves the password in the Keychain).")
    var unlock: OnOff?

    @Option(name: .customLong("lock-on-sleep"), help: "Lock when the Mac sleeps or the screen locks.")
    var lockOnSleep: OnOff?

    @Option(name: .customLong("idle-minutes"), help: "Lock after this many idle minutes (0 = never).")
    var idleMinutes: Int?

    @OptionGroup var password: PasswordInput

    func run() throws {
        try guarded {
            let v = try DiskManager.shared.volume(matching: disk)
            guard let uuid = v.volumeUUID else { throw LocalEncryptError.invalidParameter("This disk has no volume UUID, so rules cannot be saved for it.") }
            var rule = ConfigurationStore.shared.load().rule(forVolume: uuid) ?? DiskRule(volumeUUID: uuid, name: v.name)
            if let unlock {
                rule.autoUnlock = unlock.bool
                if unlock.bool && !DiskManager.shared.hasSavedPassword(for: uuid) {
                    let pw = try password.provided() ?? Term.readSecret("Password for “\(v.name)” (saved in the Keychain): ")
                    if v.isLocked {
                        try DiskManager.shared.unlock(v, password: pw)
                    }
                    try DiskManager.shared.savePassword(pw, for: v)
                }
            }
            if let lockOnSleep { rule.lockOnSleep = lockOnSleep.bool }
            if let idleMinutes { rule.lockAfterIdleMinutes = max(0, idleMinutes) }
            let updated = rule
            try ConfigurationStore.shared.update { $0.upsert(updated) }
            Term.success("Saved rules for “\(v.name)”: auto-unlock \(rule.autoUnlock ? "on" : "off"), lock on sleep \(rule.lockOnSleep ? "on" : "off"), idle lock \(rule.lockAfterIdleMinutes > 0 ? "\(rule.lockAfterIdleMinutes) min" : "off").")
            if !LaunchAgent.isInstalled {
                Term.info("Rules apply while the LocalEncrypt app runs. To apply them always, run: lenc agent install")
            }
        }
    }
}

struct DiskForget: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "forget", abstract: "Remove a disk's saved password and rules.")

    @Argument(help: "Disk name, device, mount point or volume UUID.")
    var disk: String

    func run() throws {
        try guarded {
            let v = try DiskManager.shared.volume(matching: disk)
            guard let uuid = v.volumeUUID else { return }
            DiskManager.shared.forgetPassword(for: uuid)
            try ConfigurationStore.shared.update { c in c.diskRules.removeAll { $0.volumeUUID.caseInsensitiveCompare(uuid) == .orderedSame } }
            Term.success("Forgot the password and rules for “\(v.name)”.")
        }
    }
}

// MARK: - Watch folders

struct WatchCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "watch",
        abstract: "Auto-encrypt files dropped into a folder (to public keys — no password needed).",
        discussion: """
        New files placed in a watch folder are encrypted to the chosen public keys (by
        default your own) as soon as they stop changing. Originals are securely deleted
        after the encrypted copy has been verified, unless --keep-originals is given.

        EXAMPLES
          lenc watch add ~/Inbox-Secure --to-self
          lenc watch add ~/Outgoing -r alice --output ~/Outgoing/Encrypted --keep-originals
        """,
        subcommands: [WatchAdd.self, WatchList.self, WatchRemove.self, WatchPause.self, WatchResume.self]
    )
}

struct WatchAdd: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "add", abstract: "Start auto-encrypting a folder.")

    @Argument(help: "The folder to watch.")
    var folder: String

    @Option(name: [.customShort("r"), .long], help: "Public key / contact to encrypt for. Repeatable.")
    var recipient: [String] = []

    @Flag(name: .customLong("to-self"), help: "Encrypt for your own key(s). Default when no -r is given.")
    var toSelf = false

    @Option(help: "Put encrypted files in this folder instead.")
    var output: String?

    @Flag(name: .customLong("keep-originals"), help: "Do not delete the original files.")
    var keepOriginals = false

    @Flag(name: .customLong("hide-names"), help: "Give encrypted files random names.")
    var hideNames = false

    func run() throws {
        try guarded {
            let url = expandPath(folder)
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir), isDir.boolValue else {
                throw LocalEncryptError.invalidParameter("\(url.path) is not a folder.")
            }
            let store = IdentityStores.makeDefault()
            var recipients = try resolveRecipients(recipient, store: store)
            if toSelf || recipients.isEmpty {
                let mine = try store.list().compactMap { try? Recipient(string: $0.publicKey) }
                guard !mine.isEmpty else {
                    throw LocalEncryptError.invalidParameter("You have no keys yet. Create one with `lenc keys generate`, or give -r.")
                }
                recipients += mine
            }
            if let output { try FileManager.default.createDirectory(at: expandPath(output), withIntermediateDirectories: true) }
            let wf = WatchFolder(path: url.path, recipients: recipients.map(\.stringValue), outputPath: output.map { expandPath($0).path },
                                 deleteOriginals: !keepOriginals, hideNames: hideNames)
            try ConfigurationStore.shared.update { c in
                c.watchFolders.removeAll { $0.path == wf.path }
                c.watchFolders.append(wf)
            }
            Term.success("Watching \(url.path). New files will be encrypted for \(recipients.count) key(s)\(keepOriginals ? "" : " and the originals removed").")
            if !LaunchAgent.isInstalled {
                Term.info("Watch folders work while the LocalEncrypt app runs. To run them always: lenc agent install")
            }
        }
    }
}

struct WatchList: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "list", abstract: "List watch folders.", aliases: ["ls"])

    func run() throws {
        let folders = ConfigurationStore.shared.load().watchFolders
        if folders.isEmpty { Term.out("No watch folders. Add one with: lenc watch add ~/Secure-Inbox --to-self"); return }
        for f in folders {
            Term.out(Term.style(f.path, .bold) + "  " + (f.enabled ? Term.style("active", .green) : Term.style("paused", .yellow)))
            Term.out("  → \(f.outputPath ?? "same folder") · \(f.recipients.count) recipient(s) · \(f.deleteOriginals ? "originals deleted" : "originals kept")\(f.hideNames ? " · names hidden" : "")")
        }
    }
}

func updateWatch(_ folder: String, _ body: (inout WatchFolder) -> Void) throws -> Bool {
    let path = expandPath(folder).path
    var found = false
    try ConfigurationStore.shared.update { c in
        for i in c.watchFolders.indices where c.watchFolders[i].path == path {
            body(&c.watchFolders[i])
            found = true
        }
    }
    return found
}

struct WatchRemove: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "remove", abstract: "Stop watching a folder.", aliases: ["rm"])

    @Argument(help: "The watched folder.")
    var folder: String

    func run() throws {
        try guarded {
            let path = expandPath(folder).path
            var found = false
            try ConfigurationStore.shared.update { c in
                let before = c.watchFolders.count
                c.watchFolders.removeAll { $0.path == path }
                found = c.watchFolders.count < before
            }
            guard found else { throw LocalEncryptError.invalidParameter("\(path) is not a watch folder.") }
            Term.success("Stopped watching \(path).")
        }
    }
}

struct WatchPause: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "pause", abstract: "Pause a watch folder.")

    @Argument(help: "The watched folder.")
    var folder: String

    func run() throws {
        try guarded {
            guard try updateWatch(folder, { $0.enabled = false }) else { throw LocalEncryptError.invalidParameter("Not a watch folder.") }
            Term.success("Paused.")
        }
    }
}

struct WatchResume: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "resume", abstract: "Resume a paused watch folder.")

    @Argument(help: "The watched folder.")
    var folder: String

    func run() throws {
        try guarded {
            guard try updateWatch(folder, { $0.enabled = true }) else { throw LocalEncryptError.invalidParameter("Not a watch folder.") }
            Term.success("Resumed.")
        }
    }
}

// MARK: - Background agent

struct AgentCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "agent",
        abstract: "Run automation (auto-unlock, auto-lock, watch folders) in the background, without the app.",
        subcommands: [AgentRun.self, AgentInstall.self, AgentUninstall.self, AgentStatus.self]
    )
}

struct AgentRun: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "run", abstract: "Run the agent in the foreground (Ctrl-C to stop).")

    func run() throws {
        Term.info("LocalEncrypt agent running. Press Ctrl-C to stop.")
        let engine = AutomationEngine(log: { level, message in
            Term.info("[\(level.rawValue)] \(message)")
            LencLog.record(level, message, source: "agent")
        })
        engine.onUnencryptedDisk = { volume in
            let msg = "Unencrypted disk connected: “\(volume.name)”. Encrypt it with: lenc disk encrypt \(volume.deviceIdentifier)"
            Term.info(msg)
            LencLog.record(.warning, msg, source: "agent")
        }
        engine.start()
        // Reload watch folders when the configuration file changes.
        final class Stamp: @unchecked Sendable { var date: Date? }
        func modified() -> Date? {
            (try? FileManager.default.attributesOfItem(atPath: ConfigurationStore.shared.fileURL.path))?[.modificationDate] as? Date
        }
        let stamp = Stamp()
        stamp.date = modified()
        let timer = Timer(timeInterval: 5, repeats: true) { _ in
            let m = modified()
            if m != stamp.date {
                stamp.date = m
                engine.reloadConfiguration()
            }
        }
        RunLoop.main.add(timer, forMode: .default)
        RunLoop.main.run()
    }
}

struct AgentInstall: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "install", abstract: "Start the agent now and at every login.")

    @Option(help: "Path of the lenc binary the agent should run (default: this one).")
    var executable: String?

    func run() throws {
        try guarded {
            let path = executable.map { expandPath($0).path } ?? URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
            guard path.hasPrefix("/") else { throw LocalEncryptError.invalidParameter("Could not determine the path of lenc; pass --executable.") }
            try LaunchAgent.install(executable: path)
            Term.success("Background agent installed and started (\(LaunchAgent.plistURL.path)).")
            Term.info("If the LocalEncrypt app is also running, it leaves automation to the agent.")
        }
    }
}

struct AgentUninstall: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "uninstall", abstract: "Stop the agent and remove it from login.")

    func run() throws {
        try guarded {
            try LaunchAgent.uninstall()
            Term.success("Background agent removed.")
        }
    }
}

struct AgentStatus: ParsableCommand {
    static let configuration = CommandConfiguration(commandName: "status", abstract: "Show whether the agent is installed and running.")

    func run() throws {
        Term.out("Installed: \(LaunchAgent.isInstalled ? "yes" : "no")")
        Term.out("Running:   \(LaunchAgent.isRunning ? "yes" : "no")")
    }
}
#endif

#if os(macOS)
/// Panic button: the CLI equivalent of the app's “Lock Everything”.
struct LockAll: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "lock",
        abstract: "Lock every encrypted external disk and close every vault, right now.",
        discussion: "The same as “Lock Everything” in the app and the menu bar. Problems (for example a file still open on a disk) are reported and the rest is still locked.",
        aliases: ["lock-all", "panic"]
    )

    @Flag(name: .shortAndLong, help: "Force unmounting even if files are open (unsaved changes in apps may be lost).")
    var force = false

    func run() throws {
        try guarded {
            var failures = 0
            var locked = 0
            for v in try DiskManager.shared.listVolumes(includeInternal: false) where v.isEncrypted && !v.isLocked {
                do {
                    try DiskManager.shared.lock(v, force: force)
                    Term.success("Locked disk “\(v.name)”.")
                    LencLog.record(.info, "Locked disk “\(v.name)” (lock all)")
                    locked += 1
                } catch {
                    Term.error("Could not lock “\(v.name)”: \(error.localizedDescription)")
                    failures += 1
                }
            }
            for vault in ConfigurationStore.shared.load().vaults {
                let url = URL(fileURLWithPath: vault.path)
                guard VaultManager.shared.status(of: url).isOpen else { continue }
                do {
                    try VaultManager.shared.close(url, force: force)
                    Term.success("Closed vault “\(vault.name)”.")
                    LencLog.record(.info, "Closed vault “\(vault.name)” (lock all)")
                    locked += 1
                } catch {
                    Term.error("Could not close “\(vault.name)”: \(error.localizedDescription)")
                    failures += 1
                }
            }
            if locked == 0 && failures == 0 { Term.out("Nothing was unlocked or open.") }
            if failures > 0 {
                Term.warn("\(failures) item(s) could not be locked. Close the files that use them, or retry with --force.")
                throw ExitCode.failure
            }
        }
    }
}
#endif

enum LencLog {
    static func record(_ level: ActivityEntry.Level, _ message: String, source: String = "cli") {
        let log = ActivityLog.shared
        log.enabled = ConfigurationStore.shared.load().preferences.keepActivityLog
        log.record(level, message, source: source)
    }
}
