import Foundation

/// A person you encrypt files for.
public struct Contact: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var publicKey: String
    public var added: Date

    public init(id: UUID = UUID(), name: String, publicKey: String, added: Date = Date()) {
        self.id = id
        self.name = name
        self.publicKey = publicKey
        self.added = added
    }

    public var recipient: Recipient? { try? Recipient(string: publicKey) }
}

/// An encrypted disk image ("vault") registered with LocalEncrypt.
public struct VaultRecord: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var path: String
    /// Open automatically when LocalEncrypt (or the background agent) starts, using the Keychain password.
    public var openAtLaunch: Bool
    /// Close when the Mac sleeps or the screen locks.
    public var closeOnSleep: Bool
    /// Close after this many idle minutes (0 = never).
    public var closeAfterIdleMinutes: Int
    /// Whether the password is stored in the Keychain.
    public var rememberPassword: Bool
    public var created: Date

    public init(id: UUID = UUID(), name: String, path: String, openAtLaunch: Bool = false, closeOnSleep: Bool = true,
                closeAfterIdleMinutes: Int = 0, rememberPassword: Bool = false, created: Date = Date()) {
        self.id = id
        self.name = name
        self.path = path
        self.openAtLaunch = openAtLaunch
        self.closeOnSleep = closeOnSleep
        self.closeAfterIdleMinutes = closeAfterIdleMinutes
        self.rememberPassword = rememberPassword
        self.created = created
    }

    enum CodingKeys: String, CodingKey {
        case id, name, path, openAtLaunch, closeOnSleep, closeAfterIdleMinutes, rememberPassword, created
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Vault"
        path = try c.decode(String.self, forKey: .path)
        openAtLaunch = try c.decodeIfPresent(Bool.self, forKey: .openAtLaunch) ?? false
        closeOnSleep = try c.decodeIfPresent(Bool.self, forKey: .closeOnSleep) ?? true
        closeAfterIdleMinutes = try c.decodeIfPresent(Int.self, forKey: .closeAfterIdleMinutes) ?? 0
        rememberPassword = try c.decodeIfPresent(Bool.self, forKey: .rememberPassword) ?? false
        created = try c.decodeIfPresent(Date.self, forKey: .created) ?? Date()
    }
}

/// Automation rule for an encrypted disk volume, keyed by its APFS volume UUID.
public struct DiskRule: Codable, Identifiable, Hashable, Sendable {
    public var id: String { volumeUUID }
    public var volumeUUID: String
    public var name: String
    /// Unlock automatically (with the Keychain password) when the disk is connected.
    public var autoUnlock: Bool
    /// Lock (unmount) when the Mac sleeps or the screen locks.
    public var lockOnSleep: Bool
    /// Lock after this many idle minutes (0 = never).
    public var lockAfterIdleMinutes: Int

    public init(volumeUUID: String, name: String, autoUnlock: Bool = false, lockOnSleep: Bool = false, lockAfterIdleMinutes: Int = 0) {
        self.volumeUUID = volumeUUID
        self.name = name
        self.autoUnlock = autoUnlock
        self.lockOnSleep = lockOnSleep
        self.lockAfterIdleMinutes = lockAfterIdleMinutes
    }

    enum CodingKeys: String, CodingKey {
        case volumeUUID, name, autoUnlock, lockOnSleep, lockAfterIdleMinutes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        volumeUUID = try c.decode(String.self, forKey: .volumeUUID)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Disk"
        autoUnlock = try c.decodeIfPresent(Bool.self, forKey: .autoUnlock) ?? false
        lockOnSleep = try c.decodeIfPresent(Bool.self, forKey: .lockOnSleep) ?? false
        lockAfterIdleMinutes = try c.decodeIfPresent(Int.self, forKey: .lockAfterIdleMinutes) ?? 0
    }
}

/// A folder whose new files are encrypted automatically to one or more public keys.
public struct WatchFolder: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var path: String
    /// Public keys (`lenc-pub-…`) the files are encrypted to.
    public var recipients: [String]
    /// Where encrypted files go (nil = same folder).
    public var outputPath: String?
    /// Securely delete originals after the encrypted copy has been verified.
    public var deleteOriginals: Bool
    /// Give encrypted files random names.
    public var hideNames: Bool
    public var enabled: Bool

    public init(id: UUID = UUID(), path: String, recipients: [String], outputPath: String? = nil,
                deleteOriginals: Bool = true, hideNames: Bool = false, enabled: Bool = true) {
        self.id = id
        self.path = path
        self.recipients = recipients
        self.outputPath = outputPath
        self.deleteOriginals = deleteOriginals
        self.hideNames = hideNames
        self.enabled = enabled
    }

    enum CodingKeys: String, CodingKey {
        case id, path, recipients, outputPath, deleteOriginals, hideNames, enabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        path = try c.decode(String.self, forKey: .path)
        recipients = try c.decodeIfPresent([String].self, forKey: .recipients) ?? []
        outputPath = try c.decodeIfPresent(String.self, forKey: .outputPath)
        deleteOriginals = try c.decodeIfPresent(Bool.self, forKey: .deleteOriginals) ?? true
        hideNames = try c.decodeIfPresent(Bool.self, forKey: .hideNames) ?? false
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }
}

/// User preferences shared by the app, the command line tool and the background agent.
public struct Preferences: Codable, Hashable, Sendable {
    public var keyStrength: KeyStrength = .standard
    public var cipher: CipherSuite = .aes256gcm
    public var hideFileNames = false
    public var deleteOriginalsAfterEncrypting = false
    /// Lock disks/vaults that have the matching rule when the Mac sleeps.
    public var lockOnSleep = true
    /// Lock disks/vaults that have the matching rule when the screen locks.
    public var lockOnScreenLock = true
    /// Offer to encrypt external disks that are connected unencrypted.
    public var offerToEncryptNewDisks = true
    /// Require Touch ID / your Mac password to open the app.
    public var requireAuthenticationToOpenApp = false
    /// Re-lock the app after this many idle minutes (0 = never).
    public var appLockAfterIdleMinutes = 0
    /// Show the shield icon in the menu bar.
    public var showMenuBarIcon = true
    /// The command line tool has shown its welcome introduction.
    public var cliIntroShown = false
    /// Record operations (file names, never contents or secrets) in the activity log.
    public var keepActivityLog = true

    public init() {}

    enum CodingKeys: String, CodingKey {
        case keyStrength, cipher, hideFileNames, deleteOriginalsAfterEncrypting, lockOnSleep, lockOnScreenLock,
             offerToEncryptNewDisks, requireAuthenticationToOpenApp, appLockAfterIdleMinutes, showMenuBarIcon, cliIntroShown,
             keepActivityLog
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = Preferences()
        keyStrength = (try? c.decodeIfPresent(KeyStrength.self, forKey: .keyStrength)) ?? d.keyStrength
        cipher = (try? c.decodeIfPresent(CipherSuite.self, forKey: .cipher)) ?? d.cipher
        hideFileNames = (try? c.decodeIfPresent(Bool.self, forKey: .hideFileNames)) ?? d.hideFileNames
        deleteOriginalsAfterEncrypting = (try? c.decodeIfPresent(Bool.self, forKey: .deleteOriginalsAfterEncrypting)) ?? d.deleteOriginalsAfterEncrypting
        lockOnSleep = (try? c.decodeIfPresent(Bool.self, forKey: .lockOnSleep)) ?? d.lockOnSleep
        lockOnScreenLock = (try? c.decodeIfPresent(Bool.self, forKey: .lockOnScreenLock)) ?? d.lockOnScreenLock
        offerToEncryptNewDisks = (try? c.decodeIfPresent(Bool.self, forKey: .offerToEncryptNewDisks)) ?? d.offerToEncryptNewDisks
        requireAuthenticationToOpenApp = (try? c.decodeIfPresent(Bool.self, forKey: .requireAuthenticationToOpenApp)) ?? d.requireAuthenticationToOpenApp
        appLockAfterIdleMinutes = (try? c.decodeIfPresent(Int.self, forKey: .appLockAfterIdleMinutes)) ?? d.appLockAfterIdleMinutes
        showMenuBarIcon = (try? c.decodeIfPresent(Bool.self, forKey: .showMenuBarIcon)) ?? d.showMenuBarIcon
        cliIntroShown = (try? c.decodeIfPresent(Bool.self, forKey: .cliIntroShown)) ?? d.cliIntroShown
        keepActivityLog = (try? c.decodeIfPresent(Bool.self, forKey: .keepActivityLog)) ?? d.keepActivityLog
    }
}

/// Everything LocalEncrypt remembers between launches (no secrets — those live in the Keychain).
public struct Configuration: Codable, Hashable, Sendable {
    public var version = 1
    public var preferences = Preferences()
    public var contacts: [Contact] = []
    public var vaults: [VaultRecord] = []
    public var diskRules: [DiskRule] = []
    public var watchFolders: [WatchFolder] = []

    public init() {}

    enum CodingKeys: String, CodingKey {
        case version, preferences, contacts, vaults, diskRules, watchFolders
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = (try? c.decodeIfPresent(Int.self, forKey: .version)) ?? 1
        preferences = (try? c.decodeIfPresent(Preferences.self, forKey: .preferences)) ?? Preferences()
        contacts = (try? c.decodeIfPresent([Lossy<Contact>].self, forKey: .contacts))?.compactMap(\.value) ?? []
        vaults = (try? c.decodeIfPresent([Lossy<VaultRecord>].self, forKey: .vaults))?.compactMap(\.value) ?? []
        diskRules = (try? c.decodeIfPresent([Lossy<DiskRule>].self, forKey: .diskRules))?.compactMap(\.value) ?? []
        watchFolders = (try? c.decodeIfPresent([Lossy<WatchFolder>].self, forKey: .watchFolders))?.compactMap(\.value) ?? []
    }

    public func rule(forVolume uuid: String) -> DiskRule? {
        diskRules.first { $0.volumeUUID.caseInsensitiveCompare(uuid) == .orderedSame }
    }

    public mutating func upsert(_ rule: DiskRule) {
        if let i = diskRules.firstIndex(where: { $0.volumeUUID.caseInsensitiveCompare(rule.volumeUUID) == .orderedSame }) {
            diskRules[i] = rule
        } else {
            diskRules.append(rule)
        }
    }
}

/// Loads and saves the configuration file
/// (`~/Library/Application Support/LocalEncrypt/config.json` on macOS).
public final class ConfigurationStore: @unchecked Sendable {
    public static let shared = ConfigurationStore()

    public let directory: URL
    public var fileURL: URL { directory.appendingPathComponent("config.json") }
    private let lock = NSLock()

    public init(directory: URL? = nil) {
        if let directory {
            self.directory = directory
        } else if let env = ProcessInfo.processInfo.environment["LOCALENCRYPT_CONFIG_DIR"], !env.isEmpty {
            self.directory = URL(fileURLWithPath: env, isDirectory: true)
        } else {
            let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".config")
            self.directory = base.appendingPathComponent("LocalEncrypt", isDirectory: true)
        }
    }

    /// Loads the configuration. A missing file gives defaults; an unreadable one is
    /// backed up (never silently discarded) and defaults are returned.
    public func load() -> Configuration {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: fileURL) else { return Configuration() }
        do {
            return try JSONDecoder.localEncrypt.decode(Configuration.self, from: data)
        } catch {
            let backup = directory.appendingPathComponent("config.corrupt-\(Int(Date().timeIntervalSince1970)).json")
            try? FileManager.default.copyItem(at: fileURL, to: backup)
            return Configuration()
        }
    }

    public func save(_ config: Configuration) throws {
        lock.lock()
        defer { lock.unlock() }
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let data = try JSONEncoder.localEncrypt.encode(config)
            try data.write(to: fileURL, options: .atomic)
            POSIX.changeMode(fileURL.path, 0o600)
        } catch {
            throw LocalEncryptError.io("Could not save settings: \(error.localizedDescription)")
        }
    }

    /// Load–modify–save in one step.
    @discardableResult
    public func update(_ body: (inout Configuration) throws -> Void) throws -> Configuration {
        var config = load()
        try body(&config)
        try save(config)
        return config
    }
}

/// Decodes an element if possible and yields nil otherwise, so one damaged entry
/// does not discard a whole list.
struct Lossy<T: Decodable>: Decodable {
    let value: T?

    init(from decoder: Decoder) throws {
        value = try? T(from: decoder)
    }
}

extension JSONEncoder {
    static var localEncrypt: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }
}

extension JSONDecoder {
    static var localEncrypt: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }
}
