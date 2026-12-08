import Foundation
import LocalEncryptCore

#if os(macOS)

/// Applies the user's automation rules. Shared by the app (while it runs, e.g. in the menu bar)
/// and by the `lenc agent` background process.
///
///  * Encrypted disks with “auto-unlock” are unlocked with their Keychain password when connected.
///  * Unencrypted external disks are reported once so the user can be offered encryption.
///  * Disks and vaults with “lock on sleep” are locked when the Mac sleeps or the screen locks.
///  * Disks and vaults with an idle timeout are locked after that many minutes without input.
///  * Vaults with “open at launch” are opened at startup.
///  * Watch folders encrypt new files automatically.
public final class AutomationEngine: @unchecked Sendable {
    public typealias Logger = @Sendable (ActivityEntry.Level, String) -> Void

    public let disks: DiskManager
    public let vaults: VaultManager
    private let store: ConfigurationStore
    private let log: Logger
    private let queue = DispatchQueue(label: "LocalEncrypt.Automation")
    private var diskWatcher: DiskWatcher?
    private var systemEvents: SystemEvents?
    private var folderWatch: FolderWatchService?
    private var idleTimer: DispatchSourceTimer?
    private var reportedUnencrypted = Set<String>()
    private var autoUnlockFailures = Set<String>()

    /// Called (on a background queue) when an unencrypted external disk is connected
    /// and the “offer to encrypt new disks” preference is on.
    public var onUnencryptedDisk: (@Sendable (DiskVolume) -> Void)?
    /// Called after any disk/vault state change so UIs can refresh.
    public var onStateChange: (@Sendable () -> Void)?

    public init(store: ConfigurationStore = .shared, disks: DiskManager = .shared, vaults: VaultManager = .shared, log: @escaping Logger) {
        self.store = store
        self.disks = disks
        self.vaults = vaults
        self.log = log
    }

    public func start() {
        queue.async { [self] in
            let watcher = DiskWatcher { [weak self] in self?.queue.async { self?.handleDisksChanged() } }
            watcher.start()
            diskWatcher = watcher

            let events = SystemEvents { [weak self] event in self?.queue.async { self?.handle(event) } }
            events.start()
            systemEvents = events

            let fw = FolderWatchService(log: log)
            fw.update(store.load().watchFolders)
            folderWatch = fw

            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 60, repeating: 60)
            timer.setEventHandler { [weak self] in self?.checkIdle() }
            timer.resume()
            idleTimer = timer

            openVaultsAtLaunch()
            handleDisksChanged()
        }
    }

    public func stop() {
        queue.sync {
            diskWatcher?.stop()
            diskWatcher = nil
            systemEvents?.stop()
            systemEvents = nil
            folderWatch?.stopAll()
            folderWatch = nil
            idleTimer?.cancel()
            idleTimer = nil
        }
    }

    /// Re-reads watch folders after the configuration changed.
    public func reloadConfiguration() {
        queue.async { [self] in
            folderWatch?.update(store.load().watchFolders)
        }
    }

    /// Runs on `queue`.
    func handleDisksChanged() {
        let config = store.load()
        guard let volumes = try? disks.listVolumes(includeInternal: false) else { return }
        for volume in volumes {
            if volume.isEncrypted, volume.isLocked, let uuid = volume.volumeUUID,
               let rule = config.rule(forVolume: uuid), rule.autoUnlock, !autoUnlockFailures.contains(uuid) {
                do {
                    guard let password = try disks.savedPassword(for: uuid) else {
                        log(.warning, "“\(volume.name)” is set to unlock automatically, but no password is saved in the Keychain.")
                        autoUnlockFailures.insert(uuid)
                        continue
                    }
                    try disks.unlock(volume, password: password)
                    log(.success, "Unlocked “\(volume.name)” automatically.")
                } catch {
                    autoUnlockFailures.insert(uuid)
                    log(.error, "Could not unlock “\(volume.name)” automatically: \(error.localizedDescription)")
                }
            }
            if !volume.isEncrypted, config.preferences.offerToEncryptNewDisks, !reportedUnencrypted.contains(volume.id) {
                reportedUnencrypted.insert(volume.id)
                onUnencryptedDisk?(volume)
            }
        }
        // Forget failures/reports for disks that have been removed, so reconnecting retries.
        let present = Set(volumes.map(\.id))
        reportedUnencrypted = reportedUnencrypted.intersection(present)
        autoUnlockFailures = autoUnlockFailures.intersection(Set(volumes.compactMap(\.volumeUUID)))
        onStateChange?()
    }

    func handle(_ event: SystemEvents.Event) {
        let prefs = store.load().preferences
        switch event {
        case .willSleep where prefs.lockOnSleep:
            lockEverything(reason: "the Mac is going to sleep")
        case .screenLocked where prefs.lockOnScreenLock, .sessionResigned where prefs.lockOnScreenLock:
            lockEverything(reason: "the screen was locked")
        case .didWake:
            autoUnlockFailures.removeAll()
            handleDisksChanged()
        default:
            break
        }
    }

    /// Locks every disk and vault whose rule asks for it (or all of them, with `onlyRules: false`).
    /// Returns how many could not be locked (each failure is also logged).
    @discardableResult
    public func lockEverything(reason: String, onlyRules: Bool = true) -> Int {
        var failures = 0
        let config = store.load()
        if let volumes = try? disks.listVolumes(includeInternal: false) {
            for v in volumes where v.isEncrypted && !v.isLocked {
                guard let uuid = v.volumeUUID else { continue }
                if onlyRules, !(config.rule(forVolume: uuid)?.lockOnSleep ?? false) { continue }
                do {
                    try disks.lock(v, force: false)
                    log(.info, "Locked “\(v.name)” because \(reason).")
                } catch {
                    failures += 1
                    log(.error, "Could not lock “\(v.name)”: \(error.localizedDescription)")
                }
            }
        }
        for vault in config.vaults where !onlyRules || vault.closeOnSleep {
            let url = URL(fileURLWithPath: vault.path)
            guard vaults.status(of: url).isOpen else { continue }
            do {
                try vaults.close(url, force: false)
                log(.info, "Closed vault “\(vault.name)” because \(reason).")
            } catch {
                failures += 1
                log(.error, "Could not close vault “\(vault.name)”: \(error.localizedDescription)")
            }
        }
        onStateChange?()
        return failures
    }

    func checkIdle() {
        let config = store.load()
        let idleMinutes = SystemEvents.idleSeconds() / 60
        if let volumes = try? disks.listVolumes(includeInternal: false) {
            for v in volumes where v.isEncrypted && !v.isLocked {
                guard let uuid = v.volumeUUID, let rule = config.rule(forVolume: uuid), rule.lockAfterIdleMinutes > 0,
                      idleMinutes >= Double(rule.lockAfterIdleMinutes) else { continue }
                if (try? disks.lock(v)) != nil {
                    log(.info, "Locked “\(v.name)” after \(rule.lockAfterIdleMinutes) idle minutes.")
                }
            }
        }
        for vault in config.vaults where vault.closeAfterIdleMinutes > 0 && idleMinutes >= Double(vault.closeAfterIdleMinutes) {
            let url = URL(fileURLWithPath: vault.path)
            guard vaults.status(of: url).isOpen else { continue }
            if (try? vaults.close(url)) != nil {
                log(.info, "Closed vault “\(vault.name)” after \(vault.closeAfterIdleMinutes) idle minutes.")
            }
        }
        onStateChange?()
    }

    func openVaultsAtLaunch() {
        for vault in store.load().vaults where vault.openAtLaunch {
            let url = URL(fileURLWithPath: vault.path)
            guard !vaults.status(of: url).isOpen else { continue }
            do {
                guard let password = try vaults.savedPassword(for: vault) else {
                    log(.warning, "Vault “\(vault.name)” is set to open at launch, but its password is not saved in the Keychain.")
                    continue
                }
                try vaults.open(url, password: password)
                log(.success, "Opened vault “\(vault.name)”.")
            } catch {
                log(.error, "Could not open vault “\(vault.name)”: \(error.localizedDescription)")
            }
        }
    }
}

/// Installs `lenc agent run` as a per-user LaunchAgent so automation runs without the app.
public enum LaunchAgent {
    public static let label = "com.localencrypt.agent"

    public static var plistURL: URL {
        URL(fileURLWithPath: NSHomeDirectory())
            .appendingPathComponent("Library/LaunchAgents")
            .appendingPathComponent("\(label).plist")
    }

    public static var isInstalled: Bool {
        FileManager.default.fileExists(atPath: plistURL.path)
    }

    public static func install(executable: String) throws {
        let logDir = ConfigurationStore.shared.directory
        try FileManager.default.createDirectory(at: logDir, withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "Label": label,
            "ProgramArguments": [executable, "agent", "run"],
            "RunAtLoad": true,
            "KeepAlive": ["SuccessfulExit": false],
            "ProcessType": "Background",
            "StandardOutPath": logDir.appendingPathComponent("agent.out.log").path,
            "StandardErrorPath": logDir.appendingPathComponent("agent.err.log").path,
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try FileManager.default.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        if isInstalled { try? uninstall() }
        try data.write(to: plistURL, options: .atomic)
        let domain = "gui/\(getuid())"
        try ProcessRunner.check("/bin/launchctl", ["bootstrap", domain, plistURL.path], timeout: 60, what: "Starting the background agent")
    }

    public static func uninstall() throws {
        let domain = "gui/\(getuid())"
        _ = try? ProcessRunner.run("/bin/launchctl", ["bootout", "\(domain)/\(label)"], timeout: 60)
        if isInstalled {
            try FileManager.default.removeItem(at: plistURL)
        }
    }

    public static var isRunning: Bool {
        guard let r = try? ProcessRunner.run("/bin/launchctl", ["print", "gui/\(getuid())/\(label)"], timeout: 30) else { return false }
        return r.status == 0 && r.stdoutString.contains("state = running")
    }
}
#endif
