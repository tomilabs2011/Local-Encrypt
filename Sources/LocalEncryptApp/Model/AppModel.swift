import AppKit
import Foundation
import LocalAuthentication
import LocalEncryptCore
import LocalEncryptSystem
import Observation
import ServiceManagement
import SwiftUI
import UserNotifications

/// Sidebar destinations.
enum AppSection: String, CaseIterable, Identifiable, Hashable {
    case encrypt, decrypt, text, vaults, disks, automation, keys, tools, activity, help

    var id: String { rawValue }

    var title: String {
        switch self {
        case .encrypt: return "Encrypt"
        case .decrypt: return "Decrypt"
        case .text: return "Messages"
        case .vaults: return "Vaults"
        case .disks: return "Disks"
        case .automation: return "Automation"
        case .keys: return "Keys & Contacts"
        case .tools: return "Tools"
        case .activity: return "Activity"
        case .help: return "Help"
        }
    }

    var symbol: String {
        switch self {
        case .encrypt: return "lock.doc"
        case .decrypt: return "lock.open"
        case .text: return "text.bubble"
        case .vaults: return "archivebox"
        case .disks: return "externaldrive.badge.checkmark"
        case .automation: return "gearshape.2"
        case .keys: return "key"
        case .tools: return "wrench.and.screwdriver"
        case .activity: return "clock.arrow.circlepath"
        case .help: return "questionmark.circle"
        }
    }

    var subtitle: String {
        switch self {
        case .encrypt: return "Lock files and folders with a password or for specific people."
        case .decrypt: return "Open .lenc files. Your keys are tried automatically."
        case .text: return "Encrypt short messages you can paste into any chat or e-mail."
        case .vaults: return "Encrypted drives stored as a single file. Open, use, close."
        case .disks: return "Encrypt external disks, unlock them, and lock them automatically."
        case .automation: return "Let LocalEncrypt lock, unlock and encrypt for you."
        case .keys: return "Key pairs let people send you encrypted files without sharing passwords."
        case .tools: return "Password generator, file inspector, secure delete and key files."
        case .activity: return "What LocalEncrypt did recently. Never contains contents or secrets."
        case .help: return "Guides, answers and the command line tool."
        }
    }
}

/// A background encrypt/decrypt/shred operation shown in the UI.
@MainActor
@Observable
final class Job: Identifiable {
    enum Kind { case encrypt, decrypt, shred, verify }
    enum State: Equatable {
        case running
        case done(URL?)
        case failed(String)
        case cancelled
    }

    let id = UUID()
    let kind: Kind
    let title: String
    var state: State = .running
    var done: Int64 = 0
    var total: Int64 = 0
    var detail: String?
    @ObservationIgnored let control: OperationControl

    init(kind: Kind, title: String, control: OperationControl) {
        self.kind = kind
        self.title = title
        self.control = control
    }

    var fraction: Double? {
        guard total > 0 else { return nil }
        return min(1, Double(done) / Double(total))
    }

    var isRunning: Bool { state == .running }
}

/// The app's shared state. Everything UI-related runs on the main actor; the heavy lifting
/// (encryption, diskutil, hdiutil) runs on background tasks.
@MainActor
@Observable
final class AppModel {
    static let shared = AppModel()

    // Navigation & presentation
    var section: AppSection? = .encrypt
    var showTour = false
    var isLocked = false
    var banner: Banner?

    // Data
    var config: Configuration
    var identities: [StoredIdentity] = []
    var volumes: [DiskVolume] = []
    var vaultStatus: [UUID: VaultStatus] = [:]
    var activity: [ActivityEntry] = []
    var jobs: [Job] = []
    var isRefreshingDisks = false
    var unencryptedDiskPrompt: DiskVolume?

    // Files handed to the app (Finder "Open With", services, drag onto the Dock icon)
    var pendingEncrypt: [URL] = []
    var pendingDecrypt: [URL] = []

    @ObservationIgnored let store = ConfigurationStore.shared
    @ObservationIgnored let identityStore: IdentityStore = IdentityStores.makeDefault()
    @ObservationIgnored let log = ActivityLog.shared
    @ObservationIgnored private var automation: AutomationEngine?
    @ObservationIgnored var openWindowAction: OpenWindowAction?
    @ObservationIgnored private var lastActivity = Date()
    @ObservationIgnored private var idleTimer: Timer?
    @ObservationIgnored private var notificationsRequested = false

    struct Banner: Identifiable, Equatable {
        enum Style { case success, info, warning, error }
        let id = UUID()
        var style: Style
        var message: String
    }

    private init() {
        config = ConfigurationStore.shared.load()
        log.enabled = config.preferences.keepActivityLog
        isLocked = config.preferences.requireAuthenticationToOpenApp
        reloadIdentities()
        reloadActivity()
    }

    // MARK: - Lifecycle

    func start() {
        if !LaunchAgent.isInstalled {
            startAutomation()
        }
        refreshDisks()
        refreshVaults()
        idleTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.checkAppIdleLock() }
        }
        if isLocked { unlockApp() }
    }

    func startAutomation() {
        guard automation == nil else { return }
        let engine = AutomationEngine(log: { level, message in
            Task { @MainActor in AppModel.shared.record(level, message, source: "app") }
        })
        engine.onStateChange = {
            Task { @MainActor in
                AppModel.shared.refreshDisks()
                AppModel.shared.refreshVaults()
            }
        }
        engine.onUnencryptedDisk = { volume in
            Task { @MainActor in
                AppModel.shared.unencryptedDiskPrompt = volume
                AppModel.shared.notify(title: "Unencrypted disk connected",
                                       body: "“\(volume.name)” is not encrypted. Open LocalEncrypt › Disks to encrypt it.")
            }
        }
        engine.start()
        automation = engine
    }

    func stopAutomation() {
        automation?.stop()
        automation = nil
    }

    var automationRunsInAgent: Bool { LaunchAgent.isInstalled }

    // MARK: - Configuration

    func saveConfig(_ body: (inout Configuration) -> Void) {
        var c = store.load() // merge with changes made by the CLI/agent meanwhile
        body(&c)
        do {
            try store.save(c)
            config = c
            log.enabled = c.preferences.keepActivityLog
            automation?.reloadConfiguration()
        } catch {
            show(.error, error.localizedDescription)
        }
    }

    func reloadConfig() {
        config = store.load()
    }

    var preferences: Preferences { config.preferences }

    // MARK: - Messages

    func show(_ style: Banner.Style, _ message: String) {
        let b = Banner(style: style, message: message)
        banner = b
        let delay: Double = style == .error ? 8 : 4
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            if self.banner == b { self.banner = nil }
        }
    }

    func record(_ level: ActivityEntry.Level, _ message: String, source: String = "app") {
        log.record(level, message, source: source)
        reloadActivity()
    }

    func reloadActivity() {
        activity = log.entries(limit: 300)
    }

    func notify(title: String, body: String) {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let center = UNUserNotificationCenter.current()
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        if !notificationsRequested {
            notificationsRequested = true
            center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
                if granted { center.add(request) }
            }
        } else {
            center.add(request)
        }
    }

    // MARK: - Window

    func showMainWindow(section: AppSection? = nil) {
        if let section { self.section = section }
        if !NSApp.windows.contains(where: { $0.isVisible && $0.canBecomeMain }) {
            if let open = openWindowAction { open(id: "main") }
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Files opened from Finder, the Dock or the Services menu.
    func open(urls: [URL]) {
        let encrypted = urls.filter { $0.pathExtension.lowercased() == "lenc" || LocalEncryptor.isEncryptedFile($0) }
        let plain = urls.filter { !encrypted.contains($0) }
        if !encrypted.isEmpty {
            pendingDecrypt.append(contentsOf: encrypted)
            showMainWindow(section: .decrypt)
        }
        if !plain.isEmpty {
            pendingEncrypt.append(contentsOf: plain)
            showMainWindow(section: encrypted.isEmpty ? .encrypt : section)
        }
    }

    // MARK: - App lock (Touch ID / password)

    func unlockApp() {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            // No way to authenticate (no password set?) — do not lock the user out.
            isLocked = false
            return
        }
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "unlock LocalEncrypt") { success, _ in
            Task { @MainActor in
                if success {
                    AppModel.shared.isLocked = false
                    AppModel.shared.noteActivity()
                }
            }
        }
    }

    func lockApp() {
        guard preferences.requireAuthenticationToOpenApp else { return }
        isLocked = true
    }

    func noteActivity() {
        lastActivity = Date()
    }

    private func checkAppIdleLock() {
        let minutes = preferences.appLockAfterIdleMinutes
        guard preferences.requireAuthenticationToOpenApp, minutes > 0, !isLocked else { return }
        let idle = min(Date().timeIntervalSince(lastActivity), SystemEvents.idleSeconds())
        if idle >= Double(minutes * 60) { isLocked = true }
    }

    // MARK: - Keys

    func reloadIdentities() {
        identities = (try? identityStore.list()) ?? []
    }

    func allIdentities() -> [Identity] {
        identityStore.allIdentities()
    }

    // MARK: - Jobs

    /// Runs `work` on a background thread as a tracked job.
    func runJob(kind: Job.Kind, title: String, onSuccess: (@MainActor () -> Void)? = nil,
                work: @escaping @Sendable (OperationControl) throws -> (URL?, String?)) {
        let control = OperationControl()
        let job = Job(kind: kind, title: title, control: control)
        let id = job.id
        control.onProgress = { done, total in
            Task { @MainActor in AppModel.shared.updateJob(id, done: done, total: total) }
        }
        jobs.insert(job, at: 0)
        if jobs.count > 50 { jobs.removeLast(jobs.count - 50) }
        Task.detached(priority: .userInitiated) {
            do {
                let (url, detail) = try work(control)
                await MainActor.run {
                    AppModel.shared.finishJob(id, .done(url), detail: detail)
                    onSuccess?()
                }
            } catch {
                let le = LocalEncryptError.wrap(error)
                let state: Job.State = le == .cancelled ? .cancelled : .failed(le.localizedDescription)
                await MainActor.run { AppModel.shared.finishJob(id, state, detail: nil) }
            }
        }
    }

    func updateJob(_ id: UUID, done: Int64, total: Int64) {
        guard let job = jobs.first(where: { $0.id == id }) else { return }
        job.done = done
        job.total = total
    }

    func finishJob(_ id: UUID, _ state: Job.State, detail: String?) {
        guard let job = jobs.first(where: { $0.id == id }) else { return }
        job.state = state
        if let detail { job.detail = detail }
        switch state {
        case .done:
            record(.success, job.title + (detail.map { " — \($0)" } ?? ""))
        case .failed(let message):
            record(.error, "\(job.title) failed: \(message)")
        case .cancelled, .running:
            break
        }
    }

    func clearFinishedJobs(kind: Job.Kind) {
        jobs.removeAll { $0.kind == kind && !$0.isRunning }
    }

    // MARK: - Disks & vaults

    func refreshDisks() {
        guard !isRefreshingDisks else { return }
        isRefreshingDisks = true
        Task.detached(priority: .utility) {
            let list = (try? DiskManager.shared.listVolumes(includeInternal: true)) ?? []
            await MainActor.run {
                AppModel.shared.volumes = list
                AppModel.shared.isRefreshingDisks = false
            }
        }
    }

    func refreshVaults() {
        let vaults = config.vaults
        Task.detached(priority: .utility) {
            var result: [UUID: VaultStatus] = [:]
            let attached = VaultManager.shared.attachedImages()
            for v in vaults {
                let url = URL(fileURLWithPath: v.path)
                let key = url.standardizedFileURL.resolvingSymlinksInPath().path
                let exists = FileManager.default.fileExists(atPath: url.path)
                if let hit = attached[key] {
                    result[v.id] = VaultStatus(isOpen: true, mountPoint: hit.mountPoint, device: hit.device, exists: exists)
                } else {
                    result[v.id] = VaultStatus(isOpen: false, mountPoint: nil, device: nil, exists: exists)
                }
            }
            let final = result
            await MainActor.run { AppModel.shared.vaultStatus = final }
        }
    }

    /// Runs a blocking system operation off the main thread, then refreshes and reports.
    func systemTask(_ success: String?, refresh: Bool = true, _ work: @escaping @Sendable () throws -> Void) {
        Task.detached(priority: .userInitiated) {
            do {
                try work()
                await MainActor.run {
                    if let success {
                        AppModel.shared.show(.success, success)
                        AppModel.shared.record(.success, success)
                    }
                    if refresh {
                        AppModel.shared.refreshDisks()
                        AppModel.shared.refreshVaults()
                    }
                }
            } catch {
                let message = LocalEncryptError.wrap(error).localizedDescription
                await MainActor.run {
                    AppModel.shared.show(.error, message)
                    AppModel.shared.record(.error, message)
                    if refresh {
                        AppModel.shared.refreshDisks()
                        AppModel.shared.refreshVaults()
                    }
                }
            }
        }
    }

    func lockEverythingNow() {
        let engine = automation ?? AutomationEngine(log: { level, message in
            Task { @MainActor in AppModel.shared.record(level, message, source: "app") }
        })
        systemTask("Locked all encrypted disks and closed all vaults.") {
            let failures = engine.lockEverything(reason: "you chose “Lock Everything”", onlyRules: false)
            if failures > 0 {
                throw LocalEncryptError.system("\(failures) disk(s) or vault(s) could not be locked — probably a file on them is still open. See Activity for details.")
            }
        }
    }

    // MARK: - Login item

    var launchAtLogin: Bool {
        get { SMAppService.mainApp.status == .enabled }
        set {
            do {
                if newValue { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            } catch {
                show(.error, "Could not change the login item: \(error.localizedDescription)")
            }
        }
    }
}
