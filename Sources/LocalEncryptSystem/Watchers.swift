import Foundation
import LocalEncryptCore

#if os(macOS)
import AppKit
import CoreGraphics
import DiskArbitration

/// Notifies when disks appear or disappear (DiskArbitration), coalescing bursts of events.
public final class DiskWatcher: @unchecked Sendable {
    private var session: DASession?
    private let queue = DispatchQueue(label: "LocalEncrypt.DiskWatcher")
    private var pending: DispatchWorkItem?
    private let handler: @Sendable () -> Void

    /// - Parameter handler: called on a background queue ~1.5 s after the last disk event.
    public init(handler: @escaping @Sendable () -> Void) {
        self.handler = handler
    }

    public func start() {
        guard session == nil, let session = DASessionCreate(kCFAllocatorDefault) else { return }
        self.session = session
        let context = Unmanaged.passUnretained(self).toOpaque()
        DARegisterDiskAppearedCallback(session, nil, { _, context in
            guard let context else { return }
            Unmanaged<DiskWatcher>.fromOpaque(context).takeUnretainedValue().scheduleNotify()
        }, context)
        DARegisterDiskDisappearedCallback(session, nil, { _, context in
            guard let context else { return }
            Unmanaged<DiskWatcher>.fromOpaque(context).takeUnretainedValue().scheduleNotify()
        }, context)
        DASessionSetDispatchQueue(session, queue)
    }

    /// Stops delivering events. Call before releasing the watcher.
    public func stop() {
        guard let session else { return }
        DASessionSetDispatchQueue(session, nil)
        self.session = nil
        queue.sync {
            pending?.cancel()
            pending = nil
        }
    }

    // Runs on `queue`.
    private func scheduleNotify() {
        pending?.cancel()
        let item = DispatchWorkItem { [handler] in handler() }
        pending = item
        queue.asyncAfter(deadline: .now() + 1.5, execute: item)
    }

    deinit {
        if let session { DASessionSetDispatchQueue(session, nil) }
    }
}

/// Sleep, wake, screen lock and idle-time signals.
public final class SystemEvents: @unchecked Sendable {
    public enum Event: Sendable {
        case willSleep, didWake, screenLocked, screenUnlocked, sessionResigned
    }

    private var tokens: [(NotificationCenter, NSObjectProtocol)] = []
    private let handler: @Sendable (Event) -> Void

    public init(handler: @escaping @Sendable (Event) -> Void) {
        self.handler = handler
    }

    public func start() {
        guard tokens.isEmpty else { return }
        let ws = NSWorkspace.shared.notificationCenter
        let dist = DistributedNotificationCenter.default()
        let h = handler
        tokens.append((ws, ws.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: nil) { _ in h(.willSleep) }))
        tokens.append((ws, ws.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: nil) { _ in h(.didWake) }))
        tokens.append((ws, ws.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: nil) { _ in h(.sessionResigned) }))
        tokens.append((dist, dist.addObserver(forName: NSNotification.Name("com.apple.screenIsLocked"), object: nil, queue: nil) { _ in h(.screenLocked) }))
        tokens.append((dist, dist.addObserver(forName: NSNotification.Name("com.apple.screenIsUnlocked"), object: nil, queue: nil) { _ in h(.screenUnlocked) }))
    }

    public func stop() {
        for (center, token) in tokens { center.removeObserver(token) }
        tokens.removeAll()
    }

    /// Seconds since the last keyboard/mouse/trackpad input.
    public static func idleSeconds() -> TimeInterval {
        let anyInput = CGEventType(rawValue: UInt32.max) ?? .mouseMoved
        return CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyInput)
    }

    deinit {
        stop()
    }
}

/// Watches folders and automatically encrypts new files dropped into them (see `WatchFolder`).
///
/// A file is only processed once it has stopped changing (same size and modification time on two
/// consecutive scans, and not modified in the last few seconds), so partially copied downloads
/// are never encrypted half-way. Originals are only deleted after the encrypted copy has been
/// fully re-read and authenticated.
public final class FolderWatchService: @unchecked Sendable {
    public typealias Logger = @Sendable (ActivityEntry.Level, String) -> Void

    private struct Watched {
        var folder: WatchFolder
        var source: DispatchSourceFileSystemObject
    }

    private let queue = DispatchQueue(label: "LocalEncrypt.FolderWatch")
    private var watched: [UUID: Watched] = [:]
    private var lastSeen: [String: (size: UInt64, mtime: Double)] = [:]
    private var failed: [String: Double] = [:]
    private var pendingScan: [UUID: DispatchWorkItem] = [:]
    private var timer: DispatchSourceTimer?
    private let log: Logger

    public init(log: @escaping Logger) {
        self.log = log
    }

    /// Starts watching exactly the enabled folders in `folders` (call again whenever the list changes).
    public func update(_ folders: [WatchFolder]) {
        queue.async { self.apply(folders.filter(\.enabled)) }
    }

    public func stopAll() {
        queue.sync {
            for (_, w) in watched { w.source.cancel() }
            watched.removeAll()
            timer?.cancel()
            timer = nil
        }
    }

    private func apply(_ folders: [WatchFolder]) {
        let wanted = Dictionary(folders.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for (id, w) in watched where wanted[id] == nil || wanted[id] != w.folder {
            w.source.cancel()
            watched[id] = nil
        }
        for folder in folders where watched[folder.id] == nil {
            let fd = open(folder.path, O_EVTONLY)
            guard fd >= 0 else {
                log(.warning, "Watch folder “\(folder.path)” is not accessible.")
                continue
            }
            let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .rename, .delete, .extend], queue: queue)
            let id = folder.id
            src.setEventHandler { [weak self] in self?.scheduleScan(id, after: 2) }
            src.setCancelHandler { close(fd) }
            src.resume()
            watched[folder.id] = Watched(folder: folder, source: src)
            scheduleScan(folder.id, after: 0.5)
        }
        if timer == nil, !watched.isEmpty {
            let t = DispatchSource.makeTimerSource(queue: queue)
            t.schedule(deadline: .now() + 30, repeating: 30)
            t.setEventHandler { [weak self] in
                guard let self else { return }
                for id in self.watched.keys { self.scan(id) }
            }
            t.resume()
            timer = t
        } else if watched.isEmpty {
            timer?.cancel()
            timer = nil
        }
    }

    private func scheduleScan(_ id: UUID, after seconds: Double) {
        pendingScan[id]?.cancel()
        let item = DispatchWorkItem { [weak self] in self?.scan(id) }
        pendingScan[id] = item
        queue.asyncAfter(deadline: .now() + seconds, execute: item)
    }

    /// Runs on `queue`.
    private func scan(_ id: UUID) {
        guard let folder = watched[id]?.folder else { return }
        let recipients = folder.recipients.compactMap { try? Recipient(string: $0) }
        guard !recipients.isEmpty else {
            log(.warning, "Watch folder “\(folder.path)” has no valid recipients; nothing is encrypted.")
            return
        }
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
        var needsRescan = false
        let now = Date().timeIntervalSince1970
        for name in names {
            if name.hasPrefix(".") || name.lowercased().hasSuffix(".lenc") || name.contains(".partial-") { continue }
            if name.hasSuffix(".download") || name.hasSuffix(".crdownload") || name.hasSuffix(".part") { continue }
            let path = folder.path + "/" + name
            // attributesOfItem does not follow a final symlink: only real regular files are taken.
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
                  (attrs[.type] as? FileAttributeType) == .typeRegular,
                  let size = (attrs[.size] as? NSNumber)?.uint64Value,
                  let mdate = attrs[.modificationDate] as? Date else { continue }
            let st = (size: size, modified: mdate.timeIntervalSince1970)
            if let failedAt = failed[path], failedAt == st.modified { continue }
            let previous = lastSeen[path]
            lastSeen[path] = (st.size, st.modified)
            guard let previous, previous.size == st.size, previous.mtime == st.modified, now - st.modified > 3 else {
                needsRescan = true
                continue
            }
            process(path: path, folder: folder, recipients: recipients, modified: st.modified)
            lastSeen[path] = nil
        }
        if needsRescan { scheduleScan(id, after: 3) }
    }

    private func process(path: String, folder: WatchFolder, recipients: [Recipient], modified: Double) {
        let input = URL(fileURLWithPath: path)
        let outDir = URL(fileURLWithPath: folder.outputPath ?? folder.path, isDirectory: true)
        let output = outDir.appendingPathComponent(LocalEncryptor.encryptedName(for: input, hideName: folder.hideNames))
        do {
            let opts = EncryptionOptions(recipients: recipients)
            let result = try LocalEncryptor.encryptAndVerify(input, to: output, options: opts, conflict: .keepBoth)
            if folder.deleteOriginals {
                try SecureDelete.remove(input)
            }
            log(.success, "Auto-encrypted “\(input.lastPathComponent)” → “\(result.output.lastPathComponent)”\(folder.deleteOriginals ? " (original removed)" : "")")
        } catch {
            failed[path] = modified
            log(.error, "Could not auto-encrypt “\(input.lastPathComponent)”: \(error.localizedDescription)")
        }
    }
}
#endif
