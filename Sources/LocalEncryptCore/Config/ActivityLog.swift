import Foundation

/// One line in the activity log. Never contains passwords, keys or file contents.
public struct ActivityEntry: Codable, Identifiable, Hashable, Sendable {
    public enum Level: String, Codable, Sendable {
        case info, success, warning, error
    }

    public var id: UUID
    public var date: Date
    public var level: Level
    public var message: String
    /// "app", "cli" or "agent".
    public var source: String

    public init(id: UUID = UUID(), date: Date = Date(), level: Level, message: String, source: String) {
        self.id = id
        self.date = date
        self.level = level
        self.message = message
        self.source = source
    }
}

/// A small append-only log shared by the app, the CLI and the background agent
/// (`activity.log` next to `config.json`, one JSON object per line, capped in size).
public final class ActivityLog: @unchecked Sendable {
    public static let shared = ActivityLog(directory: ConfigurationStore.shared.directory)

    public let fileURL: URL
    private let lock = NSLock()
    private let maxBytes = 512 * 1024
    private let keepLines = 1000
    /// Set to false to stop recording (mirrors Preferences.keepActivityLog).
    public var enabled = true

    public init(directory: URL) {
        fileURL = directory.appendingPathComponent("activity.log")
    }

    public func record(_ level: ActivityEntry.Level, _ message: String, source: String) {
        guard enabled else { return }
        let entry = ActivityEntry(level: level, message: message, source: source)
        guard var line = try? JSONEncoder.localEncryptCompact.encode(entry) else { return }
        line.append(0x0A)
        lock.lock()
        defer { lock.unlock() }
        let fm = FileManager.default
        try? fm.createDirectory(at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])
        if !fm.fileExists(atPath: fileURL.path) {
            fm.createFile(atPath: fileURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        if let handle = try? FileHandle(forWritingTo: fileURL) {
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: line)
            try? handle.close()
        }
        trimIfNeeded()
    }

    private func trimIfNeeded() {
        guard let size = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.size] as? NSNumber)?.intValue,
              size > maxBytes,
              let data = try? Data(contentsOf: fileURL) else { return }
        let lines = data.split(separator: 0x0A)
        var kept = Data()
        for line in lines.suffix(keepLines) {
            kept.append(contentsOf: line)
            kept.append(0x0A)
        }
        try? kept.write(to: fileURL, options: .atomic)
        POSIX.changeMode(fileURL.path, 0o600)
    }

    /// Most recent entries first.
    public func entries(limit: Int = 500) -> [ActivityEntry] {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: fileURL) else { return [] }
        let decoder = JSONDecoder.localEncrypt
        return data.split(separator: 0x0A).suffix(limit).compactMap { try? decoder.decode(ActivityEntry.self, from: Data($0)) }.reversed()
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        try? FileManager.default.removeItem(at: fileURL)
    }
}

extension JSONEncoder {
    static var localEncryptCompact: JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.sortedKeys]
        return e
    }
}
