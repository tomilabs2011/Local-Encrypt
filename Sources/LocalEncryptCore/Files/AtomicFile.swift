import Foundation

/// Writes a file to a hidden temporary name in the destination folder and only
/// moves it into place once everything succeeded. If anything fails, the partial
/// file is removed — so a failed decryption never leaves unauthenticated data behind.
final class AtomicFileWriter {
    let finalPath: String
    let tempPath: String
    let handle: FileHandle
    private let overwrite: Bool
    private var done = false

    init(finalURL: URL, overwrite: Bool) throws {
        finalPath = finalURL.path
        self.overwrite = overwrite
        if !overwrite, try POSIX.lstatInfo(finalPath) != nil {
            throw LocalEncryptError.outputExists(finalPath)
        }
        if overwrite, let st = try POSIX.lstatInfo(finalPath), st.type == .directory {
            throw LocalEncryptError.outputExists(finalPath)
        }
        let dir = finalURL.deletingLastPathComponent().path
        let base = finalURL.lastPathComponent
        var lastError: Error?
        for _ in 0..<8 {
            let suffix = Base64URL.encode(SecureRandom.bytes(6))
            let candidate = dir + "/." + String(base.prefix(200)) + ".partial-" + suffix
            do {
                handle = try POSIX.createExclusive(candidate, mode: 0o600)
                tempPath = candidate
                return
            } catch LocalEncryptError.outputExists {
                continue
            } catch {
                lastError = error
                break
            }
        }
        throw lastError ?? LocalEncryptError.io("Could not create a temporary file in “\(dir)”.")
    }

    var sink: FileHandleSink { FileHandleSink(handle) }

    /// Flushes, applies permissions/mtime and moves the file into place.
    func commit(mode: UInt16, modified: Double? = nil) throws {
        precondition(!done)
        POSIX.fullSync(handle)
        do { try handle.close() } catch {
            abort()
            throw LocalEncryptError.io("Could not finish writing “\(finalPath)”: \(error.localizedDescription)")
        }
        POSIX.changeMode(tempPath, mode)
        if let modified { POSIX.setModified(tempPath, modified) }
        do {
            if overwrite {
                try POSIX.renameReplacing(tempPath, finalPath)
            } else {
                try POSIX.renameNoReplace(tempPath, finalPath)
            }
        } catch {
            POSIX.removeFile(tempPath)
            done = true
            throw error
        }
        done = true
    }

    /// Discards the temporary file.
    func abort() {
        guard !done else { return }
        done = true
        try? handle.close()
        POSIX.removeFile(tempPath)
    }

    deinit {
        abort()
    }
}

/// Creates a hidden temporary folder next to the destination and moves it into place on success.
final class AtomicDirectoryWriter {
    let finalPath: String
    let tempPath: String
    private var done = false

    init(finalURL: URL) throws {
        finalPath = finalURL.path
        if try POSIX.lstatInfo(finalPath) != nil {
            throw LocalEncryptError.outputExists(finalPath)
        }
        let dir = finalURL.deletingLastPathComponent().path
        let base = finalURL.lastPathComponent
        var created: String?
        for _ in 0..<8 {
            let candidate = dir + "/." + String(base.prefix(200)) + ".partial-" + Base64URL.encode(SecureRandom.bytes(6))
            do {
                try POSIX.makeDirectory(candidate, mode: 0o700)
                created = candidate
                break
            } catch LocalEncryptError.outputExists {
                continue
            }
        }
        guard let created else {
            throw LocalEncryptError.io("Could not create a temporary folder in “\(dir)”.")
        }
        tempPath = created
    }

    func commit(mode: UInt16, modified: Double?) throws {
        precondition(!done)
        POSIX.changeMode(tempPath, mode)
        if let modified { POSIX.setModified(tempPath, modified) }
        do {
            try POSIX.renameNoReplace(tempPath, finalPath)
        } catch {
            abort()
            throw error
        }
        done = true
    }

    func abort() {
        guard !done else { return }
        done = true
        let url = URL(fileURLWithPath: tempPath)
        // Make sure read-only folders inside can be removed.
        if let e = FileManager.default.enumerator(atPath: tempPath) {
            while let rel = e.nextObject() as? String {
                let p = tempPath + "/" + rel
                if let st = try? POSIX.lstatInfo(p), st.type == .directory {
                    POSIX.changeMode(p, 0o700)
                }
            }
        }
        try? FileManager.default.removeItem(at: url)
    }

    deinit {
        abort()
    }
}

/// Picks a destination that does not exist yet: "name.ext", "name 2.ext", "name 3.ext", …
public enum UniqueName {
    public static func url(in directory: URL, preferredName: String) -> URL {
        let fm = FileManager.default
        let first = directory.appendingPathComponent(preferredName)
        if !fm.fileExists(atPath: first.path), (try? POSIX.lstatInfo(first.path)) == nil {
            return first
        }
        let ns = preferredName as NSString
        var ext = ns.pathExtension
        var stem = ns.deletingPathExtension
        if preferredName.hasPrefix(".") && !preferredName.dropFirst().contains(".") {
            stem = preferredName
            ext = ""
        }
        if stem.isEmpty { stem = preferredName; ext = "" }
        var n = 2
        while true {
            let name = ext.isEmpty ? "\(stem) \(n)" : "\(stem) \(n).\(ext)"
            let candidate = directory.appendingPathComponent(name)
            if (try? POSIX.lstatInfo(candidate.path)) == nil {
                return candidate
            }
            n += 1
        }
    }
}
