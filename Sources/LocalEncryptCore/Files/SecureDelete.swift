import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Best-effort secure deletion.
///
/// Each regular file is overwritten with random data, flushed to disk, truncated,
/// renamed to a random name and then removed. Symbolic links are removed without
/// touching their targets.
///
/// **Important limitation:** on SSDs and copy-on-write file systems such as APFS,
/// overwriting a file does not guarantee the old blocks are physically erased
/// (wear levelling, snapshots, Time Machine local snapshots, clones). The only robust
/// protection is to never store the plaintext unencrypted in the first place —
/// enable FileVault and keep sensitive files inside encrypted files, vaults or disks.
public enum SecureDelete {
    public static func remove(_ url: URL, passes: Int = 1, control: OperationControl? = nil) throws {
        let path = url.path
        guard let st = try POSIX.lstatInfo(path) else { return }
        switch st.type {
        case .symlink, .other:
            POSIX.removeFile(path)
        case .regular:
            try overwrite(path: path, size: st.size, passes: max(1, passes), control: control)
            try unlinkRenamed(path)
        case .directory:
            POSIX.changeMode(path, 0o700)
            let names = (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? []
            for name in names {
                try control?.checkCancelled()
                try remove(URL(fileURLWithPath: path + "/" + name), passes: passes, control: control)
            }
            let renamed = renameRandomly(path)
            guard POSIX.removeDirectory(renamed) else {
                throw LocalEncryptError.io(POSIX.errnoMessage("Removing folder", path))
            }
        }
    }

    static func overwrite(path: String, size: UInt64, passes: Int, control: OperationControl?) throws {
        POSIX.changeMode(path, 0o600)
        let fd = path.withCString { open($0, O_WRONLY | O_NOFOLLOW | O_CLOEXEC) }
        guard fd >= 0 else { throw LocalEncryptError.io(POSIX.errnoMessage("Opening", path)) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        let block = 1 << 20
        for _ in 0..<passes {
            try handle.seek(toOffset: 0)
            var remaining = size
            while remaining > 0 {
                try control?.checkCancelled()
                let n = Int(min(UInt64(block), remaining))
                try handle.write(contentsOf: SecureRandom.data(n))
                remaining -= UInt64(n)
                control?.advance(n)
            }
            POSIX.fullSync(handle)
        }
        try handle.truncate(atOffset: 0)
        POSIX.fullSync(handle)
    }

    static func renameRandomly(_ path: String) -> String {
        let dir = (path as NSString).deletingLastPathComponent
        let random = dir + "/." + Base64URL.encode(SecureRandom.bytes(12))
        let rc = path.withCString { p in random.withCString { r in rename(p, r) } }
        return rc == 0 ? random : path
    }

    static func unlinkRenamed(_ path: String) throws {
        let renamed = renameRandomly(path)
        let rc = renamed.withCString { unlink($0) }
        guard rc == 0 else { throw LocalEncryptError.io(POSIX.errnoMessage("Deleting", path)) }
    }

    /// Total bytes that would be overwritten (for progress).
    public static func totalSize(of url: URL) -> Int64 {
        guard let st = try? POSIX.lstatInfo(url.path) else { return 0 }
        switch st.type {
        case .regular: return Int64(st.size)
        case .directory:
            let names = (try? FileManager.default.contentsOfDirectory(atPath: url.path)) ?? []
            return names.reduce(0) { $0 + totalSize(of: url.appendingPathComponent($1)) }
        default: return 0
        }
    }
}
