import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// Thin, error-checked wrappers around the POSIX calls LocalEncrypt needs for
/// safe file handling (no-follow opens, exclusive creation, atomic no-clobber renames).
enum POSIX {
    enum FileType {
        case regular, directory, symlink, other
    }

    struct Stat {
        var type: FileType
        var size: UInt64
        var mode: UInt16
        var modified: Double
    }

    static func errnoMessage(_ op: String, _ path: String) -> String {
        let msg = String(cString: strerror(errno))
        return "\(op) “\(path)” failed: \(msg)"
    }

    /// lstat (does not follow symlinks). Returns nil if the path does not exist.
    static func lstatInfo(_ path: String) throws -> Stat? {
        var st = stat()
        let rc = path.withCString { lstat($0, &st) }
        if rc != 0 {
            if errno == ENOENT { return nil }
            throw LocalEncryptError.io(errnoMessage("Inspecting", path))
        }
        let fmt = st.st_mode & S_IFMT
        let type: FileType
        switch fmt {
        case S_IFREG: type = .regular
        case S_IFDIR: type = .directory
        case S_IFLNK: type = .symlink
        default: type = .other
        }
        #if canImport(Darwin)
        let mtime = Double(st.st_mtimespec.tv_sec) + Double(st.st_mtimespec.tv_nsec) / 1e9
        #else
        let mtime = Double(st.st_mtim.tv_sec) + Double(st.st_mtim.tv_nsec) / 1e9
        #endif
        return Stat(type: type, size: UInt64(max(0, Int64(st.st_size))), mode: UInt16(st.st_mode & 0o7777), modified: mtime)
    }

    /// Creates a new file exclusively (fails if anything exists at `path`, never follows symlinks).
    static func createExclusive(_ path: String, mode: UInt16 = 0o600) throws -> FileHandle {
        let fd = path.withCString { open($0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(mode)) }
        guard fd >= 0 else {
            if errno == EEXIST { throw LocalEncryptError.outputExists(path) }
            throw LocalEncryptError.io(errnoMessage("Creating", path))
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    /// Opens an existing regular file for reading without following a final symlink.
    static func openForReading(_ path: String) throws -> FileHandle {
        let fd = path.withCString { open($0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
        guard fd >= 0 else {
            throw LocalEncryptError.io(errnoMessage("Opening", path))
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    static func makeDirectory(_ path: String, mode: UInt16 = 0o700) throws {
        let rc = path.withCString { mkdir($0, mode_t(mode)) }
        guard rc == 0 else {
            if errno == EEXIST { throw LocalEncryptError.outputExists(path) }
            throw LocalEncryptError.io(errnoMessage("Creating folder", path))
        }
    }

    static func makeSymlink(target: String, at path: String) throws {
        let rc = target.withCString { t in path.withCString { p in symlink(t, p) } }
        guard rc == 0 else { throw LocalEncryptError.io(errnoMessage("Creating link", path)) }
    }

    static func readLink(_ path: String) throws -> String {
        var buf = [CChar](repeating: 0, count: 4097)
        let n = path.withCString { readlink($0, &buf, 4096) }
        guard n >= 0 else { throw LocalEncryptError.io(errnoMessage("Reading link", path)) }
        let bytes = buf[0..<n].map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    static func changeMode(_ path: String, _ mode: UInt16) {
        _ = path.withCString { chmod($0, mode_t(mode)) }
    }

    static func removeFile(_ path: String) {
        _ = path.withCString { unlink($0) }
    }

    static func removeDirectory(_ path: String) -> Bool {
        path.withCString { rmdir($0) } == 0
    }

    /// Sets access and modification time without following symlinks.
    static func setModified(_ path: String, _ seconds: Double) {
        guard seconds.isFinite else { return }
        let sec = time_t(seconds.rounded(.down))
        let nsec = Int((seconds - seconds.rounded(.down)) * 1e9)
        var times = [timespec(tv_sec: sec, tv_nsec: nsec), timespec(tv_sec: sec, tv_nsec: nsec)]
        _ = path.withCString { utimensat(AT_FDCWD, $0, &times, AT_SYMLINK_NOFOLLOW) }
    }

    /// Renames `from` to `to`, failing if `to` exists (atomic where the OS supports it).
    static func renameNoReplace(_ from: String, _ to: String) throws {
        #if canImport(Darwin)
        // RENAME_EXCL = 0x00000004
        let rc = from.withCString { f in to.withCString { t in renamex_np(f, t, UInt32(0x0000_0004)) } }
        if rc == 0 { return }
        if errno == EEXIST { throw LocalEncryptError.outputExists(to) }
        if errno != ENOTSUP && errno != EINVAL {
            throw LocalEncryptError.io(errnoMessage("Moving into place", to))
        }
        #endif
        // Fallback (file systems without RENAME_EXCL): check, then rename.
        if try lstatInfo(to) != nil { throw LocalEncryptError.outputExists(to) }
        let rc2 = from.withCString { f in to.withCString { t in rename(f, t) } }
        guard rc2 == 0 else { throw LocalEncryptError.io(errnoMessage("Moving into place", to)) }
    }

    /// Renames `from` to `to`, replacing `to` if it is a file.
    static func renameReplacing(_ from: String, _ to: String) throws {
        let rc = from.withCString { f in to.withCString { t in rename(f, t) } }
        guard rc == 0 else { throw LocalEncryptError.io(errnoMessage("Moving into place", to)) }
    }

    /// Flushes file data to permanent storage (F_FULLFSYNC on Apple platforms).
    static func fullSync(_ handle: FileHandle) {
        let fd = handle.fileDescriptor
        #if canImport(Darwin)
        if fcntl(fd, F_FULLFSYNC) == 0 { return }
        #endif
        _ = fsync(fd)
    }

    static func isTerminal(_ fd: Int32) -> Bool {
        isatty(fd) == 1
    }
}
