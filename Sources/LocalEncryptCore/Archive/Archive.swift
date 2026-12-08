import Foundation

/// A minimal, streaming archive format used to encrypt whole folders into one .lenc file.
///
/// ```
/// entry := type (1) | pathLength (2) | path (UTF-8, relative, "/"-separated)
///          | mode (2) | mtime (8, signed seconds)
///          | [file:    size (8) | size bytes of content]
///          | [symlink: targetLength (2) | target]
/// end   := type 0x00
/// ```
/// Parent folders always precede their contents. Only regular files, folders and
/// symbolic links are stored; links are never followed when archiving.
enum ArchiveEntryType: UInt8 {
    case end = 0x00
    case directory = 0x01
    case file = 0x02
    case symlink = 0x03
}

struct ArchivePlanEntry {
    var type: ArchiveEntryType
    var relativePath: String
    var absolutePath: String
    var mode: UInt16
    var modified: Double
    var size: UInt64
}

/// Scans a folder and returns the entries to archive (parents first, sorted for determinism).
enum ArchivePlanner {
    static let maxEntries = 5_000_000

    static func plan(root: URL, skipped: inout [String]) throws -> [ArchivePlanEntry] {
        var entries: [ArchivePlanEntry] = []
        var stack: [(abs: String, rel: String)] = [(root.path, "")]
        while let item = stack.popLast() {
            let absDir = item.abs
            let relDir = item.rel
            let names: [String]
            do {
                names = try FileManager.default.contentsOfDirectory(atPath: absDir).sorted()
            } catch {
                throw LocalEncryptError.io("Cannot read folder “\(absDir)”: \(error.localizedDescription)")
            }
            var subdirs: [(String, String)] = []
            for name in names {
                let abs = absDir + "/" + name
                let rel = relDir.isEmpty ? name : relDir + "/" + name
                guard let st = try POSIX.lstatInfo(abs) else { continue } // vanished
                switch st.type {
                case .directory:
                    entries.append(ArchivePlanEntry(type: .directory, relativePath: rel, absolutePath: abs, mode: st.mode & 0o777, modified: st.modified, size: 0))
                    subdirs.append((abs, rel))
                case .regular:
                    entries.append(ArchivePlanEntry(type: .file, relativePath: rel, absolutePath: abs, mode: st.mode & 0o777, modified: st.modified, size: st.size))
                case .symlink:
                    entries.append(ArchivePlanEntry(type: .symlink, relativePath: rel, absolutePath: abs, mode: 0o777, modified: st.modified, size: 0))
                case .other:
                    skipped.append(rel)
                }
                if entries.count > maxEntries {
                    throw LocalEncryptError.limitExceeded("folders with more than \(maxEntries) items are not supported")
                }
            }
            // Push in reverse so directories are visited in sorted order (depth-first, parents first).
            for d in subdirs.reversed() { stack.append(d) }
        }
        return entries
    }
}

/// Writes archive entries into a sink.
struct ArchiveWriter {
    let sink: ByteSink
    let control: OperationControl?
    static let ioChunk = 1 << 20

    func write(entries: [ArchivePlanEntry]) throws {
        for e in entries {
            try control?.checkCancelled()
            var w = ByteWriter()
            let pathBytes = Array(e.relativePath.utf8)
            guard pathBytes.count <= 4096 else {
                throw LocalEncryptError.limitExceeded("path too long: \(e.relativePath)")
            }
            _ = try PathSafety.components(of: e.relativePath)
            w.write(e.type.rawValue)
            w.write(UInt16(pathBytes.count))
            w.write(contentsOf: pathBytes)
            w.write(e.mode)
            w.write(UInt64(bitPattern: Int64(e.modified.isFinite ? e.modified.rounded(.down) : 0)))
            switch e.type {
            case .directory:
                try sink.write(w.data)
            case .symlink:
                let target = Array(try POSIX.readLink(e.absolutePath).utf8)
                guard !target.isEmpty, target.count <= 4096 else {
                    throw LocalEncryptError.limitExceeded("link target too long: \(e.relativePath)")
                }
                w.write(UInt16(target.count))
                w.write(contentsOf: target)
                try sink.write(w.data)
            case .file:
                let handle = try POSIX.openForReading(e.absolutePath)
                defer { try? handle.close() }
                w.write(e.size)
                try sink.write(w.data)
                var remaining = e.size
                while remaining > 0 {
                    try control?.checkCancelled()
                    let want = Int(min(UInt64(Self.ioChunk), remaining))
                    let chunk: Data
                    do {
                        chunk = try handle.read(upToCount: want) ?? Data()
                    } catch {
                        throw LocalEncryptError.io("Cannot read “\(e.relativePath)”: \(error.localizedDescription)")
                    }
                    if chunk.isEmpty {
                        throw LocalEncryptError.io("“\(e.relativePath)” changed (got smaller) while it was being encrypted. Please try again.")
                    }
                    try sink.write(chunk)
                    remaining -= UInt64(chunk.count)
                    control?.advance(chunk.count)
                }
            case .end:
                break
            }
        }
        try sink.write(Data([ArchiveEntryType.end.rawValue]))
    }
}

/// Extracts an archive into a fresh, empty destination folder.
///
/// Safety properties:
///  * every path is validated (no absolute paths, no "..", no empty or "." components);
///  * files are created with O_EXCL | O_NOFOLLOW, so nothing pre-existing is overwritten
///    and no symlink is ever followed;
///  * every parent must be a folder this extraction created itself;
///  * symbolic links are created only after all files and folders, so an archive cannot
///    plant a link and then write through it;
///  * setuid/setgid/sticky bits are stripped.
struct ArchiveExtractor {
    let source: DecryptingSource
    /// nil = verify only (parse and authenticate everything, write nothing).
    let destination: String?
    let control: OperationControl?
    static let ioChunk = 1 << 20

    struct Result {
        var files = 0
        var directories = 0
        var symlinks = 0
        var bytes: UInt64 = 0
    }

    func extract() throws -> Result {
        var result = Result()
        var createdDirs: Set<String> = [""]
        var dirAttributes: [(path: String, mode: UInt16, mtime: Double)] = []
        var fileTimes: [(path: String, mtime: Double)] = []
        var links: [(rel: String, parent: String, target: String, mtime: Double)] = []
        var seen: Set<String> = []

        while true {
            try control?.checkCancelled()
            let typeByte = try source.readExactly(1)[0]
            guard let type = ArchiveEntryType(rawValue: typeByte) else {
                throw LocalEncryptError.archiveCorrupt("unknown entry type \(typeByte)")
            }
            if type == .end { break }
            let pathLen = Int(BigEndian.uint16(Array(try source.readExactly(2))))
            let pathData = try source.readExactly(pathLen)
            guard let rel = String(data: pathData, encoding: .utf8) else {
                throw LocalEncryptError.archiveCorrupt("path is not valid UTF-8")
            }
            let parts = try PathSafety.components(of: rel)
            let parent = parts.dropLast().joined(separator: "/")
            guard createdDirs.contains(parent) else {
                throw LocalEncryptError.unsafePath("“\(rel)” appears before its parent folder")
            }
            guard seen.insert(rel).inserted else {
                throw LocalEncryptError.archiveCorrupt("duplicate entry “\(rel)”")
            }
            let mode = BigEndian.uint16(Array(try source.readExactly(2))) & 0o777
            let mtime = Double(Int64(bitPattern: BigEndian.uint64(Array(try source.readExactly(8)))))
            let abs = (destination ?? "") + "/" + rel

            switch type {
            case .directory:
                if destination != nil {
                    try POSIX.makeDirectory(abs, mode: 0o700)
                }
                createdDirs.insert(rel)
                dirAttributes.append((abs, mode, mtime))
                result.directories += 1
            case .file:
                let size = BigEndian.uint64(Array(try source.readExactly(8)))
                guard destination != nil else {
                    var remaining = size
                    while remaining > 0 {
                        let chunk = try source.readExactly(Int(min(UInt64(Self.ioChunk), remaining)))
                        remaining -= UInt64(chunk.count)
                    }
                    result.files += 1
                    result.bytes += size
                    continue
                }
                let handle = try POSIX.createExclusive(abs, mode: 0o600)
                var remaining = size
                do {
                    while remaining > 0 {
                        let want = Int(min(UInt64(Self.ioChunk), remaining))
                        let chunk = try source.readExactly(want)
                        try handle.write(contentsOf: chunk)
                        remaining -= UInt64(chunk.count)
                    }
                    try handle.close()
                } catch {
                    try? handle.close()
                    throw error
                }
                POSIX.changeMode(abs, mode)
                fileTimes.append((abs, mtime))
                result.files += 1
                result.bytes += size
            case .symlink:
                let tLen = Int(BigEndian.uint16(Array(try source.readExactly(2))))
                guard tLen > 0 else { throw LocalEncryptError.archiveCorrupt("empty link target") }
                let tData = try source.readExactly(tLen)
                guard let target = String(data: tData, encoding: .utf8), !target.contains("\0") else {
                    throw LocalEncryptError.archiveCorrupt("invalid link target")
                }
                links.append((rel, parent, target, mtime))
            case .end:
                break
            }
        }

        // Make sure the content really ended here and the final chunk authenticated.
        try source.expectEnd()
        guard let destination else {
            result.symlinks = links.count
            return result
        }

        for link in links {
            guard createdDirs.contains(link.parent) else {
                throw LocalEncryptError.unsafePath(link.rel)
            }
            let abs = destination + "/" + link.rel
            try POSIX.makeSymlink(target: link.target, at: abs)
            POSIX.setModified(abs, link.mtime)
            result.symlinks += 1
        }
        for f in fileTimes {
            POSIX.setModified(f.path, f.mtime)
        }
        // Deepest folders first, so setting a parent's time is not disturbed by its children.
        for d in dirAttributes.reversed() {
            POSIX.changeMode(d.path, d.mode)
            POSIX.setModified(d.path, d.mtime)
        }
        return result
    }
}
