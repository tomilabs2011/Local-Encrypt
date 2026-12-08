import Crypto
import Foundation

/// What to do when the destination already exists.
public enum ConflictPolicy: String, Sendable, CaseIterable, Codable {
    /// Stop with an error.
    case fail
    /// Replace an existing *file* (folders are never merged or replaced).
    case overwrite
    /// Pick a free name such as "Report 2.pdf".
    case keepBoth
}

public struct EncryptionResult: Sendable {
    public let input: URL
    public let output: URL
    public let kind: ContentKind
    public let plaintextBytes: UInt64
    public let encryptedBytes: UInt64
    /// Files that could not be included (sockets, devices…).
    public let skipped: [String]
}

public struct DecryptionResult: Sendable {
    public let input: URL
    public let output: URL
    public let metadata: PayloadMetadata
}

/// A secret-free description of a .lenc file, readable without any key.
public struct FileInfo: Sendable {
    public let version: UInt8
    public let cipher: CipherSuite
    public let chunkSize: Int
    public let slots: [KeySlot]
    public let headerSize: Int
    public let totalSize: UInt64?

    /// Approximate plaintext size (exact for files; includes a small metadata block).
    public var approximatePayloadSize: UInt64? {
        guard let totalSize, totalSize >= UInt64(headerSize) else { return nil }
        let body = totalSize - UInt64(headerSize)
        let sealed = UInt64(chunkSize + PayloadCipher.tagSize)
        let chunks = (body + sealed - 1) / sealed
        let overhead = chunks * UInt64(PayloadCipher.tagSize)
        return body >= overhead ? body - overhead : 0
    }
}

/// The LocalEncrypt engine: encrypt and decrypt files, folders and text.
///
/// All operations are synchronous and thread-safe; run them off the main thread and
/// pass an `OperationControl` to observe progress or cancel.
public enum LocalEncryptor {
    static let ioChunk = 1 << 20

    // MARK: - Naming

    /// "Report.pdf" → "Report.pdf.lenc"; with `hideName`, a random name like "Q7M2KX9TRB4D.lenc".
    public static func encryptedName(for url: URL, hideName: Bool) -> String {
        if hideName {
            let alphabet = PasswordGenerator.recoveryAlphabet
            let random = String((0..<12).map { _ in alphabet[SecureRandom.uniform(alphabet.count)] })
            return random + "." + LocalEncryptVersion.fileExtension
        }
        return url.lastPathComponent + "." + LocalEncryptVersion.fileExtension
    }

    static func fallbackName(for encrypted: URL) -> String {
        let name = encrypted.lastPathComponent
        let ext = "." + LocalEncryptVersion.fileExtension
        if name.lowercased().hasSuffix(ext), name.count > ext.count {
            return String(name.dropLast(ext.count))
        }
        return name + ".decrypted"
    }

    // MARK: - Encrypt

    /// Encrypts a file or folder.
    ///
    /// - Parameters:
    ///   - input: a file or folder. A symlink given directly is followed.
    ///   - output: destination file. Defaults to `<input>.lenc` next to the input.
    public static func encrypt(
        _ input: URL,
        to output: URL? = nil,
        options: EncryptionOptions,
        hideName: Bool = false,
        conflict: ConflictPolicy = .fail,
        control: OperationControl? = nil
    ) throws -> EncryptionResult {
        try performEncrypt(input, to: output, options: options, hideName: hideName, conflict: conflict, verifyAfter: false, control: control)
    }

    static func performEncrypt(_ input: URL, to output: URL?, options: EncryptionOptions, hideName: Bool,
                               conflict: ConflictPolicy, verifyAfter: Bool, control: OperationControl?) throws -> EncryptionResult {
        let source = input.resolvingSymlinksInPath()
        guard let st = try POSIX.lstatInfo(source.path) else {
            throw LocalEncryptError.io("“\(input.path)” does not exist.")
        }
        var destination = output ?? input.deletingLastPathComponent().appendingPathComponent(encryptedName(for: input, hideName: hideName))
        if conflict == .keepBoth {
            destination = UniqueName.url(in: destination.deletingLastPathComponent(), preferredName: destination.lastPathComponent)
        }
        guard destination.resolvingSymlinksInPath().standardizedFileURL.path != source.standardizedFileURL.path else {
            throw LocalEncryptError.invalidParameter("The output must be different from the input.")
        }
        let outcome: InternalResult
        switch st.type {
        case .regular:
            outcome = try encryptFile(source, displayInput: input, to: destination, stat: st, options: options, overwrite: conflict == .overwrite, control: control)
        case .directory:
            outcome = try encryptDirectory(source, displayInput: input, to: destination, stat: st, options: options, overwrite: conflict == .overwrite, control: control)
        case .symlink, .other:
            throw LocalEncryptError.invalidParameter("“\(input.lastPathComponent)” is not a regular file or folder.")
        }
        if verifyAfter {
            _ = try verify(outcome.result.output, credentials: nil, fileKey: outcome.fileKey, control: nil)
        }
        return outcome.result
    }

    struct InternalResult {
        var result: EncryptionResult
        var fileKey: [UInt8]
    }

    static func encryptFile(_ source: URL, displayInput: URL, to destination: URL, stat st: POSIX.Stat,
                            options: EncryptionOptions, overwrite: Bool, control: OperationControl?) throws -> InternalResult {
        let (header, fileKey) = try KeySlots.makeHeader(options: options)
        let input = try POSIX.openForReading(source.path)
        defer { try? input.close() }
        let writer = try AtomicFileWriter(finalURL: destination, overwrite: overwrite)
        control?.setTotal(Int64(st.size))
        do {
            let fileSink = writer.sink
            let headerBytes = header.encoded()
            try fileSink.write(Data(headerBytes))
            let counting = CountingSink(fileSink)
            let enc = EncryptingSink(
                cipher: PayloadCipher(suite: header.cipher, key: FileHeader.payloadKey(fileKey: fileKey, payloadSalt: header.payloadSalt)),
                chunkSize: header.chunkSize,
                output: counting
            )
            let meta = PayloadMetadata(kind: .file, name: displayInput.lastPathComponent, size: st.size,
                                       modified: st.modified, permissions: st.mode & 0o777)
            try enc.write(try meta.encoded())
            var total: UInt64 = 0
            while true {
                try control?.checkCancelled()
                let chunk: Data
                do {
                    chunk = try input.read(upToCount: ioChunk) ?? Data()
                } catch {
                    throw LocalEncryptError.io("Cannot read “\(displayInput.lastPathComponent)”: \(error.localizedDescription)")
                }
                if chunk.isEmpty { break }
                try enc.write(chunk)
                total += UInt64(chunk.count)
                control?.advance(chunk.count)
            }
            if total != st.size {
                throw LocalEncryptError.io("“\(displayInput.lastPathComponent)” changed while it was being encrypted. Please try again.")
            }
            try enc.finish()
            try writer.commit(mode: 0o644)
            control?.finish()
            return InternalResult(
                result: EncryptionResult(input: displayInput, output: destination, kind: .file, plaintextBytes: total,
                                         encryptedBytes: UInt64(headerBytes.count) + counting.count, skipped: []),
                fileKey: fileKey
            )
        } catch {
            writer.abort()
            throw LocalEncryptError.wrap(error)
        }
    }

    static func encryptDirectory(_ source: URL, displayInput: URL, to destination: URL, stat st: POSIX.Stat,
                                 options: EncryptionOptions, overwrite: Bool, control: OperationControl?) throws -> InternalResult {
        // Refuse to write the archive inside the folder being archived.
        let srcPath = source.standardizedFileURL.path + "/"
        let dstDir = destination.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL.path + "/"
        guard !dstDir.hasPrefix(srcPath) else {
            throw LocalEncryptError.invalidParameter("The encrypted file cannot be saved inside the folder being encrypted.")
        }
        var skipped: [String] = []
        let entries = try ArchivePlanner.plan(root: source, skipped: &skipped)
        let totalBytes = entries.reduce(UInt64(0)) { $0 + $1.size }
        control?.setTotal(Int64(totalBytes))
        let (header, fileKey) = try KeySlots.makeHeader(options: options)
        let writer = try AtomicFileWriter(finalURL: destination, overwrite: overwrite)
        do {
            let fileSink = writer.sink
            let headerBytes = header.encoded()
            try fileSink.write(Data(headerBytes))
            let counting = CountingSink(fileSink)
            let enc = EncryptingSink(
                cipher: PayloadCipher(suite: header.cipher, key: FileHeader.payloadKey(fileKey: fileKey, payloadSalt: header.payloadSalt)),
                chunkSize: header.chunkSize,
                output: counting
            )
            let meta = PayloadMetadata(kind: .directory, name: displayInput.lastPathComponent, size: totalBytes,
                                       modified: st.modified, permissions: st.mode & 0o777, itemCount: UInt64(entries.count))
            try enc.write(try meta.encoded())
            try ArchiveWriter(sink: enc, control: control).write(entries: entries)
            try enc.finish()
            try writer.commit(mode: 0o644)
            control?.finish()
            return InternalResult(
                result: EncryptionResult(input: displayInput, output: destination, kind: .directory, plaintextBytes: totalBytes,
                                         encryptedBytes: UInt64(headerBytes.count) + counting.count, skipped: skipped),
                fileKey: fileKey
            )
        } catch {
            writer.abort()
            throw LocalEncryptError.wrap(error)
        }
    }

    /// Encrypts in-memory data (text messages, small blobs).
    public static func encrypt(data: Data, kind: ContentKind = .text, name: String? = nil, options: EncryptionOptions) throws -> Data {
        guard kind != .directory else {
            throw LocalEncryptError.invalidParameter("Use encrypt(_:to:) for folders.")
        }
        let (header, fileKey) = try KeySlots.makeHeader(options: options)
        let sink = DataSink()
        try sink.write(Data(header.encoded()))
        let enc = EncryptingSink(
            cipher: PayloadCipher(suite: header.cipher, key: FileHeader.payloadKey(fileKey: fileKey, payloadSalt: header.payloadSalt)),
            chunkSize: header.chunkSize,
            output: sink
        )
        try enc.write(try PayloadMetadata(kind: kind, name: name, size: UInt64(data.count)).encoded())
        try enc.write(data)
        try enc.finish()
        return sink.data
    }

    /// Encrypts a text message and returns it ASCII-armored, ready to paste anywhere.
    public static func encrypt(text: String, options: EncryptionOptions) throws -> String {
        Armor.encode(try encrypt(data: Data(text.utf8), kind: .text, options: options))
    }

    /// Encrypts everything from `source` into `sink` (used for pipes / standard input).
    public static func encrypt(stream source: ByteSource, to sink: ByteSink, name: String?, options: EncryptionOptions,
                               control: OperationControl? = nil) throws {
        let (header, fileKey) = try KeySlots.makeHeader(options: options)
        try sink.write(Data(header.encoded()))
        let enc = EncryptingSink(
            cipher: PayloadCipher(suite: header.cipher, key: FileHeader.payloadKey(fileKey: fileKey, payloadSalt: header.payloadSalt)),
            chunkSize: header.chunkSize,
            output: sink
        )
        try enc.write(try PayloadMetadata(kind: .file, name: name).encoded())
        while true {
            try control?.checkCancelled()
            let chunk = try source.read(upTo: ioChunk)
            if chunk.isEmpty { break }
            try enc.write(chunk)
            control?.advance(chunk.count)
        }
        try enc.finish()
    }

    // MARK: - Decrypt

    static func openPayload(source: ByteSource, credentials: DecryptionCredentials?, fileKey knownKey: [UInt8]? = nil,
                            control: OperationControl?) throws -> (header: FileHeader, payload: DecryptingSource, metadata: PayloadMetadata) {
        let header = try FileHeader.read(from: source)
        let fileKey: [UInt8]
        if let knownKey {
            guard header.verifyMAC(fileKey: knownKey) else {
                throw LocalEncryptError.corruptHeader("header authentication failed")
            }
            fileKey = knownKey
        } else {
            fileKey = try KeySlots.unlock(header: header, credentials: credentials ?? DecryptionCredentials())
        }
        let payload = DecryptingSource(
            cipher: PayloadCipher(suite: header.cipher, key: FileHeader.payloadKey(fileKey: fileKey, payloadSalt: header.payloadSalt)),
            chunkSize: header.chunkSize,
            input: source,
            control: control
        )
        let metadata = try PayloadMetadata.read(from: payload)
        return (header, payload, metadata)
    }

    /// Reads the plaintext of a single-file payload into `sink`, checking the recorded size.
    static func drainFile(_ payload: DecryptingSource, metadata: PayloadMetadata, into sink: ByteSink, control: OperationControl?) throws {
        var total: UInt64 = 0
        while true {
            try control?.checkCancelled()
            let chunk = try payload.read(upTo: ioChunk)
            if chunk.isEmpty { break }
            try sink.write(chunk)
            total += UInt64(chunk.count)
        }
        try payload.expectEnd()
        if let size = metadata.size, size != total {
            throw LocalEncryptError.integrityCheckFailed
        }
    }

    /// Decrypts a .lenc file (binary or armored) into `directory`.
    ///
    /// The original name stored inside the encrypted file is used unless `outputName` is given.
    /// Output appears atomically: on any error (wrong key, tampering, truncation, cancel)
    /// nothing is left behind.
    public static func decrypt(
        _ input: URL,
        into directory: URL? = nil,
        outputName: String? = nil,
        credentials: DecryptionCredentials,
        conflict: ConflictPolicy = .fail,
        control: OperationControl? = nil
    ) throws -> DecryptionResult {
        let source = try openSource(input)
        if let size = (try? FileManager.default.attributesOfItem(atPath: input.path)[.size] as? NSNumber)?.int64Value {
            control?.setTotal(size)
        }

        let (_, payload, metadata) = try openPayload(source: source, credentials: credentials, control: control)
        let outDir = directory ?? input.deletingLastPathComponent()
        var name = outputName.flatMap(PathSafety.sanitizedFileName) ?? metadata.safeName ?? fallbackName(for: input)
        if metadata.kind == .text, outputName == nil, metadata.name == nil {
            name = fallbackName(for: input) + ".txt"
        }
        var destination = outDir.appendingPathComponent(name)
        if conflict == .keepBoth {
            destination = UniqueName.url(in: outDir, preferredName: name)
        }
        if destination.resolvingSymlinksInPath().standardizedFileURL.path == input.resolvingSymlinksInPath().standardizedFileURL.path {
            throw LocalEncryptError.outputExists(destination.path)
        }

        switch metadata.kind {
        case .file, .text:
            let writer = try AtomicFileWriter(finalURL: destination, overwrite: conflict == .overwrite)
            do {
                try drainFile(payload, metadata: metadata, into: writer.sink, control: control)
                try writer.commit(mode: metadata.permissions.map { $0 & 0o777 } ?? 0o600, modified: metadata.modified)
            } catch {
                writer.abort()
                throw LocalEncryptError.wrap(error)
            }
        case .directory:
            let writer = try AtomicDirectoryWriter(finalURL: destination)
            do {
                _ = try ArchiveExtractor(source: payload, destination: writer.tempPath, control: control).extract()
                try writer.commit(mode: metadata.permissions.map { $0 & 0o777 } ?? 0o755, modified: metadata.modified)
            } catch {
                writer.abort()
                throw LocalEncryptError.wrap(error)
            }
        }
        control?.finish()
        return DecryptionResult(input: input, output: destination, metadata: metadata)
    }

    /// Decrypts a single-file or text payload from `source` into `sink` (for pipes / standard output).
    /// Plaintext is written as soon as each chunk is authenticated; if a later chunk fails the call
    /// throws, so callers must treat the output as invalid on error.
    @discardableResult
    public static func decrypt(stream source: ByteSource, to sink: ByteSink, credentials: DecryptionCredentials,
                               control: OperationControl? = nil) throws -> PayloadMetadata {
        let (_, payload, metadata) = try openPayload(source: source, credentials: credentials, control: control)
        guard metadata.kind != .directory else {
            throw LocalEncryptError.invalidParameter("This file contains a folder; decrypt it to a destination folder instead of standard output.")
        }
        try drainFile(payload, metadata: metadata, into: sink, control: control)
        return metadata
    }

    /// Decrypts in-memory data (binary or armored). Folders are rejected.
    public static func decrypt(data: Data, credentials: DecryptionCredentials, limit: Int = Armor.maximumSize) throws -> (data: Data, metadata: PayloadMetadata) {
        let raw: Data
        if Armor.looksArmored(data) {
            guard let text = String(data: data, encoding: .utf8) else { throw LocalEncryptError.notEncryptedFile }
            raw = try Armor.decode(text)
        } else {
            raw = data
        }
        let sink = DataSink(limit: limit)
        let meta = try decrypt(stream: DataSource(raw), to: sink, credentials: credentials)
        return (sink.data, meta)
    }

    /// Decrypts an armored or binary text message.
    public static func decrypt(text: String, credentials: DecryptionCredentials) throws -> String {
        let result = try decrypt(data: Data(text.utf8), credentials: credentials)
        guard let s = String(data: result.data, encoding: .utf8) else {
            throw LocalEncryptError.invalidParameter("The decrypted message is not text. Decrypt it as a file instead.")
        }
        return s
    }

    // MARK: - Verify & inspect

    /// Fully decrypts and authenticates a file without writing anything. Returns its metadata.
    @discardableResult
    public static func verify(_ input: URL, credentials: DecryptionCredentials, control: OperationControl? = nil) throws -> PayloadMetadata {
        try verify(input, credentials: credentials, fileKey: nil, control: control)
    }

    static func verify(_ input: URL, credentials: DecryptionCredentials?, fileKey: [UInt8]?, control: OperationControl?) throws -> PayloadMetadata {
        let source = try openSource(input)
        if let size = (try? FileManager.default.attributesOfItem(atPath: input.path)[.size] as? NSNumber)?.int64Value {
            control?.setTotal(size)
        }
        let (_, payload, metadata) = try openPayload(source: source, credentials: credentials, fileKey: fileKey, control: control)
        switch metadata.kind {
        case .file, .text:
            try drainFile(payload, metadata: metadata, into: NullSink(), control: control)
        case .directory:
            _ = try ArchiveExtractor(source: payload, destination: nil, control: control).extract()
        }
        control?.finish()
        return metadata
    }

    /// Reads the public header of a file (no key needed).
    public static func inspect(_ input: URL) throws -> FileInfo {
        let source = try openSource(input)
        let header = try FileHeader.read(from: source)
        let size = (try? FileManager.default.attributesOfItem(atPath: input.path)[.size] as? NSNumber)?.uint64Value
        return FileInfo(version: header.version, cipher: header.cipher, chunkSize: header.chunkSize,
                        slots: header.slots, headerSize: header.encodedSize, totalSize: size)
    }

    /// Reads the public header from a source (no key needed).
    public static func inspect(source: ByteSource) throws -> FileInfo {
        let header = try FileHeader.read(from: source)
        return FileInfo(version: header.version, cipher: header.cipher, chunkSize: header.chunkSize,
                        slots: header.slots, headerSize: header.encodedSize, totalSize: nil)
    }

    /// True if the file starts with the LocalEncrypt signature (binary or armored).
    public static func isEncryptedFile(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let head = try? handle.read(upToCount: 64) else { return false }
        return Array(head.prefix(4)) == FileHeader.magic || Armor.looksArmored(head)
    }

    /// Opens an encrypted file for reading, transparently decoding ASCII armor.
    public static func openSource(_ input: URL) throws -> ByteSource {
        let handle = try POSIX.openForReading(input.resolvingSymlinksInPath().path)
        let source = FileHandleSource(handle)
        let peek = try source.readFully(64)
        if Armor.looksArmored(peek) {
            var all = peek
            all.append(try source.readFully(Armor.maximumSize * 2))
            try? handle.close()
            guard let text = String(data: all, encoding: .utf8) else { throw LocalEncryptError.notEncryptedFile }
            return DataSource(try Armor.decode(text))
        }
        return PrefixedSource(prefix: peek, rest: source, owning: handle)
    }

    /// Checks that `credentials` unlock the header read from `source` (cheap except for password slots).
    public static func unlockHeader(source: ByteSource, credentials: DecryptionCredentials) throws -> FileInfo {
        let header = try FileHeader.read(from: source)
        _ = try KeySlots.unlock(header: header, credentials: credentials)
        return FileInfo(version: header.version, cipher: header.cipher, chunkSize: header.chunkSize,
                        slots: header.slots, headerSize: header.encodedSize, totalSize: nil)
    }

    // MARK: - Encrypt-then-verify (used before deleting originals)

    /// Encrypts `input`, then re-reads and authenticates the whole output before returning.
    /// Only after this succeeds is it safe to delete the original.
    public static func encryptAndVerify(
        _ input: URL,
        to output: URL? = nil,
        options: EncryptionOptions,
        hideName: Bool = false,
        conflict: ConflictPolicy = .fail,
        control: OperationControl? = nil
    ) throws -> EncryptionResult {
        try performEncrypt(input, to: output, options: options, hideName: hideName, conflict: conflict, verifyAfter: true, control: control)
    }

    // MARK: - Rekey

    /// Changes how a file can be unlocked — add or remove passwords, key files and
    /// recipients — without re-encrypting its contents. The file is rewritten atomically.
    ///
    /// - Parameters:
    ///   - credentials: something that currently unlocks the file.
    ///   - add: new slots to add.
    ///   - removeSlots: indices (as listed by `inspect`) of slots to remove.
    ///   - replaceAll: remove every existing slot (e.g. "change password").
    /// - Note: anyone who already knew the file key (e.g. had an old password and opened the
    ///   file) could still decrypt it with that knowledge. For real revocation, decrypt and re-encrypt.
    public static func rekey(
        _ input: URL,
        credentials: DecryptionCredentials,
        add: EncryptionOptions,
        removeSlots: Set<Int> = [],
        replaceAll: Bool = false,
        output: URL? = nil
    ) throws {
        let handle = try POSIX.openForReading(input.resolvingSymlinksInPath().path)
        defer { try? handle.close() }
        let source = FileHandleSource(handle)
        let header = try FileHeader.read(from: source)
        let fileKey = try KeySlots.unlock(header: header, credentials: credentials)

        for i in removeSlots where i < 0 || i >= header.slots.count {
            throw LocalEncryptError.invalidParameter("There is no key slot #\(i + 1) in this file.")
        }
        var slots: [KeySlot] = replaceAll ? [] : header.slots.enumerated().filter { !removeSlots.contains($0.offset) }.map(\.element)
        if add.enforcePasswordPolicy {
            for p in add.passwords { try PasswordPolicy.check(p.password) }
        }
        if let custom = add.customScrypt { try custom.validate() }
        slots.append(contentsOf: try KeySlots.makeSlots(fileKey: fileKey, options: add))
        guard slots.contains(where: { $0.kind != nil }) else {
            throw LocalEncryptError.invalidParameter("At least one way to unlock the file must remain.")
        }
        guard slots.count <= FileHeader.maxSlots else {
            throw LocalEncryptError.invalidParameter("A file can have at most \(FileHeader.maxSlots) key slots.")
        }

        var newHeader = header
        newHeader.slots = slots
        newHeader.seal(fileKey: fileKey)

        let target = output ?? input
        let st = try POSIX.lstatInfo(input.resolvingSymlinksInPath().path)
        let writer = try AtomicFileWriter(finalURL: target, overwrite: output == nil)
        do {
            let sink = writer.sink
            try sink.write(Data(newHeader.encoded()))
            // The payload is unchanged: copy it verbatim.
            while true {
                let chunk = try source.read(upTo: ioChunk)
                if chunk.isEmpty { break }
                try sink.write(chunk)
            }
            try writer.commit(mode: st?.mode ?? 0o644)
        } catch {
            writer.abort()
            throw LocalEncryptError.wrap(error)
        }
        // Double-check the rewritten file opens and authenticates with its file key.
        _ = try verify(target, credentials: nil, fileKey: fileKey, control: nil)
    }
}

/// Counts bytes passing through to another sink.
final class CountingSink: ByteSink {
    private let inner: ByteSink
    private(set) var count: UInt64 = 0

    init(_ inner: ByteSink) {
        self.inner = inner
    }

    func write(_ data: Data) throws {
        try inner.write(data)
        count += UInt64(data.count)
    }
}

/// A source that first returns `prefix`, then continues with `rest`.
final class PrefixedSource: ByteSource {
    private var prefix: Data
    private let rest: ByteSource
    private let owning: FileHandle?

    init(prefix: Data, rest: ByteSource, owning: FileHandle? = nil) {
        self.prefix = prefix
        self.rest = rest
        self.owning = owning
    }

    func read(upTo count: Int) throws -> Data {
        if !prefix.isEmpty {
            let n = min(count, prefix.count)
            let out = Data(prefix.prefix(n))
            prefix = Data(prefix.dropFirst(n))
            return out
        }
        return try rest.read(upTo: count)
    }

    deinit {
        try? owning?.close()
    }
}
