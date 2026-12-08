import Foundation

/// A pull-based source of bytes.
public protocol ByteSource: AnyObject {
    /// Returns up to `count` bytes. Returns an empty `Data` only at end of input.
    func read(upTo count: Int) throws -> Data
}

extension ByteSource {
    /// Reads until `count` bytes have been gathered or the input ends.
    /// The result is shorter than `count` only at end of input.
    public func readFully(_ count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var out = Data()
        out.reserveCapacity(count)
        while out.count < count {
            let chunk = try read(upTo: count - out.count)
            if chunk.isEmpty { break }
            out.append(chunk)
        }
        return out
    }
}

/// A push-based destination for bytes.
public protocol ByteSink: AnyObject {
    func write(_ data: Data) throws
}

/// Reads from a `FileHandle` (file, pipe or standard input).
public final class FileHandleSource: ByteSource {
    private let handle: FileHandle

    public init(_ handle: FileHandle) {
        self.handle = handle
    }

    public func read(upTo count: Int) throws -> Data {
        do {
            return try handle.read(upToCount: count) ?? Data()
        } catch {
            throw LocalEncryptError.io("Read failed: \(error.localizedDescription)")
        }
    }
}

/// Reads from memory.
public final class DataSource: ByteSource {
    private let data: Data
    private var offset: Int

    public init(_ data: Data) {
        self.data = data
        self.offset = data.startIndex
    }

    public func read(upTo count: Int) throws -> Data {
        guard offset < data.endIndex, count > 0 else { return Data() }
        let end = min(data.endIndex, offset + count)
        let chunk = Data(data[offset..<end])
        offset = end
        return chunk
    }
}

/// Writes to a `FileHandle`.
public final class FileHandleSink: ByteSink {
    private let handle: FileHandle

    public init(_ handle: FileHandle) {
        self.handle = handle
    }

    public func write(_ data: Data) throws {
        guard !data.isEmpty else { return }
        do {
            try handle.write(contentsOf: data)
        } catch {
            throw LocalEncryptError.io("Write failed: \(error.localizedDescription)")
        }
    }
}

/// Collects everything written into memory, with an optional size limit.
public final class DataSink: ByteSink {
    public private(set) var data = Data()
    private let limit: Int

    public init(limit: Int = Int.max) {
        self.limit = limit
    }

    public func write(_ d: Data) throws {
        guard data.count + d.count <= limit else {
            throw LocalEncryptError.limitExceeded("data is larger than \(limit / (1 << 20)) MiB")
        }
        data.append(d)
    }
}

/// Discards everything (used for verification).
public final class NullSink: ByteSink {
    public init() {}
    public func write(_ data: Data) throws {}
}

/// Thread-safe progress and cancellation for long operations.
public final class OperationControl: @unchecked Sendable {
    private let lock = NSLock()
    private var _cancelled = false
    private var _completed: Int64 = 0
    private var _total: Int64 = 0
    private var lastReport = Date.distantPast

    /// Called (on the worker thread, throttled to ~10 Hz) with (bytes done, bytes total).
    public var onProgress: (@Sendable (Int64, Int64) -> Void)?

    public init(onProgress: (@Sendable (Int64, Int64) -> Void)? = nil) {
        self.onProgress = onProgress
    }

    public func cancel() {
        lock.lock()
        _cancelled = true
        lock.unlock()
    }

    public var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _cancelled
    }

    public var completed: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return _completed
    }

    public var total: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return _total
    }

    public func setTotal(_ total: Int64) {
        lock.lock()
        _total = total
        lock.unlock()
    }

    func checkCancelled() throws {
        if isCancelled { throw LocalEncryptError.cancelled }
    }

    func advance(_ bytes: Int, force: Bool = false) {
        lock.lock()
        _completed += Int64(bytes)
        let now = Date()
        let shouldReport = force || now.timeIntervalSince(lastReport) >= 0.1
        if shouldReport { lastReport = now }
        let c = _completed
        let t = _total
        lock.unlock()
        if shouldReport { onProgress?(c, t) }
    }

    func finish() {
        lock.lock()
        let t = _total
        _completed = max(_completed, t)
        let c = _completed
        lock.unlock()
        onProgress?(c, t)
    }
}
