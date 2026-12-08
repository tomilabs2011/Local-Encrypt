import Crypto
import Foundation

/// Encrypts a plaintext stream into fixed-size authenticated chunks.
///
/// All chunks except the last carry exactly `chunkSize` plaintext bytes. The last chunk
/// carries 1…`chunkSize` bytes and is sealed with the "final" nonce flag. Because the
/// plaintext always begins with a metadata block, it is never empty.
final class EncryptingSink: ByteSink {
    private let cipher: PayloadCipher
    private let chunkSize: Int
    private let output: ByteSink
    private var buffer = Data()
    private var counter: UInt64 = 0
    private var finished = false

    init(cipher: PayloadCipher, chunkSize: Int, output: ByteSink) {
        self.cipher = cipher
        self.chunkSize = chunkSize
        self.output = output
        buffer.reserveCapacity(chunkSize * 2)
    }

    func write(_ data: Data) throws {
        precondition(!finished, "write after finish")
        buffer.append(data)
        // Keep at least one byte buffered: we can only tell which chunk is final at the end.
        while buffer.count > chunkSize {
            let chunk = Data(buffer.prefix(chunkSize))
            buffer = Data(buffer.dropFirst(chunkSize))
            try output.write(try cipher.seal(chunk, counter: counter, isFinal: false))
            counter += 1
        }
    }

    func finish() throws {
        precondition(!finished, "finish called twice")
        finished = true
        guard !buffer.isEmpty else {
            throw LocalEncryptError.invalidParameter("internal error: empty final chunk")
        }
        try output.write(try cipher.seal(buffer, counter: counter, isFinal: true))
        buffer.zeroize()
        buffer = Data()
    }
}

/// Decrypts and authenticates a chunked payload, exposing the plaintext as a `ByteSource`.
///
/// Plaintext is only ever returned after its chunk has been authenticated. The stream
/// reports end-of-input only after the *final* chunk has been authenticated, so a
/// truncated or extended file always produces an error rather than a silent short read.
final class DecryptingSource: ByteSource {
    private let cipher: PayloadCipher
    private let chunkSize: Int
    private let input: ByteSource
    private let control: OperationControl?
    private var pending = Data()
    private var lookahead: Data?
    private var counter: UInt64 = 0
    private var finished = false

    init(cipher: PayloadCipher, chunkSize: Int, input: ByteSource, control: OperationControl?) {
        self.cipher = cipher
        self.chunkSize = chunkSize
        self.input = input
        self.control = control
    }

    private func nextChunk() throws -> Data? {
        if finished { return nil }
        try control?.checkCancelled()
        let sealedSize = chunkSize + PayloadCipher.tagSize
        let current: Data
        if let la = lookahead {
            current = la
            lookahead = nil
        } else {
            current = try input.readFully(sealedSize)
        }
        let isFinal: Bool
        if current.count == sealedSize {
            let next = try input.readFully(sealedSize)
            if next.isEmpty {
                isFinal = true
            } else {
                lookahead = next
                isFinal = false
            }
        } else {
            // A short read means this is the end of the input, so it must be the final chunk.
            // It must contain at least one plaintext byte.
            guard current.count > PayloadCipher.tagSize else {
                throw current.isEmpty && counter > 0 ? LocalEncryptError.integrityCheckFailed : LocalEncryptError.truncated
            }
            isFinal = true
        }
        let plaintext = try cipher.open(current, counter: counter, isFinal: isFinal)
        control?.advance(current.count)
        counter += 1
        if isFinal { finished = true }
        return plaintext
    }

    func read(upTo count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        while pending.isEmpty {
            guard let chunk = try nextChunk() else { return Data() }
            pending = chunk
        }
        if pending.count <= count {
            let out = pending
            pending = Data()
            return out
        }
        let out = Data(pending.prefix(count))
        pending = Data(pending.dropFirst(count))
        return out
    }

    /// Reads exactly `count` bytes or throws `truncated`/`archiveCorrupt`.
    func readExactly(_ count: Int) throws -> Data {
        let d = try readFully(count)
        guard d.count == count else { throw LocalEncryptError.archiveCorrupt("unexpected end of data") }
        return d
    }

    /// Confirms that the plaintext has been fully consumed and the final chunk authenticated.
    func expectEnd() throws {
        let extra = try read(upTo: 1)
        guard extra.isEmpty else {
            throw LocalEncryptError.archiveCorrupt("unexpected data after the end of the content")
        }
        guard finished else { throw LocalEncryptError.truncated }
    }
}
