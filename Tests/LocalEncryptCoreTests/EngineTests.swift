import Foundation
import XCTest
@testable import LocalEncryptCore

final class EngineTests: XCTestCase {
    let password = "correct horse battery staple"

    // MARK: Files

    func testFileRoundTripAcrossChunkBoundaries() throws {
        let t = try TempDir()
        let chunk = 1 << 12
        // The plaintext stream starts with a metadata block, so also cover sizes around
        // boundaries shifted by it.
        let sizes = [0, 1, 100, chunk - 1, chunk, chunk + 1, 2 * chunk, 3 * chunk + 17, 50_000]
        for suite in CipherSuite.allCases {
            for size in sizes {
                let data = randomData(size)
                let input = try t.file("in-\(suite.rawValue)-\(size).bin", data)
                let result = try LocalEncryptor.encrypt(input, options: fastOptions(cipher: suite))
                XCTAssertEqual(result.output.lastPathComponent, input.lastPathComponent + ".lenc")
                XCTAssertEqual(result.kind, .file)
                let outDir = t.path("out-\(suite.rawValue)-\(size)")
                try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
                let dec = try LocalEncryptor.decrypt(result.output, into: outDir, credentials: DecryptionCredentials(passwords: [password]))
                XCTAssertEqual(dec.output.lastPathComponent, input.lastPathComponent)
                XCTAssertEqual(try Data(contentsOf: dec.output), data, "size \(size) \(suite)")
                XCTAssertEqual(dec.metadata.size, UInt64(size))
            }
        }
    }

    func testMetadataRestoresNameModeAndDate() throws {
        let t = try TempDir()
        let input = try t.file("Quarterly Report.txt", Data("numbers".utf8))
        let date = Date(timeIntervalSince1970: 1_600_000_000)
        try FileManager.default.setAttributes([.modificationDate: date, .posixPermissions: 0o640], ofItemAtPath: input.path)
        let enc = try LocalEncryptor.encrypt(input, options: fastOptions(), hideName: true)
        XCTAssertFalse(enc.output.lastPathComponent.contains("Quarterly"))
        XCTAssertTrue(enc.output.lastPathComponent.hasSuffix(".lenc"))
        try FileManager.default.removeItem(at: input)
        let dec = try LocalEncryptor.decrypt(enc.output, credentials: DecryptionCredentials(passwords: [password]))
        XCTAssertEqual(dec.output.lastPathComponent, "Quarterly Report.txt")
        let attrs = try FileManager.default.attributesOfItem(atPath: dec.output.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o640)
        XCTAssertEqual((attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0, date.timeIntervalSince1970, accuracy: 1)
    }

    func testNoOverwriteByDefaultAndKeepBoth() throws {
        let t = try TempDir()
        let input = try t.file("a.txt", Data("one".utf8))
        let enc = try LocalEncryptor.encrypt(input, options: fastOptions())
        XCTAssertThrowsLE(try LocalEncryptor.encrypt(input, options: fastOptions())) { if case .outputExists = $0 { return true }; return false }
        let second = try LocalEncryptor.encrypt(input, options: fastOptions(), conflict: .keepBoth)
        XCTAssertEqual(second.output.lastPathComponent, "a.txt 2.lenc")
        // Decrypting next to the still-existing original must not clobber it.
        XCTAssertThrowsLE(try LocalEncryptor.decrypt(enc.output, credentials: DecryptionCredentials(passwords: [password]))) {
            if case .outputExists = $0 { return true }; return false
        }
        let kb = try LocalEncryptor.decrypt(enc.output, credentials: DecryptionCredentials(passwords: [password]), conflict: .keepBoth)
        XCTAssertEqual(kb.output.lastPathComponent, "a 2.txt")
        try Data("changed".utf8).write(to: input)
        _ = try LocalEncryptor.decrypt(enc.output, credentials: DecryptionCredentials(passwords: [password]), conflict: .overwrite)
        XCTAssertEqual(try String(contentsOf: input, encoding: .utf8), "one")
    }

    func testEncryptRefusesOutputEqualToInput() throws {
        let t = try TempDir()
        let input = try t.file("x.bin", randomData(10))
        XCTAssertThrowsError(try LocalEncryptor.encrypt(input, to: input, options: fastOptions(), conflict: .overwrite))
        XCTAssertEqual(try Data(contentsOf: input).count, 10)
    }

    // MARK: Credentials

    func testWrongPasswordLeavesNothingBehind() throws {
        let t = try TempDir()
        let input = try t.file("secret.txt", randomData(10_000))
        let enc = try LocalEncryptor.encrypt(input, options: fastOptions())
        try FileManager.default.removeItem(at: input)
        let before = t.listing()
        XCTAssertThrowsLE(try LocalEncryptor.decrypt(enc.output, credentials: DecryptionCredentials(passwords: ["nope nope nope"]))) { $0 == .wrongCredentials }
        XCTAssertEqual(t.listing(), before)
    }

    func testNoUsableSlotExplainsWhatIsNeeded() throws {
        let t = try TempDir()
        let input = try t.file("s.txt", randomData(10))
        let enc = try LocalEncryptor.encrypt(input, options: fastOptions(passwords: [], recipients: [Identity().recipient]))
        XCTAssertThrowsLE(try LocalEncryptor.verify(enc.output, credentials: DecryptionCredentials(passwords: ["x"]))) {
            if case .noUsableKeySlot(let msg) = $0 { return msg.contains("secret key") }
            return false
        }
    }

    func testMultipleSlotsEachUnlock() throws {
        let t = try TempDir()
        let alice = Identity(), bob = Identity()
        let kf = try KeyFile(contents: KeyFile.generate())
        var opts = fastOptions(passwords: [password, "second password here"], recipients: [alice.recipient, bob.recipient], keyFiles: [kf])
        let kf2 = try KeyFile(contents: KeyFile.generate())
        opts.passwords.append(PasswordCredential("needs a key file too", keyFile: kf2))
        let input = try t.file("m.txt", Data("multi".utf8))
        let enc = try LocalEncryptor.encrypt(input, options: opts)
        XCTAssertEqual(try LocalEncryptor.inspect(enc.output).slots.count, 6)

        let ok: [DecryptionCredentials] = [
            DecryptionCredentials(passwords: [password]),
            DecryptionCredentials(passwords: ["second password here"]),
            DecryptionCredentials(identities: [alice]),
            DecryptionCredentials(identities: [bob]),
            DecryptionCredentials(keyFiles: [kf]),
            DecryptionCredentials(passwords: ["needs a key file too"], keyFiles: [kf2]),
        ]
        for c in ok {
            XCTAssertEqual(try LocalEncryptor.verify(enc.output, credentials: c).name, "m.txt")
        }
        XCTAssertThrowsError(try LocalEncryptor.verify(enc.output, credentials: DecryptionCredentials(identities: [Identity()])))
        // The two-factor slot needs both parts; the password alone is wrong for every slot.
        XCTAssertThrowsLE(try LocalEncryptor.verify(enc.output, credentials: DecryptionCredentials(passwords: ["needs a key file too"]))) { $0 == .wrongCredentials }
        XCTAssertThrowsError(try LocalEncryptor.verify(enc.output, credentials: DecryptionCredentials(keyFiles: [kf2])))
    }

    func testPasswordPolicyEnforced() throws {
        let t = try TempDir()
        let input = try t.file("p.txt", Data("x".utf8))
        XCTAssertThrowsLE(try LocalEncryptor.encrypt(input, options: fastOptions(passwords: ["short"]))) {
            if case .weakPassword = $0 { return true }; return false
        }
        XCTAssertThrowsLE(try LocalEncryptor.encrypt(input, options: fastOptions(passwords: ["password"]))) {
            if case .weakPassword = $0 { return true }; return false
        }
        var weakOK = fastOptions(passwords: ["short"])
        weakOK.enforcePasswordPolicy = false
        XCTAssertNoThrow(try LocalEncryptor.encrypt(input, options: weakOK))
        XCTAssertThrowsError(try LocalEncryptor.encrypt(input, to: t.path("none.lenc"), options: fastOptions(passwords: [])))
    }

    // MARK: Tampering

    func encryptedSample(_ t: TempDir, size: Int = 3 * 4096 + 100) throws -> (url: URL, data: Data) {
        let input = try t.file("sample.bin", randomData(size))
        let enc = try LocalEncryptor.encrypt(input, options: fastOptions())
        try FileManager.default.removeItem(at: input)
        return (enc.output, try Data(contentsOf: enc.output))
    }

    func assertRejected(_ bytes: Data, _ t: TempDir, file: StaticString = #filePath, line: UInt = #line) throws {
        let url = t.path("tampered-\(UUID().uuidString).lenc")
        try bytes.write(to: url)
        let outDir = t.path("out-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
        XCTAssertThrowsError(try LocalEncryptor.decrypt(url, into: outDir, credentials: DecryptionCredentials(passwords: [password])),
                             file: file, line: line)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: outDir.path), [], "no output may be left behind", file: file, line: line)
    }

    func testEveryHeaderByteIsAuthenticated() throws {
        let t = try TempDir()
        let (url, data) = try encryptedSample(t)
        let headerSize = try LocalEncryptor.inspect(url).headerSize
        // Flip one bit in each header byte (skipping nothing): every variant must be rejected.
        for i in 0..<headerSize {
            var copy = data
            copy[i] ^= 0x01
            try assertRejected(copy, t)
        }
    }

    func testPayloadTamperingIsDetected() throws {
        let t = try TempDir()
        let (url, data) = try encryptedSample(t)
        let h = try LocalEncryptor.inspect(url).headerSize
        let sealed = 4096 + 16
        for offset in [h, h + 1, h + sealed - 1, h + sealed, data.count - 17, data.count - 1] {
            var copy = data
            copy[offset] ^= 0x80
            try assertRejected(copy, t)
        }
    }

    func testTruncationAndExtensionAreDetected() throws {
        let t = try TempDir()
        let (url, data) = try encryptedSample(t)
        let h = try LocalEncryptor.inspect(url).headerSize
        let sealed = 4096 + 16
        try assertRejected(data.prefix(data.count - 1), t)              // last byte missing
        try assertRejected(data.prefix(h + sealed), t)                  // cut exactly at a chunk boundary
        try assertRejected(data.prefix(h + 2 * sealed), t)
        try assertRejected(data.prefix(h), t)                           // header only
        try assertRejected(data.prefix(10), t)                          // partial header
        try assertRejected(data + Data([0]), t)                         // one extra byte
        try assertRejected(data + data.suffix(sealed), t)               // duplicated final chunk
    }

    func testChunkReorderingIsDetected() throws {
        let t = try TempDir()
        let (url, data) = try encryptedSample(t)
        let h = try LocalEncryptor.inspect(url).headerSize
        let sealed = 4096 + 16
        let c0 = data[(h)..<(h + sealed)]
        let c1 = data[(h + sealed)..<(h + 2 * sealed)]
        var swapped = Data(data.prefix(h))
        swapped.append(c1)
        swapped.append(c0)
        swapped.append(data.suffix(from: h + 2 * sealed))
        try assertRejected(swapped, t)
    }

    func testNotEncryptedAndFutureVersion() throws {
        let t = try TempDir()
        let plain = try t.file("plain.txt", Data("hello world, not encrypted".utf8))
        XCTAssertThrowsLE(try LocalEncryptor.inspect(plain)) { $0 == .notEncryptedFile }
        XCTAssertFalse(LocalEncryptor.isEncryptedFile(plain))
        let (url, data) = try encryptedSample(t)
        XCTAssertTrue(LocalEncryptor.isEncryptedFile(url))
        var future = data
        future[4] = 9
        let fu = try t.file("future.lenc", future)
        XCTAssertThrowsLE(try LocalEncryptor.inspect(fu)) { $0 == .unsupportedVersion(9) }
    }

    func testMaliciousScryptCostIsRefusedBeforeDerivation() throws {
        // Build a header whose password slot claims a 2^30 cost; unlocking must fail fast.
        var opts = fastOptions()
        opts.customScrypt = testScrypt
        var (header, _) = try KeySlots.makeHeader(options: opts)
        if case .password(let f, _, let salt, let wrapped) = header.slots[0] {
            header.slots[0] = .password(flags: f, parameters: ScryptParameters(logN: 30, r: 8, p: 1), salt: salt, wrappedKey: wrapped)
        }
        let start = Date()
        XCTAssertThrowsError(try KeySlots.unlock(header: header, credentials: DecryptionCredentials(passwords: [password])))
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
    }

    // MARK: Folders

    func testFolderRoundTrip() throws {
        let t = try TempDir()
        let root = t.path("Project")
        _ = try t.file("Project/readme.md", Data("# hi".utf8))
        _ = try t.file("Project/src/main.swift", randomData(9000))
        _ = try t.file("Project/src/deep/er/x.bin", randomData(1))
        _ = try t.file("Project/empty.txt", Data())
        _ = try t.file("Project/Ünïcödé 名前.txt", Data("unicode".utf8))
        try FileManager.default.createDirectory(at: root.appendingPathComponent("empty-dir"), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: root.appendingPathComponent("link-to-readme").path, withDestinationPath: "readme.md")
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.appendingPathComponent("src/main.swift").path)

        let enc = try LocalEncryptor.encrypt(root, options: fastOptions())
        XCTAssertEqual(enc.kind, .directory)
        XCTAssertEqual(enc.output.lastPathComponent, "Project.lenc")

        let out = t.path("restore")
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let dec = try LocalEncryptor.decrypt(enc.output, into: out, credentials: DecryptionCredentials(passwords: [password]))
        XCTAssertEqual(dec.metadata.kind, .directory)
        XCTAssertEqual(dec.output.lastPathComponent, "Project")

        let fm = FileManager.default
        for rel in ["readme.md", "src/main.swift", "src/deep/er/x.bin", "empty.txt", "Ünïcödé 名前.txt"] {
            XCTAssertEqual(try Data(contentsOf: dec.output.appendingPathComponent(rel)), try Data(contentsOf: root.appendingPathComponent(rel)), rel)
        }
        var isDir: ObjCBool = false
        XCTAssertTrue(fm.fileExists(atPath: dec.output.appendingPathComponent("empty-dir").path, isDirectory: &isDir) && isDir.boolValue)
        XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: dec.output.appendingPathComponent("link-to-readme").path), "readme.md")
        let mode = try fm.attributesOfItem(atPath: dec.output.appendingPathComponent("src/main.swift").path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o700)
        // No temporary folders remain.
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: out.path), ["Project"])
    }

    func testFolderIntoItselfIsRefused() throws {
        let t = try TempDir()
        let root = t.path("Box")
        _ = try t.file("Box/a.txt", Data("a".utf8))
        XCTAssertThrowsError(try LocalEncryptor.encrypt(root, to: root.appendingPathComponent("Box.lenc"), options: fastOptions()))
    }

    func testFolderDecryptNeverMergesIntoExisting() throws {
        let t = try TempDir()
        _ = try t.file("Dir/a.txt", Data("a".utf8))
        let enc = try LocalEncryptor.encrypt(t.path("Dir"), options: fastOptions())
        XCTAssertThrowsLE(try LocalEncryptor.decrypt(enc.output, credentials: DecryptionCredentials(passwords: [password]), conflict: .overwrite)) {
            if case .outputExists = $0 { return true }; return false
        }
        let kb = try LocalEncryptor.decrypt(enc.output, credentials: DecryptionCredentials(passwords: [password]), conflict: .keepBoth)
        XCTAssertEqual(kb.output.lastPathComponent, "Dir 2")
    }

    /// Builds an encrypted "folder" payload from raw archive bytes (to simulate a malicious file).
    func craftFolderFile(_ t: TempDir, archive: Data, name: String = "Evil") throws -> URL {
        let (header, fileKey) = try KeySlots.makeHeader(options: fastOptions())
        let sink = DataSink()
        try sink.write(Data(header.encoded()))
        let enc = EncryptingSink(cipher: PayloadCipher(suite: header.cipher, key: FileHeader.payloadKey(fileKey: fileKey, payloadSalt: header.payloadSalt)),
                                 chunkSize: header.chunkSize, output: sink)
        try enc.write(try PayloadMetadata(kind: .directory, name: name).encoded())
        try enc.write(archive)
        try enc.finish()
        let url = t.path("crafted-\(UUID().uuidString).lenc")
        try sink.data.write(to: url)
        return url
    }

    func entry(_ type: UInt8, _ path: String, size: UInt64? = nil, content: Data = Data(), target: String? = nil) -> Data {
        var w = ByteWriter()
        let p = Array(path.utf8)
        w.write(type)
        w.write(UInt16(p.count))
        w.write(contentsOf: p)
        w.write(UInt16(0o644))
        w.write(UInt64(0))
        if let size { w.write(size); w.write(contentsOf: content) }
        if let target { let tb = Array(target.utf8); w.write(UInt16(tb.count)); w.write(contentsOf: tb) }
        return w.data
    }

    func testMaliciousArchivesAreRejected() throws {
        let t = try TempDir()
        let end = Data([0])
        let cases: [(String, Data)] = [
            ("parent traversal", entry(2, "../escape.txt", size: 1, content: Data("x".utf8)) + end),
            ("absolute path", entry(2, "/tmp/escape.txt", size: 1, content: Data("x".utf8)) + end),
            ("dot-dot inside", entry(1, "a", size: nil) + entry(2, "a/../../escape", size: 1, content: Data("x".utf8)) + end),
            ("missing parent", entry(2, "nodir/file.txt", size: 1, content: Data("x".utf8)) + end),
            ("duplicate", entry(2, "f", size: 1, content: Data("x".utf8)) + entry(2, "f", size: 1, content: Data("y".utf8)) + end),
            ("write through symlink", entry(3, "link", target: "/tmp") + entry(2, "link/escape.txt", size: 1, content: Data("x".utf8)) + end),
            ("empty component", entry(2, "a//b", size: 1, content: Data("x".utf8)) + end),
            ("trailing garbage", entry(2, "ok.txt", size: 1, content: Data("x".utf8)) + end + Data([1, 2, 3])),
            ("missing end marker", entry(2, "ok.txt", size: 1, content: Data("x".utf8))),
            ("size larger than content", entry(2, "big", size: 1000, content: Data("x".utf8)) + end),
            ("unknown entry type", Data([9]) + end),
        ]
        for (label, archive) in cases {
            let url = try craftFolderFile(t, archive: archive)
            let out = t.path("out-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
            XCTAssertThrowsError(try LocalEncryptor.decrypt(url, into: out, credentials: DecryptionCredentials(passwords: [password])), label)
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: out.path), [], "\(label): nothing may be left behind")
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: t.url.deletingLastPathComponent().appendingPathComponent("escape.txt").path))
    }

    func testSymlinkPointingOutsideIsStoredNotFollowed() throws {
        let t = try TempDir()
        let archive = entry(3, "outside", target: "/etc/passwd") + Data([0])
        let url = try craftFolderFile(t, archive: archive, name: "Links")
        let out = t.path("out")
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let dec = try LocalEncryptor.decrypt(url, into: out, credentials: DecryptionCredentials(passwords: [password]))
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: dec.output.appendingPathComponent("outside").path), "/etc/passwd")
    }

    // MARK: Text, armor, streams

    func testTextAndArmor() throws {
        let alice = Identity()
        let message = "Meet me at the café at 6 ☕️\nLine two."
        let armored = try LocalEncryptor.encrypt(text: message, options: fastOptions(passwords: [], recipients: [alice.recipient]))
        XCTAssertTrue(armored.hasPrefix(Armor.begin))
        XCTAssertTrue(armored.split(separator: "\n").allSatisfy { $0.count <= 64 || $0.hasPrefix("-----") })
        XCTAssertEqual(try LocalEncryptor.decrypt(text: armored, credentials: DecryptionCredentials(identities: [alice])), message)
        // Whitespace and line-ending damage from e-mail clients is tolerated.
        let mangled = "\n\n  " + armored.replacingOccurrences(of: "\n", with: "\r\n") + "  \n"
        XCTAssertEqual(try LocalEncryptor.decrypt(text: mangled, credentials: DecryptionCredentials(identities: [alice])), message)
        // A truncated paste is rejected.
        XCTAssertThrowsError(try LocalEncryptor.decrypt(text: String(armored.dropLast(40)), credentials: DecryptionCredentials(identities: [alice])))
    }

    func testArmoredFileDecryptsLikeBinary() throws {
        let t = try TempDir()
        let data = Data("armored file".utf8)
        let armored = Armor.encode(try LocalEncryptor.encrypt(data: data, kind: .file, name: "note.txt", options: fastOptions()))
        let url = try t.file("note.txt.lenc.txt", Data(armored.utf8))
        let info = try LocalEncryptor.inspect(url)
        XCTAssertEqual(info.slots.count, 1)
        let out = t.path("o")
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let dec = try LocalEncryptor.decrypt(url, into: out, credentials: DecryptionCredentials(passwords: [password]))
        XCTAssertEqual(dec.output.lastPathComponent, "note.txt")
        XCTAssertEqual(try Data(contentsOf: dec.output), data)
    }

    func testStreamRoundTrip() throws {
        let data = randomData(100_000)
        let sink = DataSink()
        try LocalEncryptor.encrypt(stream: DataSource(data), to: sink, name: nil, options: fastOptions())
        let out = DataSink()
        let meta = try LocalEncryptor.decrypt(stream: DataSource(sink.data), to: out, credentials: DecryptionCredentials(passwords: [password]))
        XCTAssertEqual(out.data, data)
        XCTAssertEqual(meta.kind, .file)
        XCTAssertNil(meta.size)
    }

    // MARK: Rekey, verify, cancel

    func testRekeyChangesSlotsButNotPayload() throws {
        let t = try TempDir()
        let input = try t.file("r.bin", randomData(20_000))
        let enc = try LocalEncryptor.encrypt(input, options: fastOptions())
        let before = try Data(contentsOf: enc.output)
        let oldHeader = try LocalEncryptor.inspect(enc.output).headerSize

        var add = fastOptions(passwords: ["brand new password 42"])
        add.chunkSizeLog2 = 12
        try LocalEncryptor.rekey(enc.output, credentials: DecryptionCredentials(passwords: [password]), add: add, removeSlots: [0])
        let after = try Data(contentsOf: enc.output)
        let newHeader = try LocalEncryptor.inspect(enc.output).headerSize
        XCTAssertEqual(before.suffix(from: oldHeader), after.suffix(from: newHeader), "payload must be copied verbatim")

        XCTAssertThrowsLE(try LocalEncryptor.verify(enc.output, credentials: DecryptionCredentials(passwords: [password]))) { $0 == .wrongCredentials }
        XCTAssertNoThrow(try LocalEncryptor.verify(enc.output, credentials: DecryptionCredentials(passwords: ["brand new password 42"])))

        // Removing the last slot is refused.
        XCTAssertThrowsError(try LocalEncryptor.rekey(enc.output, credentials: DecryptionCredentials(passwords: ["brand new password 42"]),
                                                      add: EncryptionOptions(), removeSlots: [0]))
        XCTAssertThrowsError(try LocalEncryptor.rekey(enc.output, credentials: DecryptionCredentials(passwords: ["brand new password 42"]),
                                                      add: EncryptionOptions(), removeSlots: [5]))
        XCTAssertEqual(t.listing().filter { $0.contains("partial") }, [])
    }

    func testEncryptAndVerify() throws {
        let t = try TempDir()
        _ = try t.file("V/a.txt", randomData(5000))
        let result = try LocalEncryptor.encryptAndVerify(t.path("V"), options: fastOptions(passwords: [], recipients: [Identity().recipient]))
        XCTAssertEqual(result.kind, .directory)
    }

    func testCancellationCleansUp() throws {
        let t = try TempDir()
        let input = try t.file("big.bin", randomData(3_000_000))
        let control = OperationControl()
        control.cancel()
        XCTAssertThrowsLE(try LocalEncryptor.encrypt(input, options: fastOptions(), control: control)) { $0 == .cancelled }
        XCTAssertEqual(t.listing(), ["big.bin"])
    }

    func testProgressIsReported() throws {
        let t = try TempDir()
        let input = try t.file("p.bin", randomData(2_500_000))
        final class Box: @unchecked Sendable { var last: (Int64, Int64) = (0, 0) }
        let box = Box()
        let control = OperationControl { done, total in box.last = (done, total) }
        _ = try LocalEncryptor.encrypt(input, options: fastOptions(), control: control)
        XCTAssertEqual(box.last.1, 2_500_000)
        XCTAssertEqual(box.last.0, 2_500_000)
    }

    // MARK: Secure delete

    func testSecureDeleteRemovesFilesFoldersAndLinksOnly() throws {
        let t = try TempDir()
        let keep = try t.file("keep.txt", Data("keep".utf8))
        _ = try t.file("gone/a.txt", randomData(10_000))
        _ = try t.file("gone/sub/b.txt", randomData(10))
        try FileManager.default.createSymbolicLink(atPath: t.path("gone/link").path, withDestinationPath: keep.path)
        try SecureDelete.remove(t.path("gone"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: t.path("gone").path))
        XCTAssertEqual(try String(contentsOf: keep, encoding: .utf8), "keep", "symlink targets must not be touched")
        XCTAssertEqual(t.listing(), ["keep.txt"])
    }

    func testRecoveryKeyAcceptsLooseTyping() throws {
        let recovery = PasswordGenerator.recoveryKey()
        let sealed = try LocalEncryptor.encrypt(data: Data("secret".utf8), options: fastOptions(passwords: ["correct horse battery staple", recovery]))
        let typed = recovery.lowercased().replacingOccurrences(of: "-", with: " ")
        let opened = try LocalEncryptor.decrypt(data: sealed, credentials: DecryptionCredentials(passwords: [typed]))
        XCTAssertEqual(String(decoding: opened.data, as: UTF8.self), "secret")
        XCTAssertThrowsError(try LocalEncryptor.decrypt(data: sealed, credentials: DecryptionCredentials(passwords: ["nope"])))
    }
}
