import Foundation
import XCTest
#if canImport(Glibc)
import Glibc
#endif
@testable import LocalEncryptCore

/// Fast scrypt parameters so tests run quickly (never use these for real data).
let testScrypt = ScryptParameters(logN: 10, r: 8, p: 1)

func fastOptions(passwords: [String] = ["correct horse battery staple"], recipients: [Recipient] = [],
                 keyFiles: [KeyFile] = [], chunkLog2: UInt8 = 12, cipher: CipherSuite = .aes256gcm) -> EncryptionOptions {
    var o = EncryptionOptions(passwords: passwords.map { PasswordCredential($0) }, keyFiles: keyFiles, recipients: recipients, cipher: cipher)
    o.customScrypt = testScrypt
    o.chunkSizeLog2 = chunkLog2
    return o
}

final class TempDir {
    let url: URL

    init() throws {
        let raw = FileManager.default.temporaryDirectory
            .appendingPathComponent("lenc-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: raw, withIntermediateDirectories: true)
        url = raw.resolvingSymlinksInPath()
    }

    func file(_ name: String, _ contents: Data) throws -> URL {
        let u = url.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: u.deletingLastPathComponent(), withIntermediateDirectories: true)
        try contents.write(to: u)
        return u
    }

    func path(_ name: String) -> URL { url.appendingPathComponent(name) }

    /// Names of everything in a folder, including hidden files (to detect leftovers).
    func listing(_ sub: String = "") -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: url.appendingPathComponent(sub).path)) ?? []).sorted()
    }

    deinit {
        // Make read-only test folders removable.
        if let e = FileManager.default.enumerator(atPath: url.path) {
            while let rel = e.nextObject() as? String {
                _ = chmod(url.appendingPathComponent(rel).path, 0o755)
            }
        }
        try? FileManager.default.removeItem(at: url)
    }
}

func randomData(_ count: Int) -> Data {
    SecureRandom.data(count)
}

func XCTAssertThrowsLE<T>(_ expression: @autoclosure () throws -> T, _ check: (LocalEncryptError) -> Bool,
                          file: StaticString = #filePath, line: UInt = #line) {
    do {
        _ = try expression()
        XCTFail("Expected an error", file: file, line: line)
    } catch let e as LocalEncryptError {
        XCTAssertTrue(check(e), "Unexpected error: \(e)", file: file, line: line)
    } catch {
        XCTFail("Unexpected error type: \(error)", file: file, line: line)
    }
}
