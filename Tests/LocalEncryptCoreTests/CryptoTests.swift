import Crypto
import Foundation
import XCTest
@testable import LocalEncryptCore

final class CryptoTests: XCTestCase {
    /// RFC 7914 §12, second test vector.
    func testScryptMatchesRFC7914() throws {
        let key = try KeyDerivation.scryptRaw(password: Array("password".utf8), salt: Array("NaCl".utf8), logN: 10, r: 8, p: 16, length: 64)
        let hex = key.bytes.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")
    }

    func testPasswordNormalizationIsNFC() {
        // "é" precomposed vs. "e" + combining acute accent must derive the same key.
        XCTAssertEqual(KeyDerivation.passwordBytes("caf\u{00E9}"), KeyDerivation.passwordBytes("cafe\u{0301}"))
    }

    func testNonceLayout() {
        XCTAssertEqual(PayloadCipher.nonce(counter: 0, isFinal: false), [UInt8](repeating: 0, count: 12))
        XCTAssertEqual(PayloadCipher.nonce(counter: 1, isFinal: true), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1])
        XCTAssertEqual(PayloadCipher.nonce(counter: 0x0102, isFinal: false), [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0])
    }

    func testChunkSealOpenAndFinalFlagBinding() throws {
        for suite in CipherSuite.allCases {
            let c = PayloadCipher(suite: suite, key: SymmetricKey(size: .bits256))
            let sealed = try c.seal(Data("hello".utf8), counter: 7, isFinal: true)
            XCTAssertEqual(try c.open(sealed, counter: 7, isFinal: true), Data("hello".utf8))
            XCTAssertThrowsLE(try c.open(sealed, counter: 7, isFinal: false)) { $0 == .integrityCheckFailed }
            XCTAssertThrowsLE(try c.open(sealed, counter: 8, isFinal: true)) { $0 == .integrityCheckFailed }
        }
    }

    func testKeyWrapRejectsWrongKeyAndSlotType() throws {
        let fileKey = SecureRandom.bytes(32)
        let kek = SymmetricKey(size: .bits256)
        let wrapped = try KeyWrap.wrap(fileKey: fileKey, kek: kek, slotType: 1)
        XCTAssertEqual(KeyWrap.unwrap(wrapped, kek: kek, slotType: 1), fileKey)
        XCTAssertNil(KeyWrap.unwrap(wrapped, kek: kek, slotType: 2))
        XCTAssertNil(KeyWrap.unwrap(wrapped, kek: SymmetricKey(size: .bits256), slotType: 1))
    }

    func testIdentityTextRoundTripAndChecksum() throws {
        let id = Identity()
        let parsed = try Identity(string: id.stringValue)
        XCTAssertEqual(parsed.recipient, id.recipient)
        let pub = try Recipient(string: id.recipient.stringValue)
        XCTAssertEqual(pub, id.recipient)
        XCTAssertTrue(pub.stringValue.hasPrefix("lenc-pub-"))
        XCTAssertTrue(id.stringValue.hasPrefix("lenc-sec-"))
        XCTAssertEqual(pub.fingerprint.count, 19)

        // A single typo is caught by the checksum.
        var chars = Array(pub.stringValue)
        let i = chars.count - 10
        chars[i] = chars[i] == "A" ? "B" : "A"
        XCTAssertThrowsLE(try Recipient(string: String(chars))) { if case .invalidKey = $0 { return true }; return false }
        // A secret key is not accepted as a public key and vice versa.
        XCTAssertThrowsLE(try Recipient(string: id.stringValue)) { if case .invalidKey = $0 { return true }; return false }
        XCTAssertThrowsLE(try Identity(string: pub.stringValue)) { if case .invalidKey = $0 { return true }; return false }
    }

    func testParseAllIdentities() throws {
        let a = Identity(), b = Identity()
        let text = "# my keys\n\n\(a.stringValue)\n  \(b.stringValue)  \n"
        let parsed = try Identity.parseAll(from: text)
        XCTAssertEqual(parsed.map(\.recipient), [a.recipient, b.recipient])
        XCTAssertThrowsError(try Identity.parseAll(from: "# nothing here"))
    }

    func testBase64URL() {
        for n in 0..<40 {
            let d = randomData(n)
            XCTAssertEqual(Base64URL.decode(Base64URL.encode(d)), d)
        }
        XCTAssertNil(Base64URL.decode("abc$"))
        XCTAssertNil(Base64URL.decode("a"))
    }

    func testKeyFileMinimumSize() {
        XCTAssertThrowsError(try KeyFile(contents: Data(repeating: 1, count: 4)))
        XCTAssertNoThrow(try KeyFile(contents: KeyFile.generate()))
    }

    func testScryptParameterLimits() {
        XCTAssertNoThrow(try ScryptParameters(logN: 17, r: 8, p: 1).validate())
        XCTAssertThrowsError(try ScryptParameters(logN: 25, r: 8, p: 1).validate())
        XCTAssertThrowsError(try ScryptParameters(logN: 9, r: 8, p: 1).validate())
        XCTAssertThrowsError(try ScryptParameters(logN: 20, r: 32, p: 1).validate()) // 4 GiB
        XCTAssertThrowsError(try ScryptParameters(logN: 17, r: 8, p: 0).validate())
        for s in KeyStrength.allCases {
            XCTAssertNoThrow(try s.parameters.validate(), "\(s) preset must be accepted when reading")
        }
    }
}
