import Foundation
import XCTest
@testable import LocalEncryptCore
@testable import LocalEncryptSystem

final class PasswordTests: XCTestCase {
    func testStrengthLevels() {
        XCTAssertEqual(PasswordStrength.evaluate("").level, .veryWeak)
        XCTAssertEqual(PasswordStrength.evaluate("password").level, .veryWeak)
        XCTAssertEqual(PasswordStrength.evaluate("P@ssw0rd").level, .veryWeak)
        XCTAssertEqual(PasswordStrength.evaluate("aaaaaaaaaaaa").level, .veryWeak)
        XCTAssertLessThanOrEqual(PasswordStrength.evaluate("abcdefgh").level, .weak)
        XCTAssertGreaterThanOrEqual(PasswordStrength.evaluate("correct horse battery staple").level, .strong)
        XCTAssertGreaterThanOrEqual(PasswordStrength.evaluate(PasswordGenerator.generate()).level, .strong)
        XCTAssertFalse(PasswordStrength.evaluate("short").feedback.isEmpty)
    }

    func testPolicy() {
        XCTAssertThrowsError(try PasswordPolicy.check("1234567"))
        XCTAssertThrowsError(try PasswordPolicy.check("12345678"))
        XCTAssertNoThrow(try PasswordPolicy.check("blue-otter-cinema-42"))
    }

    func testGeneratorHonoursOptions() {
        for _ in 0..<200 {
            let pw = PasswordGenerator.generate(.init(length: 24))
            XCTAssertEqual(pw.count, 24)
            XCTAssertTrue(pw.contains(where: \.isLowercase))
            XCTAssertTrue(pw.contains(where: \.isUppercase))
            XCTAssertTrue(pw.contains(where: \.isNumber))
            XCTAssertFalse(pw.contains(where: { "0O1lI".contains($0) }))
        }
        let digitsOnly = PasswordGenerator.generate(.init(length: 12, lowercase: false, uppercase: false, digits: true, symbols: false, avoidAmbiguous: false))
        XCTAssertTrue(digitsOnly.allSatisfy(\.isNumber))
        XCTAssertNotEqual(PasswordGenerator.generate(), PasswordGenerator.generate())
    }

    func testRecoveryKeys() {
        let k = PasswordGenerator.recoveryKey()
        XCTAssertEqual(k.count, 35)
        XCTAssertEqual(k.split(separator: "-").count, 6)
        XCTAssertEqual(PasswordGenerator.normalizeRecoveryKey(k.lowercased().replacingOccurrences(of: "-", with: " ")), k)
        XCTAssertNil(PasswordGenerator.normalizeRecoveryKey("not a key"))
        XCTAssertNoThrow(try PasswordPolicy.check(k))
    }
}

final class ConfigurationTests: XCTestCase {
    func testRoundTripAndDefaults() throws {
        let t = try TempDir()
        let store = ConfigurationStore(directory: t.url)
        XCTAssertEqual(store.load(), Configuration())
        try store.update { c in
            c.preferences.keyStrength = .strong
            c.contacts.append(Contact(name: "Alice", publicKey: Identity().recipient.stringValue))
            c.upsert(DiskRule(volumeUUID: "abc-123", name: "USB", autoUnlock: true))
            c.upsert(DiskRule(volumeUUID: "ABC-123", name: "USB renamed", autoUnlock: false))
            c.vaults.append(VaultRecord(name: "Private", path: "/tmp/Private.sparsebundle"))
            c.watchFolders.append(WatchFolder(path: "/tmp/in", recipients: []))
        }
        let loaded = store.load()
        XCTAssertEqual(loaded.preferences.keyStrength, .strong)
        XCTAssertEqual(loaded.contacts.first?.name, "Alice")
        XCTAssertEqual(loaded.diskRules.count, 1)
        XCTAssertEqual(loaded.rule(forVolume: "abc-123")?.name, "USB renamed")
        XCTAssertEqual(loaded.vaults.first?.closeOnSleep, true)
        let mode = try FileManager.default.attributesOfItem(atPath: store.fileURL.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
    }

    func testOldOrDamagedFilesAreTolerated() throws {
        let t = try TempDir()
        let store = ConfigurationStore(directory: t.url)
        // Unknown keys, missing keys and one malformed list entry.
        let json = """
        {"version": 1, "futureSetting": true,
         "preferences": {"keyStrength": "maximum", "somethingNew": 3},
         "contacts": [{"name": "Missing fields"}, {"id": "\(UUID().uuidString)", "name": "Bob", "publicKey": "lenc-pub-x", "added": "2026-01-01T00:00:00Z"}],
         "vaults": [{"path": "/tmp/v.sparsebundle"}]}
        """
        try Data(json.utf8).write(to: store.fileURL)
        let c = store.load()
        XCTAssertEqual(c.preferences.keyStrength, .maximum)
        XCTAssertEqual(c.preferences.lockOnSleep, true)
        XCTAssertEqual(c.contacts.map(\.name), ["Bob"])
        XCTAssertEqual(c.vaults.first?.name, "Vault")

        // A completely broken file is backed up, not silently lost.
        try Data("{not json".utf8).write(to: store.fileURL)
        XCTAssertEqual(store.load(), Configuration())
        XCTAssertTrue(t.listing().contains { $0.hasPrefix("config.corrupt-") })
    }

    func testActivityLog() throws {
        let t = try TempDir()
        let log = ActivityLog(directory: t.url)
        log.record(.success, "first", source: "test")
        log.record(.error, "second", source: "test")
        XCTAssertEqual(log.entries().map(\.message), ["second", "first"])
        log.enabled = false
        log.record(.info, "ignored", source: "test")
        XCTAssertEqual(log.entries().count, 2)
        log.clear()
        XCTAssertEqual(log.entries().count, 0)
    }

    func testFileIdentityStore() throws {
        let t = try TempDir()
        let store = FileIdentityStore(fileURL: t.path("ids.json"))
        let id = Identity()
        let stored = try store.add(id, name: "Work")
        XCTAssertEqual(try store.add(id, name: "Again").id, stored.id, "adding the same key twice is idempotent")
        XCTAssertEqual(try store.list().count, 1)
        XCTAssertEqual(try store.identity(id: stored.id).recipient, id.recipient)
        XCTAssertEqual(try store.find("work").id, stored.id)
        XCTAssertEqual(store.allIdentities().count, 1)
        try store.delete(id: stored.id)
        XCTAssertEqual(try store.list().count, 0)
    }

    func testUniqueNames() throws {
        let t = try TempDir()
        _ = try t.file("a.txt", Data())
        _ = try t.file("a 2.txt", Data())
        _ = try t.file("noext", Data())
        _ = try t.file(".hidden", Data())
        XCTAssertEqual(UniqueName.url(in: t.url, preferredName: "a.txt").lastPathComponent, "a 3.txt")
        XCTAssertEqual(UniqueName.url(in: t.url, preferredName: "b.txt").lastPathComponent, "b.txt")
        XCTAssertEqual(UniqueName.url(in: t.url, preferredName: "noext").lastPathComponent, "noext 2")
        XCTAssertEqual(UniqueName.url(in: t.url, preferredName: ".hidden").lastPathComponent, ".hidden 2")
    }

    func testSanitizedNames() {
        XCTAssertEqual(PathSafety.sanitizedFileName("../../etc/passwd"), ".._.._etc_passwd")
        XCTAssertEqual(PathSafety.sanitizedFileName("ok name.pdf"), "ok name.pdf")
        XCTAssertNil(PathSafety.sanitizedFileName(".."))
        XCTAssertNil(PathSafety.sanitizedFileName("   "))
        XCTAssertEqual(PathSafety.sanitizedFileName("a\u{0007}b"), "ab")
    }
}

#if os(macOS)
final class SystemParsingTests: XCTestCase {
    func testAPFSVolumeParsing() {
        let entry: [String: Any] = [
            "DeviceIdentifier": "disk5s1", "Name": "Backup", "APFSVolumeUUID": "1111-2222",
            "Encryption": true, "Locked": true, "FileVault": false, "Roles": [String](), "CapacityInUse": 1234,
        ]
        let v = DiskManager.makeAPFSVolume(listEntry: entry, info: [:], isInternal: false, wholeDisk: "disk4")
        XCTAssertEqual(v.name, "Backup")
        XCTAssertTrue(v.isEncrypted)
        XCTAssertTrue(v.isLocked)
        XCTAssertFalse(v.isMounted)
        XCTAssertFalse(v.canEncryptInPlace)
        XCTAssertEqual(v.statusText, "Encrypted · Locked")

        let plain = DiskManager.makeAPFSVolume(listEntry: ["DeviceIdentifier": "disk6s1", "Name": "Stick"],
                                               info: ["MountPoint": "/Volumes/Stick"], isInternal: false, wholeDisk: nil)
        XCTAssertFalse(plain.isEncrypted)
        XCTAssertTrue(plain.canEncryptInPlace)
    }

    func testHdiutilInfoParsing() {
        let dict: [String: Any] = ["images": [[
            "image-path": "/Users/me/Private.sparsebundle",
            "system-entities": [
                ["dev-entry": "/dev/disk7", "content-hint": "GUID_partition_scheme"],
                ["dev-entry": "/dev/disk7s1", "content-hint": "Apple_APFS"],
                ["dev-entry": "/dev/disk8s1", "mount-point": "/Volumes/Private"],
            ],
        ]]]
        let parsed = VaultManager.parseAttachedImages(dict)
        let hit = parsed[URL(fileURLWithPath: "/Users/me/Private.sparsebundle").standardizedFileURL.resolvingSymlinksInPath().path]
        XCTAssertEqual(hit?.device, "/dev/disk7")
        XCTAssertEqual(hit?.mountPoint, "/Volumes/Private")
    }
}
#endif
