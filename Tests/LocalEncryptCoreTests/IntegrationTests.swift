import Foundation
import XCTest
@testable import LocalEncryptCore
@testable import LocalEncryptSystem

#if os(macOS)
/// End-to-end tests against the real `hdiutil` and `diskutil`.
/// They create and attach temporary disk images, so they only run when
/// LOCALENCRYPT_INTEGRATION=1 is set (CI sets it; see .github/workflows/ci.yml).
final class IntegrationTests: XCTestCase {
    override func setUpWithError() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["LOCALENCRYPT_INTEGRATION"] == "1",
                          "Set LOCALENCRYPT_INTEGRATION=1 to run tests that attach disk images.")
    }

    func testVaultLifecycle() throws {
        let t = try TempDir()
        let vaults = VaultManager()
        let password = "vault password for tests 1"
        let url = try vaults.create(at: t.path("TestVault"), volumeName: "LETestVault", sizeMB: 100, password: password)
        XCTAssertEqual(url.pathExtension, "sparsebundle")
        XCTAssertTrue(vaults.isEncrypted(url))
        XCTAssertFalse(vaults.status(of: url).isOpen)

        XCTAssertThrowsLE(try vaults.open(url, password: "wrong password here", hideFromFinder: true)) { $0 == .wrongCredentials }

        let mount = try vaults.open(url, password: password, hideFromFinder: true)
        XCTAssertTrue(FileManager.default.fileExists(atPath: mount))
        try Data("inside the vault".utf8).write(to: URL(fileURLWithPath: mount).appendingPathComponent("note.txt"))
        XCTAssertTrue(vaults.status(of: url).isOpen)
        XCTAssertEqual(try vaults.open(url, password: password), mount, "opening an open vault returns its mount point")

        try vaults.close(url)
        XCTAssertFalse(vaults.status(of: url).isOpen)

        try vaults.changePassword(url, old: password, new: "a different vault password 2")
        XCTAssertThrowsError(try vaults.open(url, password: password, hideFromFinder: true))
        let again = try vaults.open(url, password: "a different vault password 2", hideFromFinder: true)
        XCTAssertEqual(try String(contentsOf: URL(fileURLWithPath: again).appendingPathComponent("note.txt"), encoding: .utf8), "inside the vault")
        try vaults.close(url, force: true)
    }

    func testDiskEncryptLockUnlock() throws {
        let t = try TempDir()
        let image = t.path("disk.dmg")
        try ProcessRunner.check("/usr/bin/hdiutil", ["create", "-size", "64m", "-fs", "APFS", "-volname", "LETestDisk", "-type", "UDIF", image.path],
                                what: "create test image")
        let attach = try ProcessRunner.check("/usr/bin/hdiutil", ["attach", "-plist", "-nobrowse", image.path], what: "attach test image")
        let entities = (try ProcessRunner.plist(attach.stdout))["system-entities"] as? [[String: Any]] ?? []
        let devices = entities.compactMap { $0["dev-entry"] as? String }
        let whole = devices.min(by: { $0.count < $1.count }) ?? ""
        defer { _ = try? ProcessRunner.run("/usr/bin/hdiutil", ["detach", "-force", whole]) }

        let disks = DiskManager()
        let all = try disks.listVolumes(includeInternal: true)
        print("Volumes seen by DiskManager:")
        for v in all { print("  \(v.deviceIdentifier) \(v.name) internal=\(v.isInternal) apfs=\(v.isAPFS) enc=\(v.isEncrypted) locked=\(v.isLocked) mount=\(v.mountPoint ?? "-")") }
        var volume = try XCTUnwrap(all.first { $0.name == "LETestDisk" }, "the test volume should be listed")
        XCTAssertTrue(volume.isAPFS)
        XCTAssertFalse(volume.isEncrypted)
        XCTAssertNotNil(volume.volumeUUID)

        if volume.isInternal {
            // Some runners report disk images as internal; the safety check would refuse them.
            throw XCTSkip("Disk images are reported as internal on this machine.")
        }
        let password = "disk password for tests 1"
        try disks.encrypt(volume, password: password)

        // Encryption of an empty volume finishes almost immediately.
        for _ in 0..<30 {
            volume = try disks.volume(matching: volume.deviceIdentifier)
            if volume.isEncrypted && !volume.encryptionInProgress { break }
            Thread.sleep(forTimeInterval: 1)
        }
        XCTAssertTrue(volume.isEncrypted)

        try disks.lock(volume)
        volume = try disks.volume(matching: volume.deviceIdentifier)
        XCTAssertTrue(volume.isLocked)
        XCTAssertFalse(volume.isMounted)

        XCTAssertThrowsLE(try disks.unlock(volume, password: "wrong password here")) { $0 == .wrongCredentials }
        try disks.unlock(volume, password: password)
        volume = try disks.volume(matching: volume.deviceIdentifier)
        XCTAssertFalse(volume.isLocked)
        XCTAssertTrue(volume.isMounted)
    }
}
#endif
