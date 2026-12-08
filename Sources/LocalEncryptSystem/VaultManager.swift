import Foundation
import LocalEncryptCore

/// The live state of a vault.
public struct VaultStatus: Hashable, Sendable {
    public var isOpen: Bool
    public var mountPoint: String?
    public var device: String?
    public var exists: Bool

    public init(isOpen: Bool, mountPoint: String?, device: String?, exists: Bool) {
        self.isOpen = isOpen
        self.mountPoint = mountPoint
        self.device = device
        self.exists = exists
    }
}

#if os(macOS)

/// Vaults are AES-256 encrypted APFS disk images (sparse bundles) created and opened with `hdiutil`.
/// When open, a vault appears as a drive in Finder; when closed, it is a single encrypted bundle
/// that is safe to back up or sync.
public final class VaultManager: @unchecked Sendable {
    public static let shared = VaultManager()
    let hdiutil = "/usr/bin/hdiutil"
    public static let bundleExtension = "sparsebundle"

    public init() {}

    static func passwordData(_ password: String, terminate: Bool = true) throws -> Data {
        guard !password.isEmpty else { throw LocalEncryptError.invalidParameter("The password must not be empty.") }
        guard !password.contains("\0") else { throw LocalEncryptError.invalidParameter("The password contains an invalid character.") }
        var d = Data(password.utf8)
        if terminate { d.append(0) }
        return d
    }

    /// Creates a new encrypted vault.
    ///
    /// - Parameters:
    ///   - url: where to create it; ".sparsebundle" is appended if missing.
    ///   - sizeMB: the maximum size. The bundle only occupies the space actually used.
    public func create(at url: URL, volumeName: String, sizeMB: Int, password: String) throws -> URL {
        guard sizeMB >= 64 else { throw LocalEncryptError.invalidParameter("A vault must be at least 64 MB.") }
        guard sizeMB <= 64 * 1024 * 1024 else { throw LocalEncryptError.invalidParameter("That vault size is too large.") }
        try PasswordPolicy.check(password)
        var target = url
        if target.pathExtension.lowercased() != Self.bundleExtension {
            target = target.appendingPathExtension(Self.bundleExtension)
        }
        guard !FileManager.default.fileExists(atPath: target.path) else {
            throw LocalEncryptError.outputExists(target.path)
        }
        let name = volumeName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Vault" : volumeName
        try ProcessRunner.check(hdiutil, [
            "create", "-size", "\(sizeMB)m", "-fs", "APFS", "-volname", name,
            "-encryption", "AES-256", "-stdinpass", "-type", "SPARSEBUNDLE", target.path,
        ], stdin: try Self.passwordData(password), timeout: 900, what: "Creating the vault")
        return target
    }

    /// Opens (attaches and mounts) a vault. Returns its mount point.
    @discardableResult
    public func open(_ url: URL, password: String, readOnly: Bool = false, hideFromFinder: Bool = false) throws -> String {
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw LocalEncryptError.io("The vault “\(url.lastPathComponent)” was not found at \(url.path).")
        }
        let current = status(of: url)
        if current.isOpen, let mp = current.mountPoint { return mp }
        var args = ["attach", "-stdinpass", "-plist"]
        if readOnly { args.append("-readonly") }
        if hideFromFinder { args.append("-nobrowse") }
        args.append(url.path)
        let r = try ProcessRunner.run(hdiutil, args, stdin: try Self.passwordData(password), timeout: 300)
        guard r.status == 0 else {
            let msg = r.errorMessage
            if msg.lowercased().contains("authentication error") || msg.lowercased().contains("passphrase") {
                throw LocalEncryptError.wrongCredentials
            }
            throw LocalEncryptError.system("Opening the vault failed: \(msg)")
        }
        let dict = try ProcessRunner.plist(r.stdout)
        let entities = dict["system-entities"] as? [[String: Any]] ?? []
        guard let mp = entities.compactMap({ $0["mount-point"] as? String }).first else {
            throw LocalEncryptError.system("The vault opened but did not mount. Check it with Disk Utility.")
        }
        return mp
    }

    /// Closes (unmounts and detaches) a vault.
    public func close(_ url: URL, force: Bool = false) throws {
        let st = status(of: url)
        guard st.isOpen, let device = st.device else { return }
        var args = ["detach", device]
        if force { args.append("-force") }
        try ProcessRunner.check(hdiutil, args, timeout: 120, what: "Closing the vault (is a file on it still open?)")
    }

    public func changePassword(_ url: URL, old: String, new: String) throws {
        try PasswordPolicy.check(new)
        var input = try Self.passwordData(old)
        input.append(try Self.passwordData(new))
        let r = try ProcessRunner.run(hdiutil, ["chpass", "-oldstdinpass", "-newstdinpass", url.path], stdin: input, timeout: 300)
        guard r.status == 0 else {
            if r.errorMessage.lowercased().contains("authentication") { throw LocalEncryptError.wrongCredentials }
            throw LocalEncryptError.system("Changing the vault password failed: \(r.errorMessage)")
        }
    }

    /// Whether the image is encrypted (sanity check when adding an existing vault).
    public func isEncrypted(_ url: URL) -> Bool {
        guard let r = try? ProcessRunner.run(hdiutil, ["isencrypted", "-plist", url.path], timeout: 60), r.status == 0,
              let dict = try? ProcessRunner.plist(r.stdout) else { return false }
        return (dict["encrypted"] as? Bool) ?? false
    }

    /// Attached disk images: image path → (device, mount point).
    public func attachedImages() -> [String: (device: String, mountPoint: String?)] {
        guard let r = try? ProcessRunner.run(hdiutil, ["info", "-plist"], timeout: 60), r.status == 0,
              let dict = try? ProcessRunner.plist(r.stdout) else { return [:] }
        return Self.parseAttachedImages(dict)
    }

    /// Exposed for unit tests with recorded `hdiutil info -plist` output.
    public static func parseAttachedImages(_ dict: [String: Any]) -> [String: (device: String, mountPoint: String?)] {
        var result: [String: (device: String, mountPoint: String?)] = [:]
        for image in dict["images"] as? [[String: Any]] ?? [] {
            guard let path = image["image-path"] as? String else { continue }
            let entities = image["system-entities"] as? [[String: Any]] ?? []
            // The whole-disk entry (/dev/diskN) is what hdiutil detach expects.
            let devs = entities.compactMap { $0["dev-entry"] as? String }
            let whole = devs.min(by: { $0.count < $1.count }) ?? devs.first
            let mount = entities.compactMap { $0["mount-point"] as? String }.first
            if let whole {
                result[URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath().path] = (whole, mount)
            }
        }
        return result
    }

    public func status(of url: URL) -> VaultStatus {
        let exists = FileManager.default.fileExists(atPath: url.path)
        let key = url.standardizedFileURL.resolvingSymlinksInPath().path
        if let hit = attachedImages()[key] {
            return VaultStatus(isOpen: true, mountPoint: hit.mountPoint, device: hit.device, exists: exists)
        }
        return VaultStatus(isOpen: false, mountPoint: nil, device: nil, exists: exists)
    }

    // MARK: Saved passwords

    public func savePassword(_ password: String, for vault: VaultRecord) throws {
        try Keychain.savePassword(password, service: Keychain.vaultService, account: vault.id.uuidString, label: "LocalEncrypt vault: \(vault.name)")
    }

    public func savedPassword(for vault: VaultRecord) throws -> String? {
        try Keychain.password(service: Keychain.vaultService, account: vault.id.uuidString)
    }

    public func forgetPassword(for vault: VaultRecord) {
        Keychain.deleteSecret(service: Keychain.vaultService, account: vault.id.uuidString)
    }
}
#endif
