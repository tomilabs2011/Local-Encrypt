import Foundation
import LocalEncryptCore

/// A volume (partition or APFS volume) as LocalEncrypt sees it.
public struct DiskVolume: Identifiable, Hashable, Sendable {
    public var id: String { volumeUUID ?? deviceIdentifier }
    /// e.g. "disk4s1"
    public var deviceIdentifier: String
    public var name: String
    public var volumeUUID: String?
    /// "APFS", "ExFAT", "MS-DOS FAT32", "Mac OS Extended (Journaled)", …
    public var fileSystem: String
    public var isAPFS: Bool
    public var isEncrypted: Bool
    public var isLocked: Bool
    public var isFileVault: Bool
    public var isInternal: Bool
    public var mountPoint: String?
    /// The whole disk this volume lives on, e.g. "disk3" (used for ejecting).
    public var wholeDisk: String?
    public var roles: [String]
    public var encryptionInProgress: Bool
    public var sizeBytes: Int64?

    public init(deviceIdentifier: String, name: String, volumeUUID: String?, fileSystem: String, isAPFS: Bool,
                isEncrypted: Bool, isLocked: Bool, isFileVault: Bool, isInternal: Bool, mountPoint: String?,
                wholeDisk: String?, roles: [String], encryptionInProgress: Bool, sizeBytes: Int64?) {
        self.deviceIdentifier = deviceIdentifier
        self.name = name
        self.volumeUUID = volumeUUID
        self.fileSystem = fileSystem
        self.isAPFS = isAPFS
        self.isEncrypted = isEncrypted
        self.isLocked = isLocked
        self.isFileVault = isFileVault
        self.isInternal = isInternal
        self.mountPoint = mountPoint
        self.wholeDisk = wholeDisk
        self.roles = roles
        self.encryptionInProgress = encryptionInProgress
        self.sizeBytes = sizeBytes
    }

    public var isMounted: Bool { mountPoint != nil && !(mountPoint ?? "").isEmpty }

    /// A volume LocalEncrypt can encrypt in place (non-destructively).
    public var canEncryptInPlace: Bool { isAPFS && !isEncrypted && !isInternal && isMounted }

    /// A non-APFS external volume that can only be encrypted by erasing its disk.
    public var needsEraseToEncrypt: Bool { !isAPFS && !isInternal }

    public var statusText: String {
        if isFileVault { return isLocked ? "FileVault · Locked" : "FileVault · On" }
        if encryptionInProgress { return "Encrypting…" }
        if isEncrypted { return isLocked ? "Encrypted · Locked" : (isMounted ? "Encrypted · Unlocked" : "Encrypted · Not mounted") }
        return isMounted ? "Not encrypted" : "Not encrypted · Not mounted"
    }
}

#if os(macOS)

/// Lists and manages volumes through `diskutil`.
///
/// Passphrases are always passed on standard input (`-stdinpassphrase`), never as arguments.
public final class DiskManager: @unchecked Sendable {
    public static let shared = DiskManager()
    let diskutil = "/usr/sbin/diskutil"

    public init() {}

    // Volume roles that belong to the operating system and are never shown.
    static let systemRoles: Set<String> = ["System", "Preboot", "Recovery", "VM", "Update", "xART", "Hardware",
                                           "Baseband", "Prelogin", "Installer", "Backup", "Enterprise"]

    func info(_ device: String) -> [String: Any] {
        guard let r = try? ProcessRunner.run(diskutil, ["info", "-plist", device], timeout: 60), r.status == 0,
              let dict = try? ProcessRunner.plist(r.stdout) else { return [:] }
        return dict
    }

    /// All relevant volumes: external ones, plus the internal data volume (for FileVault status) when `includeInternal`.
    public func listVolumes(includeInternal: Bool = true) throws -> [DiskVolume] {
        var result: [DiskVolume] = []
        var seenDevices = Set<String>()
        var internalCache: [String: (internal: Bool, whole: String?)] = [:]

        func physical(_ store: String?) -> (internal: Bool, whole: String?) {
            guard let store else { return (true, nil) }
            if let c = internalCache[store] { return c }
            let i = info(store)
            let v = (internal: (i["Internal"] as? Bool) ?? true, whole: i["ParentWholeDisk"] as? String)
            internalCache[store] = v
            return v
        }

        let apfs = try ProcessRunner.check(diskutil, ["apfs", "list", "-plist"], timeout: 60, what: "Listing APFS volumes")
        let apfsDict = try ProcessRunner.plist(apfs.stdout)
        let containers = apfsDict["Containers"] as? [[String: Any]] ?? []
        for container in containers {
            let stores = container["PhysicalStores"] as? [[String: Any]] ?? []
            let store = (container["DesignatedPhysicalStore"] as? String) ?? (stores.first?["DeviceIdentifier"] as? String)
            let phys = physical(store)
            let volumes = container["Volumes"] as? [[String: Any]] ?? []
            for v in volumes {
                guard let dev = v["DeviceIdentifier"] as? String else { continue }
                let roles = v["Roles"] as? [String] ?? []
                if !Set(roles).isDisjoint(with: Self.systemRoles) { continue }
                if phys.internal && !includeInternal { continue }
                let details = info(dev)
                let vol = Self.makeAPFSVolume(listEntry: v, info: details, isInternal: phys.internal, wholeDisk: phys.whole)
                result.append(vol)
                seenDevices.insert(dev)
            }
        }

        // Non-APFS external volumes (exFAT, FAT32, HFS+, NTFS…).
        if let ext = try? ProcessRunner.run(diskutil, ["list", "-plist", "external", "physical"], timeout: 60), ext.status == 0,
           let extDict = try? ProcessRunner.plist(ext.stdout) {
            let disks = extDict["AllDisksAndPartitions"] as? [[String: Any]] ?? []
            for disk in disks {
                let whole = disk["DeviceIdentifier"] as? String
                var parts = disk["Partitions"] as? [[String: Any]] ?? []
                if parts.isEmpty, disk["VolumeName"] != nil || disk["MountPoint"] != nil {
                    parts = [disk] // A disk formatted without a partition table.
                }
                for p in parts {
                    guard let dev = p["DeviceIdentifier"] as? String, !seenDevices.contains(dev) else { continue }
                    let content = p["Content"] as? String ?? ""
                    if ["Apple_APFS", "EFI", "Apple_Boot", "Apple_APFS_ISC", "Apple_APFS_Recovery"].contains(content) { continue }
                    let details = info(dev)
                    let fs = (details["FilesystemName"] as? String) ?? (details["FilesystemUserVisibleName"] as? String) ?? content
                    if fs.isEmpty && (details["MountPoint"] as? String ?? "").isEmpty { continue }
                    result.append(DiskVolume(
                        deviceIdentifier: dev,
                        name: (p["VolumeName"] as? String) ?? (details["VolumeName"] as? String) ?? dev,
                        volumeUUID: details["VolumeUUID"] as? String,
                        fileSystem: fs.isEmpty ? "Unknown" : fs,
                        isAPFS: false,
                        isEncrypted: false,
                        isLocked: false,
                        isFileVault: false,
                        isInternal: false,
                        mountPoint: Self.nonEmpty(details["MountPoint"] as? String) ?? Self.nonEmpty(p["MountPoint"] as? String),
                        wholeDisk: whole,
                        roles: [],
                        encryptionInProgress: false,
                        sizeBytes: (p["Size"] as? NSNumber)?.int64Value ?? (details["TotalSize"] as? NSNumber)?.int64Value
                    ))
                    seenDevices.insert(dev)
                }
            }
        }
        return result.sorted { a, b in
            if a.isInternal != b.isInternal { return !a.isInternal }
            return a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
    }

    static func nonEmpty(_ s: String?) -> String? {
        guard let s, !s.isEmpty else { return nil }
        return s
    }

    /// Builds a volume from a `diskutil apfs list` entry and `diskutil info` details.
    /// Exposed for unit tests with recorded plist output.
    public static func makeAPFSVolume(listEntry v: [String: Any], info details: [String: Any], isInternal: Bool, wholeDisk: String?) -> DiskVolume {
        let dev = v["DeviceIdentifier"] as? String ?? (details["DeviceIdentifier"] as? String ?? "?")
        let roles = v["Roles"] as? [String] ?? []
        let encrypted = (v["Encryption"] as? Bool) ?? (details["Encryption"] as? Bool) ?? (details["Encrypted"] as? Bool) ?? false
        let fileVault = (v["FileVault"] as? Bool) ?? (details["FileVault"] as? Bool) ?? false
        let locked = (v["Locked"] as? Bool) ?? (details["Locked"] as? Bool) ?? false
        let migrating = (v["CryptoMigrationOn"] as? Bool) ?? false
        return DiskVolume(
            deviceIdentifier: dev,
            name: (v["Name"] as? String) ?? (details["VolumeName"] as? String) ?? dev,
            volumeUUID: (v["APFSVolumeUUID"] as? String) ?? (details["VolumeUUID"] as? String),
            fileSystem: "APFS",
            isAPFS: true,
            isEncrypted: encrypted || fileVault,
            isLocked: locked,
            isFileVault: fileVault && isInternal && roles.contains("Data"),
            isInternal: isInternal,
            mountPoint: nonEmpty(details["MountPoint"] as? String),
            wholeDisk: wholeDisk ?? (details["ParentWholeDisk"] as? String),
            roles: roles,
            encryptionInProgress: migrating,
            sizeBytes: (v["CapacityInUse"] as? NSNumber)?.int64Value ?? (details["TotalSize"] as? NSNumber)?.int64Value
        )
    }

    public func volume(matching query: String) throws -> DiskVolume {
        let all = try listVolumes()
        let q = query.hasPrefix("/dev/") ? String(query.dropFirst(5)) : query
        if let v = all.first(where: {
            $0.deviceIdentifier == q || $0.volumeUUID?.caseInsensitiveCompare(q) == .orderedSame || $0.mountPoint == query
        }) { return v }
        let byName = all.filter { $0.name.caseInsensitiveCompare(query) == .orderedSame }
        if byName.count == 1 { return byName[0] }
        if byName.count > 1 {
            throw LocalEncryptError.invalidParameter("Several disks are named “\(query)”; use the device identifier (e.g. disk4s1) instead.")
        }
        throw LocalEncryptError.invalidParameter("No disk matches “\(query)”. Run `lenc disk list` to see connected disks.")
    }

    static func passphraseData(_ password: String) throws -> Data {
        guard !password.isEmpty else { throw LocalEncryptError.invalidParameter("The password must not be empty.") }
        guard !password.contains(where: \.isNewline) else {
            throw LocalEncryptError.invalidParameter("Disk passwords cannot contain line breaks.")
        }
        return Data(password.utf8)
    }

    // MARK: Operations

    /// Encrypts an APFS volume in place. The data stays; encryption continues in the background.
    public func encrypt(_ volume: DiskVolume, password: String) throws {
        guard volume.isAPFS else {
            throw LocalEncryptError.invalidParameter("“\(volume.name)” is \(volume.fileSystem). Only APFS volumes can be encrypted in place — erase the disk as encrypted APFS instead.")
        }
        guard !volume.isEncrypted else { throw LocalEncryptError.invalidParameter("“\(volume.name)” is already encrypted.") }
        guard !volume.isInternal else {
            throw LocalEncryptError.invalidParameter("Use FileVault (System Settings › Privacy & Security) to encrypt your Mac's internal disk.")
        }
        try PasswordPolicy.check(password)
        try ProcessRunner.check(diskutil, ["apfs", "encryptVolume", volume.deviceIdentifier, "-user", "disk", "-stdinpassphrase"],
                                stdin: try Self.passphraseData(password), what: "Encrypting “\(volume.name)”")
    }

    /// Erases a whole external disk and formats it as a single encrypted APFS volume.
    /// **Destroys all data on the disk.**
    public func eraseAndEncrypt(wholeDisk: String, newName: String, password: String) throws -> DiskVolume {
        guard wholeDisk.range(of: #"^disk[0-9]+$"#, options: .regularExpression) != nil else {
            throw LocalEncryptError.invalidParameter("“\(wholeDisk)” is not a whole-disk identifier (like disk4).")
        }
        let details = info(wholeDisk)
        guard (details["Internal"] as? Bool) == false else {
            throw LocalEncryptError.invalidParameter("Refusing to erase an internal disk.")
        }
        try PasswordPolicy.check(password)
        let name = newName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Encrypted" : newName
        try ProcessRunner.check(diskutil, ["eraseDisk", "APFS", name, "GPT", wholeDisk], timeout: 900, what: "Erasing \(wholeDisk)")
        // Find the new APFS volume on that disk and encrypt it (instant: it is empty).
        let fresh = try listVolumes().filter { $0.wholeDisk == wholeDisk && $0.isAPFS }
        guard let target = fresh.first(where: { $0.name == name }) ?? fresh.first else {
            throw LocalEncryptError.system("The disk was erased, but its new volume could not be found to encrypt it. Run `lenc disk list` and encrypt it manually.")
        }
        try encrypt(target, password: password)
        return target
    }

    /// Unlocks (and mounts) an encrypted APFS volume.
    public func unlock(_ volume: DiskVolume, password: String) throws {
        guard volume.isEncrypted else { throw LocalEncryptError.invalidParameter("“\(volume.name)” is not encrypted.") }
        let r = try ProcessRunner.run(diskutil, ["apfs", "unlockVolume", volume.deviceIdentifier, "-stdinpassphrase"],
                                      stdin: try Self.passphraseData(password), timeout: 120)
        guard r.status == 0 else {
            let msg = r.errorMessage
            if msg.lowercased().contains("passphrase") || msg.contains("-69594") || msg.lowercased().contains("incorrect") {
                throw LocalEncryptError.wrongCredentials
            }
            throw LocalEncryptError.system("Unlocking “\(volume.name)” failed: \(msg)")
        }
    }

    /// Unmounts and locks an encrypted APFS volume.
    public func lock(_ volume: DiskVolume, force: Bool = false) throws {
        guard volume.isEncrypted else { throw LocalEncryptError.invalidParameter("“\(volume.name)” is not encrypted, so it cannot be locked.") }
        if force, volume.isMounted {
            _ = try? ProcessRunner.run(diskutil, ["unmount", "force", volume.deviceIdentifier], timeout: 60)
        }
        try ProcessRunner.check(diskutil, ["apfs", "lockVolume", volume.deviceIdentifier], timeout: 120,
                                what: "Locking “\(volume.name)”")
    }

    public func mount(_ volume: DiskVolume) throws {
        try ProcessRunner.check(diskutil, ["mount", volume.deviceIdentifier], timeout: 120, what: "Mounting “\(volume.name)”")
    }

    public func unmount(_ volume: DiskVolume, force: Bool = false) throws {
        try ProcessRunner.check(diskutil, force ? ["unmount", "force", volume.deviceIdentifier] : ["unmount", volume.deviceIdentifier],
                                timeout: 120, what: "Unmounting “\(volume.name)”")
    }

    /// Ejects the whole disk the volume is on.
    public func eject(_ volume: DiskVolume) throws {
        guard !volume.isInternal else { throw LocalEncryptError.invalidParameter("Internal disks cannot be ejected.") }
        try ProcessRunner.check(diskutil, ["eject", volume.wholeDisk ?? volume.deviceIdentifier], timeout: 120, what: "Ejecting “\(volume.name)”")
    }

    /// Removes encryption from an APFS volume (it is decrypted in the background).
    public func decrypt(_ volume: DiskVolume, password: String) throws {
        guard volume.isEncrypted, !volume.isFileVault else {
            throw LocalEncryptError.invalidParameter("“\(volume.name)” is not an encrypted external volume.")
        }
        try ProcessRunner.check(diskutil, ["apfs", "decryptVolume", volume.deviceIdentifier, "-user", "disk", "-stdinpassphrase"],
                                stdin: try Self.passphraseData(password), what: "Decrypting “\(volume.name)”")
    }

    // MARK: Saved passwords

    public func savePassword(_ password: String, for volume: DiskVolume) throws {
        guard let uuid = volume.volumeUUID else { throw LocalEncryptError.invalidParameter("This volume has no UUID; its password cannot be saved.") }
        try Keychain.savePassword(password, service: Keychain.diskService, account: uuid.uppercased(), label: "LocalEncrypt disk: \(volume.name)")
    }

    public func savedPassword(for volumeUUID: String) throws -> String? {
        try Keychain.password(service: Keychain.diskService, account: volumeUUID.uppercased())
    }

    public func forgetPassword(for volumeUUID: String) {
        Keychain.deleteSecret(service: Keychain.diskService, account: volumeUUID.uppercased())
    }

    public func hasSavedPassword(for volumeUUID: String) -> Bool {
        Keychain.hasPassword(service: Keychain.diskService, account: volumeUUID.uppercased())
    }
}
#endif
