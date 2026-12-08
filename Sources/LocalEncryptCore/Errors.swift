import Foundation

/// Every error LocalEncrypt can produce. Each case carries a human-readable
/// description suitable for showing directly to users (GUI alerts, CLI output).
public enum LocalEncryptError: Error, Equatable, Sendable {
    /// The input does not start with the LocalEncrypt magic bytes.
    case notEncryptedFile
    /// The file was made by a newer, incompatible version of LocalEncrypt.
    case unsupportedVersion(UInt8)
    /// The header is malformed or its integrity check failed.
    case corruptHeader(String)
    /// None of the supplied passwords / key files / identities can unlock the file.
    case wrongCredentials
    /// The file has no key slot that can be unlocked with the kind of credential supplied.
    case noUsableKeySlot(String)
    /// Payload authentication failed: the data was modified, truncated or corrupted.
    case integrityCheckFailed
    /// The encrypted data ends too early.
    case truncated
    /// A caller supplied an invalid argument.
    case invalidParameter(String)
    /// The password does not meet the minimum strength policy.
    case weakPassword(String)
    /// The output path already exists and overwriting was not requested.
    case outputExists(String)
    /// A file system operation failed.
    case io(String)
    /// An archive entry tried to escape the destination folder or is otherwise unsafe.
    case unsafePath(String)
    /// The folder archive inside the payload is malformed.
    case archiveCorrupt(String)
    /// A key string (public/secret key) could not be parsed.
    case invalidKey(String)
    /// The operation was cancelled by the user.
    case cancelled
    /// A resource limit (memory, size, count) was exceeded.
    case limitExceeded(String)
    /// An external system tool (diskutil, hdiutil, keychain) failed.
    case system(String)
    /// The feature is not available on this platform.
    case unsupportedPlatform(String)
}

extension LocalEncryptError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .notEncryptedFile:
            return "This is not a LocalEncrypt file (.lenc)."
        case .unsupportedVersion(let v):
            return "This file uses format version \(v), which this version of LocalEncrypt cannot read. Please update LocalEncrypt."
        case .corruptHeader(let detail):
            return "The file header is damaged or has been tampered with (\(detail))."
        case .wrongCredentials:
            return "The password, key file or key you supplied cannot unlock this file."
        case .noUsableKeySlot(let detail):
            return "This file cannot be unlocked that way: \(detail)"
        case .integrityCheckFailed:
            return "Integrity check failed: the encrypted data is damaged, truncated or has been tampered with. Nothing was written."
        case .truncated:
            return "The encrypted data ends unexpectedly — the file is incomplete or truncated."
        case .invalidParameter(let detail):
            return detail
        case .weakPassword(let detail):
            return "Password too weak: \(detail)"
        case .outputExists(let path):
            return "“\(path)” already exists. Choose another destination or allow overwriting."
        case .io(let detail):
            return detail
        case .unsafePath(let detail):
            return "Refused an unsafe path inside the encrypted folder: \(detail)"
        case .archiveCorrupt(let detail):
            return "The encrypted folder's contents are malformed: \(detail)"
        case .invalidKey(let detail):
            return "Invalid key: \(detail)"
        case .cancelled:
            return "The operation was cancelled."
        case .limitExceeded(let detail):
            return "Limit exceeded: \(detail)"
        case .system(let detail):
            return detail
        case .unsupportedPlatform(let detail):
            return "Not supported on this platform: \(detail)"
        }
    }
}

extension LocalEncryptError {
    /// Maps an arbitrary error to a LocalEncryptError, preserving the message.
    public static func wrap(_ error: Error) -> LocalEncryptError {
        if let e = error as? LocalEncryptError { return e }
        if let e = error as? CocoaError, e.code == .userCancelled { return .cancelled }
        return .io(error.localizedDescription)
    }
}
