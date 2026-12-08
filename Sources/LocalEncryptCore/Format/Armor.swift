import Foundation

/// ASCII armor: wraps binary .lenc data in plain text so it can be pasted into
/// e-mails, chats or notes.
///
/// ```
/// -----BEGIN LOCALENCRYPT MESSAGE-----
/// TEVOQwEBEgEBAFQAEQgBD...
/// -----END LOCALENCRYPT MESSAGE-----
/// ```
public enum Armor {
    public static let begin = "-----BEGIN LOCALENCRYPT MESSAGE-----"
    public static let end = "-----END LOCALENCRYPT MESSAGE-----"
    /// Armored input is decoded in memory, so it is capped.
    public static let maximumSize = 64 * 1024 * 1024

    public static func encode(_ data: Data) -> String {
        let b64 = data.base64EncodedString()
        var lines: [String] = [begin]
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let next = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<next]))
            idx = next
        }
        lines.append(end)
        return lines.joined(separator: "\n") + "\n"
    }

    /// True if `data` starts (after optional whitespace) with the armor header.
    public static func looksArmored(_ data: Data) -> Bool {
        let prefix = data.prefix(200)
        guard let text = String(data: prefix, encoding: .utf8) ?? String(data: prefix.prefix(150), encoding: .utf8) else {
            return false
        }
        return text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(begin)
    }

    public static func looksArmored(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(begin)
    }

    public static func decode(_ text: String) throws -> Data {
        guard text.utf8.count <= maximumSize * 4 / 3 + 4096 else {
            throw LocalEncryptError.limitExceeded("armored messages larger than 64 MiB are not supported")
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let beginRange = trimmed.range(of: begin), beginRange.lowerBound == trimmed.startIndex else {
            throw LocalEncryptError.notEncryptedFile
        }
        guard let endRange = trimmed.range(of: end, range: beginRange.upperBound..<trimmed.endIndex),
              endRange.upperBound == trimmed.endIndex else {
            throw LocalEncryptError.truncated
        }
        let body = trimmed[beginRange.upperBound..<endRange.lowerBound]
            .filter { !$0.isWhitespace }
        guard let data = Data(base64Encoded: String(body)) else {
            throw LocalEncryptError.corruptHeader("the armored text is not valid base64")
        }
        return data
    }
}
