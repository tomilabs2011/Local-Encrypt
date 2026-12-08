import Foundation

/// Minimum requirements for passwords used to encrypt.
public enum PasswordPolicy {
    public static let minimumLength = 8

    public static func check(_ password: String) throws {
        if password.count < minimumLength {
            throw LocalEncryptError.weakPassword("use at least \(minimumLength) characters (a few random words work well).")
        }
        let s = PasswordStrength.evaluate(password)
        if s.level == .veryWeak {
            throw LocalEncryptError.weakPassword(s.feedback.first ?? "it is too easy to guess.")
        }
    }
}

/// A conservative, explainable password strength estimate.
public struct PasswordStrength: Equatable, Sendable {
    public enum Level: Int, Comparable, Sendable, CaseIterable {
        case veryWeak = 0, weak, fair, strong, veryStrong

        public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }

        public var label: String {
            switch self {
            case .veryWeak: return "Very weak"
            case .weak: return "Weak"
            case .fair: return "Fair"
            case .strong: return "Strong"
            case .veryStrong: return "Very strong"
            }
        }
    }

    /// Estimated entropy in bits (after penalties).
    public let bits: Double
    public let level: Level
    /// Short tips for improving the password, most important first.
    public let feedback: [String]

    /// 0…1, for progress bars.
    public var fraction: Double { min(1, bits / 100) }

    static let common: Set<String> = [
        "password", "passw0rd", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwertyuiop",
        "abc123", "111111", "123123", "letmein", "welcome", "monkey", "dragon", "iloveyou", "admin",
        "login", "princess", "sunshine", "football", "baseball", "master", "shadow", "superman",
        "trustno1", "starwars", "whatever", "freedom", "hello123", "password1", "password123",
        "secret", "changeme", "default", "qwerty123", "1q2w3e4r", "zaq12wsx", "asdfghjkl", "000000",
        "michael", "jennifer", "hunter2", "correcthorsebatterystaple", "letmein123", "welcome1",
        "administrator", "root", "toor", "pass", "test", "guest", "love", "god", "money",
    ]

    public static func evaluate(_ password: String) -> PasswordStrength {
        if password.isEmpty {
            return PasswordStrength(bits: 0, level: .veryWeak, feedback: ["Enter a password."])
        }
        var feedback: [String] = []
        let chars = Array(password)
        var hasLower = false, hasUpper = false, hasDigit = false, hasSymbol = false, hasOther = false
        for c in password.unicodeScalars {
            switch c.value {
            case 0x61...0x7A: hasLower = true
            case 0x41...0x5A: hasUpper = true
            case 0x30...0x39: hasDigit = true
            case 0x20...0x7E: hasSymbol = true
            default: hasOther = true
            }
        }
        var pool = 0
        if hasLower { pool += 26 }
        if hasUpper { pool += 26 }
        if hasDigit { pool += 10 }
        if hasSymbol { pool += 33 }
        if hasOther { pool += 100 }

        // Count "effective" characters: runs of the same character and simple
        // ascending/descending sequences add little.
        var effective = 0.0
        for i in chars.indices {
            if i == 0 { effective += 1; continue }
            let prev = chars[i - 1], cur = chars[i]
            if cur == prev {
                effective += 0.25
            } else if let p = prev.unicodeScalars.first?.value, let q = cur.unicodeScalars.first?.value,
                      p.distance(to: q) == 1 || q.distance(to: p) == 1 {
                effective += 0.5
            } else {
                effective += 1
            }
        }
        var bits = effective * log2(Double(max(pool, 1)))

        let lower = password.lowercased()
        let normalized = lower
            .replacingOccurrences(of: "0", with: "o")
            .replacingOccurrences(of: "1", with: "l")
            .replacingOccurrences(of: "3", with: "e")
            .replacingOccurrences(of: "4", with: "a")
            .replacingOccurrences(of: "5", with: "s")
            .replacingOccurrences(of: "@", with: "a")
            .replacingOccurrences(of: "$", with: "s")
        if common.contains(lower) || common.contains(normalized) {
            bits = min(bits, 8)
            feedback.append("This is one of the most common passwords — attackers try it first.")
        } else if common.contains(where: { $0.count >= 5 && lower.contains($0) }) {
            bits -= 15
            feedback.append("Avoid well-known passwords inside your password.")
        }
        if Set(chars).count <= 2 && chars.count > 2 {
            bits = min(bits, 10)
            feedback.append("Avoid repeating the same characters.")
        }
        if chars.count < PasswordPolicy.minimumLength {
            feedback.append("Use at least \(PasswordPolicy.minimumLength) characters — longer is much better.")
        } else if chars.count < 14 {
            feedback.append("Longer passwords are dramatically harder to crack; aim for 14+ characters or 4+ random words.")
        }
        let classes = [hasLower, hasUpper, hasDigit, hasSymbol || hasOther].filter { $0 }.count
        if classes < 2 && chars.count < 20 {
            feedback.append("Mix in other kinds of characters, or simply make it longer.")
        }
        bits = max(0, bits)

        let level: Level
        switch bits {
        case ..<28: level = .veryWeak
        case ..<40: level = .weak
        case ..<60: level = .fair
        case ..<80: level = .strong
        default: level = .veryStrong
        }
        if level >= .strong { feedback.removeAll { $0.hasPrefix("Longer passwords") } }
        return PasswordStrength(bits: bits, level: level, feedback: feedback)
    }
}

/// Generates random passwords and recovery keys with the system CSPRNG.
public enum PasswordGenerator {
    public struct Options: Sendable, Equatable {
        public var length: Int = 20
        public var lowercase = true
        public var uppercase = true
        public var digits = true
        public var symbols = true
        /// Skip characters that are easy to confuse (0/O, 1/l/I, …).
        public var avoidAmbiguous = true

        public init(length: Int = 20, lowercase: Bool = true, uppercase: Bool = true, digits: Bool = true,
                    symbols: Bool = true, avoidAmbiguous: Bool = true) {
            self.length = length
            self.lowercase = lowercase
            self.uppercase = uppercase
            self.digits = digits
            self.symbols = symbols
            self.avoidAmbiguous = avoidAmbiguous
        }
    }

    public static func generate(_ options: Options = Options()) -> String {
        let ambiguous = Set("0O1lI|`'\"")
        var classes: [[Character]] = []
        if options.lowercase { classes.append(Array("abcdefghijklmnopqrstuvwxyz")) }
        if options.uppercase { classes.append(Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")) }
        if options.digits { classes.append(Array("0123456789")) }
        if options.symbols { classes.append(Array("!#$%&()*+,-./:;<=>?@[]^_{}~")) }
        if classes.isEmpty { classes.append(Array("abcdefghijklmnopqrstuvwxyz")) }
        if options.avoidAmbiguous {
            classes = classes.map { $0.filter { !ambiguous.contains($0) } }
        }
        let all = classes.flatMap { $0 }
        let length = max(options.length, classes.count, 4)
        // Rejection-sample until every selected character class is present.
        while true {
            let pw = (0..<length).map { _ in all[SecureRandom.uniform(all.count)] }
            if classes.allSatisfy({ cls in pw.contains(where: { cls.contains($0) }) }) {
                return String(pw)
            }
        }
    }

    /// Unambiguous 32-symbol alphabet (no I, O, 0, 1).
    static let recoveryAlphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

    /// A recovery key such as `K7QF-3MZP-…` — 30 symbols (150 bits) in groups of 5.
    public static func recoveryKey() -> String {
        let symbols = (0..<30).map { _ in recoveryAlphabet[SecureRandom.uniform(recoveryAlphabet.count)] }
        return stride(from: 0, to: symbols.count, by: 5)
            .map { String(symbols[$0..<($0 + 5)]) }
            .joined(separator: "-")
    }

    /// Normalises a typed recovery key (case, spaces, dashes) to its canonical form,
    /// or returns nil if it does not look like one.
    public static func normalizeRecoveryKey(_ text: String) -> String? {
        let cleaned = text.uppercased().filter { !$0.isWhitespace && $0 != "-" }
        guard cleaned.count == 30, cleaned.allSatisfy({ recoveryAlphabet.contains($0) }) else { return nil }
        let chars = Array(cleaned)
        return stride(from: 0, to: 30, by: 5).map { String(chars[$0..<($0 + 5)]) }.joined(separator: "-")
    }
}
