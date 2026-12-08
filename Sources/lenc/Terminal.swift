import Foundation
import LocalEncryptCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Terminal output helpers: colours (respecting NO_COLOR and non-TTY output),
/// hidden password prompts and a progress line.
enum Term {
    static let stdoutIsTTY = isatty(STDOUT_FILENO) == 1
    static let stderrIsTTY = isatty(STDERR_FILENO) == 1
    static let stdinIsTTY = isatty(STDIN_FILENO) == 1
    static let colorEnabled = stderrIsTTY && ProcessInfo.processInfo.environment["NO_COLOR"] == nil
        && ProcessInfo.processInfo.environment["TERM"] != "dumb"

    enum Style: String {
        case bold = "1", dim = "2", red = "31", green = "32", yellow = "33", blue = "34", magenta = "35", cyan = "36"
    }

    static func style(_ text: String, _ styles: Style..., forStdout: Bool = true) -> String {
        let enabled = forStdout ? (stdoutIsTTY && colorEnabled) : colorEnabled
        guard enabled, !styles.isEmpty else { return text }
        return "\u{1B}[" + styles.map(\.rawValue).joined(separator: ";") + "m" + text + "\u{1B}[0m"
    }

    /// Normal output (stdout).
    static func out(_ text: String = "") {
        print(text)
    }

    /// Diagnostics and progress (stderr), so stdout stays clean for piping.
    static func info(_ text: String) {
        FileHandle.standardError.write(Data((text + "\n").utf8))
    }

    static func success(_ text: String) {
        info(style("✔ ", .green, forStdout: false) + text)
    }

    static func warn(_ text: String) {
        info(style("! ", .yellow, .bold, forStdout: false) + text)
    }

    static func error(_ text: String) {
        info(style("✖ Error: ", .red, .bold, forStdout: false) + text)
    }

    // MARK: Secret input

    private static var savedTermios = termios()
    private static var ttyFD: Int32 = -1

    /// Reads a line from the terminal without echoing it.
    static func readSecret(_ prompt: String) throws -> String {
        guard let tty = fopen("/dev/tty", "r+") else {
            throw LocalEncryptError.invalidParameter("No terminal is available to ask for a password. Use --password-stdin or --password-file.")
        }
        defer { fclose(tty) }
        let fd = fileno(tty)
        fputs(prompt, tty)
        fflush(tty)

        var old = termios()
        let haveTermios = tcgetattr(fd, &old) == 0
        if haveTermios {
            savedTermios = old
            ttyFD = fd
            _ = signal(SIGINT) { _ in
                if Term.ttyFD >= 0 { _ = tcsetattr(Term.ttyFD, TCSAFLUSH, &Term.savedTermios) }
                _exit(130)
            }
            var noEcho = old
            noEcho.c_lflag &= ~tcflag_t(ECHO)
            _ = tcsetattr(fd, TCSAFLUSH, &noEcho)
        }
        defer {
            if haveTermios {
                _ = tcsetattr(fd, TCSAFLUSH, &old)
                ttyFD = -1
                _ = signal(SIGINT, SIG_DFL)
            }
            fputs("\n", tty)
            fflush(tty)
        }

        var line: UnsafeMutablePointer<CChar>?
        var capacity = 0
        let count = getline(&line, &capacity, tty)
        defer {
            if let line {
                memset(line, 0, capacity)
                free(line)
            }
        }
        guard count > 0, let line else {
            throw LocalEncryptError.cancelled
        }
        var text = String(cString: line)
        while text.hasSuffix("\n") || text.hasSuffix("\r") { text.removeLast() }
        return text
    }

    /// Asks for a new password twice, shows its strength and enforces the policy.
    static func readNewPassword(_ what: String = "password", allowWeak: Bool = false) throws -> String {
        for attempt in 1...3 {
            let first = try readSecret("Choose a \(what): ")
            if first.isEmpty {
                warn("The \(what) must not be empty.")
                continue
            }
            let strength = PasswordStrength.evaluate(first)
            info("  Strength: \(strengthLabel(strength))")
            if !allowWeak {
                do {
                    try PasswordPolicy.check(first)
                } catch {
                    warn(error.localizedDescription + (attempt < 3 ? " Please try again." : ""))
                    continue
                }
            }
            for tip in strength.feedback.prefix(1) where strength.level < .strong {
                info(style("  Tip: ", .dim, forStdout: false) + tip)
            }
            let second = try readSecret("Repeat the \(what): ")
            if first == second { return first }
            warn("The two entries did not match." + (attempt < 3 ? " Please try again." : ""))
        }
        throw LocalEncryptError.invalidParameter("No \(what) was set.")
    }

    static func strengthLabel(_ s: PasswordStrength) -> String {
        let bar = String(repeating: "■", count: s.level.rawValue + 1) + String(repeating: "□", count: 4 - s.level.rawValue)
        let colored: String
        switch s.level {
        case .veryWeak, .weak: colored = style(bar + " " + s.level.label, .red, forStdout: false)
        case .fair: colored = style(bar + " " + s.level.label, .yellow, forStdout: false)
        case .strong, .veryStrong: colored = style(bar + " " + s.level.label, .green, forStdout: false)
        }
        return colored + style(String(format: " (~%.0f bits)", s.bits), .dim, forStdout: false)
    }

    /// Asks a yes/no question on the terminal. Returns `defaultAnswer` when not interactive.
    static func confirm(_ question: String, defaultAnswer: Bool = false) -> Bool {
        guard let tty = fopen("/dev/tty", "r+") else { return defaultAnswer }
        defer { fclose(tty) }
        fputs(question + (defaultAnswer ? " [Y/n] " : " [y/N] "), tty)
        fflush(tty)
        var line: UnsafeMutablePointer<CChar>?
        var capacity = 0
        let n = getline(&line, &capacity, tty)
        defer { free(line) }
        guard n > 0, let line else { return defaultAnswer }
        let answer = String(cString: line).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if answer.isEmpty { return defaultAnswer }
        return answer == "y" || answer == "yes"
    }

    /// Requires the user to type an exact word (for destructive operations).
    static func confirmTyping(_ word: String, question: String) -> Bool {
        guard let tty = fopen("/dev/tty", "r+") else { return false }
        defer { fclose(tty) }
        fputs(question + "\nType \(word) to continue: ", tty)
        fflush(tty)
        var line: UnsafeMutablePointer<CChar>?
        var capacity = 0
        let n = getline(&line, &capacity, tty)
        defer { free(line) }
        guard n > 0, let line else { return false }
        return String(cString: line).trimmingCharacters(in: .whitespacesAndNewlines) == word
    }

    // MARK: Formatting

    static func bytes(_ n: Int64) -> String {
        let f = ByteCountFormatter()
        f.countStyle = .file
        return f.string(fromByteCount: n)
    }

    static func bytes(_ n: UInt64) -> String {
        bytes(Int64(clamping: n))
    }
}

/// A single-line progress display on stderr (only when stderr is a terminal).
final class ProgressLine: @unchecked Sendable {
    private let label: String
    private let start = Date()
    private let enabled: Bool
    private let lock = NSLock()
    private var lastWidth = 0

    init(_ label: String, quiet: Bool = false) {
        self.label = label
        self.enabled = Term.stderrIsTTY && !quiet
    }

    func makeControl() -> OperationControl {
        OperationControl { [weak self] done, total in self?.update(done: done, total: total) }
    }

    func update(done: Int64, total: Int64) {
        guard enabled else { return }
        lock.lock()
        defer { lock.unlock() }
        let elapsed = max(Date().timeIntervalSince(start), 0.001)
        let rate = Double(done) / elapsed
        var line = "  " + label
        if total > 0 {
            let fraction = min(1, Double(done) / Double(total))
            let width = 24
            let filled = Int(fraction * Double(width))
            line += "  [" + String(repeating: "█", count: filled) + String(repeating: "░", count: width - filled) + "]"
            line += String(format: " %3.0f%%", fraction * 100)
            line += "  " + Term.bytes(done) + " / " + Term.bytes(total)
        } else {
            line += "  " + Term.bytes(done)
        }
        if elapsed > 1 { line += "  " + Term.bytes(Int64(rate)) + "/s" }
        let pad = max(0, lastWidth - line.count)
        lastWidth = line.count
        FileHandle.standardError.write(Data(("\r" + line + String(repeating: " ", count: pad)).utf8))
    }

    func finish() {
        guard enabled else { return }
        lock.lock()
        defer { lock.unlock() }
        FileHandle.standardError.write(Data(("\r" + String(repeating: " ", count: lastWidth) + "\r").utf8))
        lastWidth = 0
    }
}
