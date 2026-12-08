import Foundation
import LocalEncryptCore
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// The result of running an external tool.
public struct ProcessResult: Sendable {
    public var status: Int32
    public var stdout: Data
    public var stderr: Data

    public var stdoutString: String { String(decoding: stdout, as: UTF8.self) }
    public var stderrString: String { String(decoding: stderr, as: UTF8.self) }

    /// The most useful error text: stderr if present, otherwise the last lines of stdout.
    public var errorMessage: String {
        let err = stderrString.trimmingCharacters(in: .whitespacesAndNewlines)
        if !err.isEmpty { return err }
        let lines = stdoutString.split(whereSeparator: \.isNewline).suffix(3)
        return lines.joined(separator: " ").trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

/// Runs system tools (diskutil, hdiutil, launchctl) safely:
/// secrets are passed on standard input — never as arguments, which other users could see in `ps`.
public enum ProcessRunner {
    private static let ignoreSIGPIPE: Void = {
        _ = signal(SIGPIPE, SIG_IGN)
    }()

    private final class Box: @unchecked Sendable {
        var data = Data()
    }

    public static func run(_ executable: String, _ arguments: [String], stdin: Data? = nil,
                           timeout: TimeInterval = 300) throws -> ProcessResult {
        _ = ignoreSIGPIPE
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        var env = ProcessInfo.processInfo.environment
        env["LANG"] = "en_US.UTF-8"
        process.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        let inPipe: Pipe? = stdin == nil ? nil : Pipe()
        if let inPipe {
            process.standardInput = inPipe
        } else {
            process.standardInput = FileHandle.nullDevice
        }

        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }

        do {
            try process.run()
        } catch {
            throw LocalEncryptError.system("Could not run \(executable): \(error.localizedDescription)")
        }

        let group = DispatchGroup()
        let out = Box()
        let err = Box()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            out.data = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            err.data = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        if let inPipe, var input = stdin {
            try? inPipe.fileHandleForWriting.write(contentsOf: input)
            try? inPipe.fileHandleForWriting.close()
            input.resetBytes(in: input.startIndex..<input.endIndex)
        }

        if exited.wait(timeout: .now() + timeout) == .timedOut {
            process.terminate()
            _ = exited.wait(timeout: .now() + 5)
            throw LocalEncryptError.system("\((executable as NSString).lastPathComponent) did not finish within \(Int(timeout)) seconds.")
        }
        _ = group.wait(timeout: .now() + 10)
        return ProcessResult(status: process.terminationStatus, stdout: out.data, stderr: err.data)
    }

    /// Runs a tool and throws its error output if it fails.
    @discardableResult
    public static func check(_ executable: String, _ arguments: [String], stdin: Data? = nil,
                             timeout: TimeInterval = 300, what: String) throws -> ProcessResult {
        let r = try run(executable, arguments, stdin: stdin, timeout: timeout)
        guard r.status == 0 else {
            let msg = r.errorMessage
            throw LocalEncryptError.system(msg.isEmpty ? "\(what) failed (exit code \(r.status))." : "\(what) failed: \(msg)")
        }
        return r
    }

    /// Parses property-list output into a dictionary.
    public static func plist(_ data: Data) throws -> [String: Any] {
        guard !data.isEmpty,
              let obj = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = obj as? [String: Any] else {
            throw LocalEncryptError.system("Unexpected output from a system tool.")
        }
        return dict
    }
}
