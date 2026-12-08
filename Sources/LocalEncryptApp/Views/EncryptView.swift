import AppKit
import LocalEncryptCore
import SwiftUI

struct EncryptView: View {
    @Environment(AppModel.self) private var model

    enum Method: String, CaseIterable, Identifiable {
        case password, people
        var id: String { rawValue }
        var title: String { self == .password ? "Password" : "For people (public keys)" }
    }

    @State private var files: [URL] = []
    @State private var method: Method = .password
    @State private var password = ""
    @State private var confirmation = ""
    @State private var recipients: Set<String> = []
    @State private var useKeyFile = false
    @State private var keyFileURL: URL?
    @State private var addRecoveryKey = false
    @State private var recoveryKey = ""
    @State private var recoveryKeySaved = false
    @State private var hideName = false
    @State private var deleteOriginals = false
    @State private var strength: KeyStrength = .standard
    @State private var cipher: CipherSuite = .aes256gcm
    @State private var outputFolder: URL?
    @State private var keepBoth = true
    @State private var allowWeak = false
    @State private var confirmDelete = false
    @State private var loadedDefaults = false

    var body: some View {
        Page(section: .encrypt) {
            DropZone(title: "Drop files or folders to encrypt",
                     subtitle: "Each item becomes one .lenc file next to the original.\nFolders are packed into a single encrypted file.",
                     symbol: "lock.doc") { urls in add(urls) }

            if !files.isEmpty {
                Card(title: "\(files.count) item\(files.count == 1 ? "" : "s") to encrypt", systemImage: "doc.on.doc") {
                    FileChips(urls: $files)
                }
            }

            Card(title: "Who can open it?", systemImage: "person.badge.key") {
                Picker("Unlock with", selection: $method) {
                    ForEach(Method.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                switch method {
                case .password:
                    Text("Anyone who knows the password can open the file. Choose a long password — a short one can be guessed.")
                        .font(.callout).foregroundStyle(.secondary)
                    NewPasswordFields(password: $password, confirmation: $confirmation, allowWeak: allowWeak)
                    Toggle("Also require a key file", isOn: $useKeyFile)
                        .help("Two-factor: the file can only be opened with the password AND the key file together.")
                    if useKeyFile {
                        KeyFilePicker(url: $keyFileURL)
                        InfoNote("Keep a backup of the key file. Without it, the password alone cannot open the file.", style: .warning)
                    }
                case .people:
                    Text("Only the people you choose can open the file, using their own private key. No password needs to be shared.")
                        .font(.callout).foregroundStyle(.secondary)
                    RecipientPicker(selected: $recipients)
                }

                Divider()
                Toggle(isOn: $addRecoveryKey) {
                    VStack(alignment: .leading) {
                        Text("Add a recovery key")
                        Text("A second, random key you can print and store safely in case you forget the password.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                .onChange(of: addRecoveryKey) { _, on in
                    if on && recoveryKey.isEmpty { recoveryKey = PasswordGenerator.recoveryKey() }
                    recoveryKeySaved = false
                }
                if addRecoveryKey {
                    CopyableText(text: recoveryKey)
                    HStack {
                        Button("Print…") { printRecoveryKey() }
                        Button("New Key") { recoveryKey = PasswordGenerator.recoveryKey(); recoveryKeySaved = false }
                    }
                    Toggle("I have written down or saved this recovery key", isOn: $recoveryKeySaved)
                }
            }

            Card(title: "Options", systemImage: "slider.horizontal.3") {
                Toggle(isOn: $hideName) {
                    VStack(alignment: .leading) {
                        Text("Hide the file name")
                        Text("The encrypted file gets a random name; the real name is restored when it is decrypted.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Toggle(isOn: $deleteOriginals) {
                    VStack(alignment: .leading) {
                        Text("Securely delete the originals afterwards")
                        Text("Only after the encrypted copy has been fully re-read and verified.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                HStack {
                    Text("Save to:")
                    Text(outputFolder?.path ?? "Same folder as each original")
                        .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    if outputFolder != nil { Button("Reset") { outputFolder = nil }.buttonStyle(.link) }
                    Button("Choose…") { outputFolder = FilePanels.chooseFolder(message: "Where should the encrypted files be saved?") }
                }
                Toggle("If a file with the same name exists, keep both (otherwise stop)", isOn: $keepBoth)

                DisclosureGroup("Advanced") {
                    VStack(alignment: .leading, spacing: 10) {
                        Picker("Password hardening", selection: $strength) {
                            ForEach(KeyStrength.allCases) { Text($0.displayName).tag($0) }
                        }
                        Text(strength.explanation).font(.caption).foregroundStyle(.secondary)
                        Picker("Cipher", selection: $cipher) {
                            ForEach(CipherSuite.allCases) { Text($0.displayName).tag($0) }
                        }
                        Text("Both are modern, authenticated ciphers. AES-256-GCM is hardware-accelerated on every Mac.")
                            .font(.caption).foregroundStyle(.secondary)
                        Toggle("Allow weak passwords (not recommended)", isOn: $allowWeak)
                    }
                    .padding(.top, 6)
                }
            }

            HStack {
                Spacer()
                if let reason = blockedReason {
                    Text(reason).font(.callout).foregroundStyle(.secondary)
                }
                Button {
                    if deleteOriginals { confirmDelete = true } else { start() }
                } label: {
                    Label(files.count > 1 ? "Encrypt \(files.count) Items" : "Encrypt", systemImage: "lock.fill")
                        .frame(minWidth: 120)
                }
                .controlSize(.large)
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(blockedReason != nil)
            }

            JobList(kind: .encrypt)
        }
        .confirmationDialog("Delete the originals after encrypting?", isPresented: $confirmDelete) {
            Button("Encrypt and Delete Originals", role: .destructive) { start() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Each original is overwritten and removed only after its encrypted copy has been verified. This cannot be undone — make sure you will remember how to unlock the files.")
        }
        .onAppear {
            if !loadedDefaults {
                loadedDefaults = true
                let prefs = model.preferences
                hideName = prefs.hideFileNames
                deleteOriginals = prefs.deleteOriginalsAfterEncrypting
                strength = prefs.keyStrength
                cipher = prefs.cipher
            }
            consumePending()
        }
        .onChange(of: model.pendingEncrypt) { _, _ in consumePending() }
    }

    private func consumePending() {
        guard !model.pendingEncrypt.isEmpty else { return }
        add(model.pendingEncrypt)
        model.pendingEncrypt = []
    }

    private func add(_ urls: [URL]) {
        for url in urls where !files.contains(url) {
            files.append(url)
        }
    }

    private var blockedReason: String? {
        if files.isEmpty { return "Add files or folders first." }
        switch method {
        case .password:
            if password.isEmpty { return "Enter a password." }
            if !NewPasswordFields.isAcceptable(password: password, confirmation: confirmation, allowWeak: allowWeak) {
                return password == confirmation ? "Choose a stronger password." : "Confirm the password."
            }
            if useKeyFile && keyFileURL == nil { return "Choose a key file." }
        case .people:
            if recipients.isEmpty { return "Choose at least one person." }
        }
        if addRecoveryKey && !recoveryKeySaved { return "Confirm you saved the recovery key." }
        return nil
    }

    private func buildOptions() throws -> EncryptionOptions {
        var options = EncryptionOptions(strength: strength, cipher: cipher)
        options.enforcePasswordPolicy = !allowWeak
        switch method {
        case .password:
            var keyFile: KeyFile?
            if useKeyFile, let keyFileURL { keyFile = try KeyFile(url: keyFileURL) }
            options.passwords.append(PasswordCredential(password, keyFile: keyFile))
        case .people:
            options.recipients = try recipients.sorted().map { try Recipient(string: $0) }
        }
        if addRecoveryKey {
            options.passwords.append(PasswordCredential(recoveryKey))
            options.enforcePasswordPolicy = false // the recovery key is random and long; user password checked above
        }
        return options
    }

    private func start() {
        let options: EncryptionOptions
        do {
            options = try buildOptions()
        } catch {
            model.show(.error, LocalEncryptError.wrap(error).localizedDescription)
            return
        }
        let items = files
        let hide = hideName
        let delete = deleteOriginals
        let folder = outputFolder
        let conflict: ConflictPolicy = keepBoth ? .keepBoth : .fail
        for item in items {
            let title = "Encrypt “\(item.lastPathComponent)”"
            model.runJob(kind: .encrypt, title: title) { control in
                let output = folder.map { $0.appendingPathComponent(LocalEncryptor.encryptedName(for: item, hideName: hide)) }
                if delete {
                    let result = try LocalEncryptor.encryptAndVerify(item, to: output, options: options, hideName: hide,
                                                                     conflict: conflict, control: control)
                    try SecureDelete.remove(item)
                    return (result.output, "Saved as \(result.output.lastPathComponent) (\(result.encryptedBytes.fileSize)); original verified and deleted.")
                } else {
                    let result = try LocalEncryptor.encrypt(item, to: output, options: options, hideName: hide,
                                                            conflict: conflict, control: control)
                    var detail = "Saved as \(result.output.lastPathComponent) (\(result.encryptedBytes.fileSize))."
                    if !result.skipped.isEmpty {
                        detail += " Skipped \(result.skipped.count) special item(s) such as sockets."
                    }
                    return (result.output, detail)
                }
            }
        }
        files = []
        if method == .password {
            password = ""
            confirmation = ""
        }
        recoveryKey = ""
        addRecoveryKey = false
        recoveryKeySaved = false
    }

    private func printRecoveryKey() {
        let text = """
        LocalEncrypt recovery key

        \(recoveryKey)

        This key opens the files it was created for, instead of their password.
        Keep it somewhere safe and private. Created \(Date().formatted(date: .long, time: .shortened)).
        """
        let view = NSTextView(frame: NSRect(x: 0, y: 0, width: 480, height: 300))
        view.string = text
        view.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        let info = NSPrintInfo.shared
        info.isVerticallyCentered = false
        NSPrintOperation(view: view, printInfo: info).run()
    }
}
