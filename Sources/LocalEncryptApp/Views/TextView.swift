import LocalEncryptCore
import SwiftUI

/// Encrypt and decrypt short messages as copy-pasteable text blocks.
struct TextView: View {
    @Environment(AppModel.self) private var model

    enum Mode: String, CaseIterable, Identifiable {
        case encrypt, decrypt
        var id: String { rawValue }
    }

    @State private var mode: Mode = .encrypt
    @State private var input = ""
    @State private var output = ""
    @State private var usePassword = true
    @State private var password = ""
    @State private var confirmation = ""
    @State private var recipients: Set<String> = []
    @State private var working = false
    @State private var error: String?

    var body: some View {
        Page(section: .text) {
            Picker("Mode", selection: $mode) {
                Text("Encrypt a message").tag(Mode.encrypt)
                Text("Decrypt a message").tag(Mode.decrypt)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .onChange(of: mode) { _, _ in
                input = ""
                output = ""
                error = nil
            }

            Card(title: mode == .encrypt ? "Your message" : "Encrypted message", systemImage: "text.alignleft") {
                TextEditor(text: $input)
                    .font(mode == .encrypt ? .body : .body.monospaced())
                    .frame(minHeight: 140)
                    .scrollContentBackground(.hidden)
                    .padding(6)
                    .background(.background, in: RoundedRectangle(cornerRadius: 8))
                HStack {
                    Button("Paste") { input = Clipboard.string() ?? "" }
                    Button("Clear") { input = ""; output = ""; error = nil }
                    Spacer()
                    Text("\(input.utf8.count) bytes").font(.caption).foregroundStyle(.secondary)
                }
            }

            if mode == .encrypt {
                Card(title: "Who can read it?", systemImage: "person.badge.key") {
                    Picker("", selection: $usePassword) {
                        Text("Password").tag(true)
                        Text("For people (public keys)").tag(false)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    if usePassword {
                        NewPasswordFields(password: $password, confirmation: $confirmation)
                        Text("Share the password with the recipient in a different way than the message itself, e.g. in person or by phone.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        RecipientPicker(selected: $recipients)
                    }
                }
            } else {
                Card(title: "Unlock", systemImage: "key") {
                    UnlockPasswordField(title: "Password (leave empty to use your private keys)", text: $password) { run() }
                    Text("Your private keys from Keychain are always tried.").font(.caption).foregroundStyle(.secondary)
                }
            }

            HStack {
                if let error {
                    Label(error, systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                }
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button {
                    run()
                } label: {
                    Label(mode == .encrypt ? "Encrypt Message" : "Decrypt Message",
                          systemImage: mode == .encrypt ? "lock.fill" : "lock.open.fill")
                }
                .controlSize(.large)
                .buttonStyle(.borderedProminent)
                .disabled(!canRun || working)
            }

            if !output.isEmpty {
                Card(title: mode == .encrypt ? "Encrypted — paste this anywhere" : "Decrypted message", systemImage: "doc.plaintext") {
                    ScrollView {
                        Text(output)
                            .font(mode == .encrypt ? .body.monospaced() : .body)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(minHeight: 100, maxHeight: 260)
                    HStack {
                        Button {
                            Clipboard.copy(output, sensitive: mode == .decrypt)
                            model.show(.success, "Copied to the clipboard.")
                        } label: { Label("Copy", systemImage: "doc.on.doc") }
                        if mode == .encrypt {
                            ShareLink(item: output) { Label("Share…", systemImage: "square.and.arrow.up") }
                        }
                        Spacer()
                    }
                    if mode == .decrypt {
                        Text("Copied secrets are marked as confidential so clipboard history apps ignore them.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private var canRun: Bool {
        guard !input.isEmpty else { return false }
        if mode == .decrypt { return true }
        if usePassword { return NewPasswordFields.isAcceptable(password: password, confirmation: confirmation) }
        return !recipients.isEmpty
    }

    private func run() {
        guard canRun else { return }
        error = nil
        working = true
        let text = input
        let mode = self.mode
        let pw = password
        let usePw = usePassword
        let keys = recipients
        let identities = model.allIdentities()
        let prefs = model.preferences
        Task.detached(priority: .userInitiated) {
            do {
                let result: String
                if mode == .encrypt {
                    var options = EncryptionOptions(strength: prefs.keyStrength, cipher: prefs.cipher)
                    if usePw {
                        options.passwords = [PasswordCredential(pw)]
                    } else {
                        options.recipients = try keys.sorted().map { try Recipient(string: $0) }
                    }
                    result = try LocalEncryptor.encrypt(text: text, options: options)
                } else {
                    let creds = DecryptionCredentials(passwords: pw.isEmpty ? [] : [pw], identities: identities)
                    result = try LocalEncryptor.decrypt(text: text, credentials: creds)
                }
                await MainActor.run {
                    output = result
                    working = false
                }
            } catch {
                let message = LocalEncryptError.wrap(error).localizedDescription
                await MainActor.run {
                    self.error = message
                    working = false
                }
            }
        }
    }
}
