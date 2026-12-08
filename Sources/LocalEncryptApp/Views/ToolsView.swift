import AppKit
import LocalEncryptCore
import SwiftUI

struct ToolsView: View {
    var body: some View {
        Page(section: .tools) {
            PasswordGeneratorCard()
            InspectCard()
            ChangePasswordCard()
            ShredCard()
            KeyFileCard()
        }
    }
}

// MARK: - Password generator

private struct PasswordGeneratorCard: View {
    @State private var options = PasswordGenerator.Options()
    @State private var length = 20.0
    @State private var password = PasswordGenerator.generate()

    var body: some View {
        Card(title: "Password generator", systemImage: "die.face.5") {
            CopyableText(text: password)
            StrengthMeter(strength: PasswordStrength.evaluate(password))
            HStack {
                Text("Length")
                Slider(value: $length, in: 8...64, step: 1)
                Text("\(Int(length))").monospacedDigit().frame(width: 28)
            }
            HStack(spacing: 16) {
                Toggle("a–z", isOn: $options.lowercase)
                Toggle("A–Z", isOn: $options.uppercase)
                Toggle("0–9", isOn: $options.digits)
                Toggle("!#$", isOn: $options.symbols)
                Toggle("Avoid look-alikes (0/O, 1/l)", isOn: $options.avoidAmbiguous)
            }
            .toggleStyle(.checkbox)
            HStack {
                Button { regenerate() } label: { Label("Generate", systemImage: "arrow.clockwise") }
                Button("Recovery Key") { password = PasswordGenerator.recoveryKey() }
                    .help("A 30-character key that is easy to write down and type (150 bits).")
            }
        }
        .onChange(of: length) { _, _ in regenerate() }
        .onChange(of: options) { _, _ in regenerate() }
    }

    private func regenerate() {
        options.length = Int(length)
        if !(options.lowercase || options.uppercase || options.digits || options.symbols) { options.lowercase = true }
        password = PasswordGenerator.generate(options)
    }
}

// MARK: - Inspect

private struct InspectCard: View {
    @State private var url: URL?
    @State private var info: FileInfo?
    @State private var error: String?

    var body: some View {
        Card(title: "Inspect an encrypted file", systemImage: "doc.text.magnifyingglass") {
            Text("Shows how a .lenc file is protected, without unlocking it.")
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                Button("Choose File…") {
                    if let u = FilePanels.open(types: [.lenc, .data]).first { inspect(u) }
                }
                if let url { Text(url.lastPathComponent).lineLimit(1).truncationMode(.middle) }
            }
            .dropDestination(for: URL.self) { urls, _ in
                guard let u = urls.first else { return false }
                inspect(u)
                return true
            }
            if let error { Text(error).foregroundStyle(.red).font(.callout) }
            if let info {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 4) {
                    GridRow { Text("Format").foregroundStyle(.secondary); Text("LocalEncrypt v\(info.version)") }
                    GridRow { Text("Cipher").foregroundStyle(.secondary); Text(info.cipher.displayName) }
                    GridRow { Text("Chunk size").foregroundStyle(.secondary); Text(Int64(info.chunkSize).fileSize) }
                    if let size = info.approximatePayloadSize {
                        GridRow { Text("Contents").foregroundStyle(.secondary); Text("about \(size.fileSize)") }
                    }
                    ForEach(Array(info.slots.enumerated()), id: \.offset) { i, slot in
                        GridRow {
                            Text("Unlock #\(i + 1)").foregroundStyle(.secondary)
                            Text(slot.summary).textSelection(.enabled)
                        }
                    }
                }
                .font(.callout)
            }
        }
    }

    private func inspect(_ u: URL) {
        url = u
        do {
            info = try LocalEncryptor.inspect(u)
            error = nil
        } catch {
            info = nil
            self.error = LocalEncryptError.wrap(error).localizedDescription
        }
    }
}

// MARK: - Change password (rekey)

private struct ChangePasswordCard: View {
    @Environment(AppModel.self) private var model
    @State private var url: URL?
    @State private var current = ""
    @State private var newPassword = ""
    @State private var confirmation = ""
    @State private var working = false

    var body: some View {
        Card(title: "Change the password of an encrypted file", systemImage: "key.viewfinder") {
            Text("Replaces every way of unlocking the file with the new password. Quick, even for large files: the contents are not re-encrypted.")
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                Button("Choose File…") { url = FilePanels.open(types: [.lenc, .data]).first }
                if let url { Text(url.lastPathComponent).lineLimit(1).truncationMode(.middle) }
            }
            if url != nil {
                UnlockPasswordField(title: "Current password (or leave empty to use your keys)", text: $current)
                NewPasswordFields(password: $newPassword, confirmation: $confirmation)
                HStack {
                    Spacer()
                    if working { ProgressView().controlSize(.small) }
                    Button("Change Password") { run() }
                        .disabled(working || !NewPasswordFields.isAcceptable(password: newPassword, confirmation: confirmation))
                }
                Text("Note: anyone who already opened the file with the old password could have kept its key. To fully revoke access, decrypt and encrypt it again.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func run() {
        guard let url else { return }
        working = true
        let creds = DecryptionCredentials(passwords: current.isEmpty ? [] : [current], identities: model.allIdentities())
        var add = EncryptionOptions(strength: model.preferences.keyStrength)
        add.passwords = [PasswordCredential(newPassword)]
        let options = add
        Task.detached(priority: .userInitiated) {
            do {
                try LocalEncryptor.rekey(url, credentials: creds, add: options, replaceAll: true)
                await MainActor.run {
                    AppModel.shared.show(.success, "Password changed.")
                    AppModel.shared.record(.success, "Changed the password of “\(url.lastPathComponent)”.")
                    current = ""; newPassword = ""; confirmation = ""; self.url = nil
                    working = false
                }
            } catch {
                let message = LocalEncryptError.wrap(error).localizedDescription
                await MainActor.run {
                    AppModel.shared.show(.error, message)
                    working = false
                }
            }
        }
    }
}

// MARK: - Shred

private struct ShredCard: View {
    @Environment(AppModel.self) private var model
    @State private var files: [URL] = []
    @State private var confirm = false

    var body: some View {
        Card(title: "Securely delete files", systemImage: "flame") {
            Text("Overwrites files with random data before deleting them, so they are not recoverable with ordinary undelete tools.")
                .font(.callout).foregroundStyle(.secondary)
            InfoNote("On SSDs and APFS, the system may keep old copies of data elsewhere (wear levelling, snapshots), so no tool can guarantee erasure. The real protection is to keep sensitive files encrypted from the start — FileVault plus LocalEncrypt.", style: .warning)
            FileChips(urls: $files)
            HStack {
                Button("Choose Files…") {
                    files.append(contentsOf: FilePanels.open(files: true, directories: true, multiple: true))
                }
                Spacer()
                Button("Delete Securely…", role: .destructive) { confirm = true }
                    .disabled(files.isEmpty)
            }
            JobList(kind: .shred)
        }
        .confirmationDialog("Permanently delete \(files.count) item(s)?", isPresented: $confirm) {
            Button("Delete Permanently", role: .destructive) { run() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This cannot be undone. The items do not go to the Trash.")
        }
    }

    private func run() {
        for url in files {
            model.runJob(kind: .shred, title: "Delete “\(url.lastPathComponent)”") { control in
                try SecureDelete.remove(url, control: control)
                return (nil, "Overwritten and deleted.")
            }
        }
        files = []
    }
}

// MARK: - Key files

private struct KeyFileCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Card(title: "Create a key file", systemImage: "key.horizontal") {
            Text("A key file is a small file of random data that works like a second password. Keep it on a USB stick: files that need it cannot be opened without it. Any file can be a key file, as long as it never changes.")
                .font(.callout).foregroundStyle(.secondary)
            Button("Create Key File…") {
                guard let url = FilePanels.save(name: "LocalEncrypt.key", message: "Save the new key file. Keep a backup!") else { return }
                let ok = FileManager.default.createFile(atPath: url.path, contents: KeyFile.generate(),
                                                        attributes: [.posixPermissions: NSNumber(value: 0o600)])
                if ok {
                    model.show(.success, "Key file created. Keep a backup somewhere safe.")
                    model.record(.info, "Created key file “\(url.lastPathComponent)”.")
                } else {
                    model.show(.error, "Could not create the key file.")
                }
            }
        }
    }
}
