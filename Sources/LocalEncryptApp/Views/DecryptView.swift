import AppKit
import LocalEncryptCore
import SwiftUI

struct DecryptView: View {
    @Environment(AppModel.self) private var model

    struct Item: Identifiable, Hashable {
        var id: URL { url }
        let url: URL
        let info: FileInfo?
        let error: String?

        static func == (a: Item, b: Item) -> Bool { a.url == b.url }
        func hash(into h: inout Hasher) { h.combine(url) }

        var needsPassword: Bool { info?.slots.contains { $0.kind == .password } ?? false }
        var hasKeyFileSlot: Bool { info?.slots.contains { $0.kind == .keyFile } ?? false }
        var hasRecipientSlot: Bool { info?.slots.contains { $0.kind == .recipient } ?? false }
        var requiresKeyFile: Bool { info?.slots.contains(where: \.requiresKeyFile) ?? false }
    }

    @State private var items: [Item] = []
    @State private var password = ""
    @State private var keyFileURL: URL?
    @State private var useMyKeys = true
    @State private var outputFolder: URL?
    @State private var keepBoth = true
    @State private var deleteEncrypted = false
    @State private var openAfter = true

    var body: some View {
        Page(section: .decrypt) {
            DropZone(title: "Drop .lenc files to decrypt",
                     subtitle: "The original file or folder is restored with its real name.\nYour keys are tried automatically.",
                     symbol: "lock.open",
                     allowsDirectories: false) { urls in add(urls) }

            if !items.isEmpty {
                Card(title: "Files", systemImage: "doc.on.doc") {
                    ForEach(items) { item in
                        HStack(alignment: .top) {
                            Image(systemName: item.error == nil ? "lock.doc.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(item.error == nil ? Color.accentColor : .orange)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.url.lastPathComponent).lineLimit(1).truncationMode(.middle)
                                if let error = item.error {
                                    Text(error).font(.caption).foregroundStyle(.orange)
                                } else if let info = item.info {
                                    Text(describe(info)).font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button {
                                items.removeAll { $0.url == item.url }
                            } label: { Image(systemName: "xmark.circle.fill") }
                                .buttonStyle(.borderless)
                        }
                    }
                }

                Card(title: "Unlock", systemImage: "key") {
                    if needsPassword {
                        UnlockPasswordField(title: "Password or recovery key", text: $password) { if canStart { start() } }
                    }
                    if needsKeyFile || hasKeyFileSlot {
                        KeyFilePicker(url: $keyFileURL)
                        if needsKeyFile {
                            Text("At least one file needs its key file together with the password.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if hasRecipientSlot {
                        Toggle("Use my private keys (\(model.identities.count) in Keychain)", isOn: $useMyKeys)
                        if model.identities.isEmpty {
                            Text("Some files were encrypted for people's public keys, but you have no private key yet. Import yours in Keys & Contacts.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }

                Card(title: "Options", systemImage: "slider.horizontal.3") {
                    HStack {
                        Text("Save to:")
                        Text(outputFolder?.path ?? "Same folder as each encrypted file")
                            .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        if outputFolder != nil { Button("Reset") { outputFolder = nil }.buttonStyle(.link) }
                        Button("Choose…") { outputFolder = FilePanels.chooseFolder(message: "Where should the decrypted files be saved?") }
                    }
                    Toggle("If a file with the same name exists, keep both (otherwise stop)", isOn: $keepBoth)
                    Toggle("Show the decrypted file in Finder when done", isOn: $openAfter)
                    Toggle("Move the encrypted file to the Trash after decrypting", isOn: $deleteEncrypted)
                }

                HStack {
                    Button("Check Only") { start(verifyOnly: true) }
                        .help("Checks that the files can be unlocked and are intact, without writing anything.")
                        .disabled(!canStart)
                    Spacer()
                    Button {
                        start()
                    } label: {
                        Label(items.count > 1 ? "Decrypt \(items.count) Files" : "Decrypt", systemImage: "lock.open.fill")
                            .frame(minWidth: 120)
                    }
                    .controlSize(.large)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canStart)
                }
            } else {
                InfoNote("Tip: you can also double-click a .lenc file in Finder, or right-click it and choose Services › Decrypt with LocalEncrypt.", style: .tip)
            }

            JobList(kind: .decrypt)
            JobList(kind: .verify)
        }
        .onAppear(perform: consumePending)
        .onChange(of: model.pendingDecrypt) { _, _ in consumePending() }
    }

    private var valid: [Item] { items.filter { $0.info != nil } }
    private var needsPassword: Bool { valid.contains(where: \.needsPassword) }
    private var needsKeyFile: Bool { valid.contains(where: \.requiresKeyFile) }
    private var hasKeyFileSlot: Bool { valid.contains(where: \.hasKeyFileSlot) }
    private var hasRecipientSlot: Bool { valid.contains(where: \.hasRecipientSlot) }

    private var canStart: Bool {
        guard !valid.isEmpty else { return false }
        return !password.isEmpty || keyFileURL != nil || (useMyKeys && !model.identities.isEmpty)
    }

    private func describe(_ info: FileInfo) -> String {
        var parts: [String] = []
        let kinds = Set(info.slots.compactMap(\.kind))
        if kinds.contains(.password) { parts.append("password") }
        if kinds.contains(.keyFile) { parts.append("key file") }
        if kinds.contains(.recipient) {
            let n = info.slots.filter { $0.kind == .recipient }.count
            parts.append("\(n) recipient\(n == 1 ? "" : "s")")
        }
        var text = "Opens with: " + (parts.isEmpty ? "unknown method" : parts.joined(separator: " or "))
        if let size = info.approximatePayloadSize { text += " · about \(size.fileSize)" }
        return text
    }

    private func consumePending() {
        guard !model.pendingDecrypt.isEmpty else { return }
        add(model.pendingDecrypt)
        model.pendingDecrypt = []
    }

    private func add(_ urls: [URL]) {
        for url in urls where !items.contains(where: { $0.url == url }) {
            do {
                items.append(Item(url: url, info: try LocalEncryptor.inspect(url), error: nil))
            } catch {
                items.append(Item(url: url, info: nil, error: LocalEncryptError.wrap(error).localizedDescription))
            }
        }
    }

    private func credentials() throws -> DecryptionCredentials {
        var creds = DecryptionCredentials()
        if !password.isEmpty { creds.passwords = [password] }
        if let keyFileURL { creds.keyFiles = [try KeyFile(url: keyFileURL)] }
        if useMyKeys && hasRecipientSlot { creds.identities = model.allIdentities() }
        return creds
    }

    private func start(verifyOnly: Bool = false) {
        let creds: DecryptionCredentials
        do {
            creds = try credentials()
        } catch {
            model.show(.error, LocalEncryptError.wrap(error).localizedDescription)
            return
        }
        let folder = outputFolder
        let conflict: ConflictPolicy = keepBoth ? .keepBoth : .fail
        let trash = deleteEncrypted
        let reveal = openAfter
        for item in valid {
            let url = item.url
            if verifyOnly {
                model.runJob(kind: .verify, title: "Check “\(url.lastPathComponent)”") { control in
                    let meta = try LocalEncryptor.verify(url, credentials: creds, control: control)
                    return (nil, "Intact and unlockable. Contains \(meta.kind.rawValue) “\(meta.safeName ?? "unnamed")”.")
                }
            } else {
                model.runJob(kind: .decrypt, title: "Decrypt “\(url.lastPathComponent)”", onSuccess: {
                    items.removeAll { $0.url == url }
                    if items.isEmpty { password = "" }
                }) { control in
                    let result = try LocalEncryptor.decrypt(url, into: folder, credentials: creds, conflict: conflict, control: control)
                    var detail = "Restored “\(result.output.lastPathComponent)”."
                    if trash {
                        do {
                            try FileManager.default.trashItem(at: url, resultingItemURL: nil)
                            detail += " Encrypted file moved to the Trash."
                        } catch {
                            detail += " Could not move the encrypted file to the Trash."
                        }
                    }
                    if reveal {
                        let out = result.output
                        DispatchQueue.main.async { NSWorkspace.shared.activateFileViewerSelecting([out]) }
                    }
                    return (result.output, detail)
                }
            }
        }
    }
}
