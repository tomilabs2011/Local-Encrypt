import AppKit
import LocalEncryptCore
import SwiftUI
import UniformTypeIdentifiers

struct KeysView: View {
    @Environment(AppModel.self) private var model
    @State private var newKeyName = ""
    @State private var showImport = false
    @State private var showAddContact = false
    @State private var deleting: StoredIdentity?
    @State private var exporting: StoredIdentity?

    var body: some View {
        Page(section: .keys) {
            InfoNote("A key pair has two halves. Your public key (lenc-pub-…) is safe to share: people use it to encrypt files that only you can open. Your private key stays in your Keychain and opens those files automatically.")

            Card(title: "My keys", systemImage: "person.crop.circle.badge.checkmark") {
                if model.identities.isEmpty {
                    Text("You don't have a key pair yet. Create one to receive encrypted files without sharing passwords.")
                        .foregroundStyle(.secondary)
                }
                ForEach(model.identities) { identity in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(identity.name).font(.headline)
                            Text(identity.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                            Spacer()
                            Menu {
                                Button("Export Private Key…") { exporting = identity }
                                Divider()
                                Button("Delete…", role: .destructive) { deleting = identity }
                            } label: { Image(systemName: "ellipsis.circle") }
                                .menuStyle(.button)
                                .buttonStyle(.borderless)
                                .frame(width: 30)
                        }
                        CopyableText(text: identity.publicKey)
                        Text("Created \(identity.created.formatted(date: .abbreviated, time: .omitted)) · share the public key above with people who should send you files.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Divider()
                }
                HStack {
                    TextField("Name for a new key, e.g. “Personal”", text: $newKeyName)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 300)
                        .onSubmit(createKey)
                    Button("Create Key Pair", action: createKey)
                        .buttonStyle(.borderedProminent)
                    Spacer()
                    Button("Import…") { showImport = true }
                }
            }

            Card(title: "Contacts", systemImage: "person.2") {
                Text("Public keys of people you send encrypted files to. Compare the fingerprint with them (e.g. by phone) to be sure the key really is theirs.")
                    .font(.callout).foregroundStyle(.secondary)
                ForEach(model.config.contacts) { contact in
                    HStack {
                        Image(systemName: "person.crop.circle")
                        VStack(alignment: .leading) {
                            Text(contact.name)
                            Text(contact.recipient?.fingerprint ?? "Invalid key")
                                .font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Copy Key") { Clipboard.copy(contact.publicKey) }
                        Button(role: .destructive) {
                            model.saveConfig { $0.contacts.removeAll { $0.id == contact.id } }
                        } label: { Image(systemName: "trash") }
                            .buttonStyle(.borderless)
                            .help("Remove contact")
                    }
                }
                Button { showAddContact = true } label: { Label("Add Contact…", systemImage: "plus") }
            }
        }
        .sheet(isPresented: $showImport) { ImportKeySheet() }
        .sheet(isPresented: $showAddContact) { AddContactSheet() }
        .sheet(item: $exporting) { ExportKeySheet(identity: $0) }
        .confirmationDialog("Delete the key “\(deleting?.name ?? "")”?", isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } })
        ) {
            Button("Delete Key", role: .destructive) {
                if let d = deleting { delete(d) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Files encrypted for this key can no longer be opened on this Mac, unless you have exported a backup of the private key.")
        }
    }

    private func createKey() {
        let name = newKeyName.trimmingCharacters(in: .whitespaces).isEmpty ? NSFullUserName() : newKeyName
        do {
            let stored = try model.identityStore.add(Identity(), name: name)
            model.reloadIdentities()
            model.record(.success, "Created key pair “\(stored.name)” (\(stored.fingerprint)).")
            model.show(.success, "Key pair created. Export a backup of the private key and keep it safe.")
            newKeyName = ""
        } catch {
            model.show(.error, LocalEncryptError.wrap(error).localizedDescription)
        }
    }

    private func delete(_ identity: StoredIdentity) {
        do {
            try model.identityStore.delete(id: identity.id)
            model.reloadIdentities()
            model.record(.warning, "Deleted key pair “\(identity.name)”.")
        } catch {
            model.show(.error, LocalEncryptError.wrap(error).localizedDescription)
        }
        deleting = nil
    }
}

private struct ImportKeySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var name = ""
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Import a Private Key").font(.title2.weight(.semibold))
            Text("Paste a private key (lenc-sec-…) or load a key backup file.")
                .foregroundStyle(.secondary)
            TextEditor(text: $text)
                .font(.body.monospaced())
                .frame(height: 90)
                .border(.separator)
            HStack {
                Button("Load File…") {
                    if let url = FilePanels.open(message: "Choose a LocalEncrypt key backup").first {
                        text = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
                    }
                }
                Spacer()
            }
            TextField("Name", text: $name).textFieldStyle(.roundedBorder)
            if let error { Text(error).foregroundStyle(.red).font(.callout) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Import") { importKeys() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(text.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 520)
    }

    private func importKeys() {
        do {
            let found = try Identity.parseAll(from: text)
            guard !found.isEmpty else {
                error = "No private key found. A private key starts with “lenc-sec-”."
                return
            }
            let existing = Set(model.identities.map(\.publicKey))
            var added = 0
            for (i, identity) in found.enumerated() where !existing.contains(identity.recipient.stringValue) {
                let n = name.isEmpty ? "Imported key" : name
                _ = try model.identityStore.add(identity, name: found.count > 1 ? "\(n) \(i + 1)" : n)
                added += 1
            }
            model.reloadIdentities()
            model.record(.success, "Imported \(added) key(s).")
            model.show(.success, added == 0 ? "That key is already in your Keychain." : "Imported \(added) key(s).")
            text = ""
            dismiss()
        } catch {
            self.error = LocalEncryptError.wrap(error).localizedDescription
        }
    }
}

private struct ExportKeySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let identity: StoredIdentity
    @State private var revealed: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Export “\(identity.name)”").font(.title2.weight(.semibold))
            InfoNote("Anyone with your private key can open every file encrypted for you. Store the backup somewhere safe — for example inside an encrypted vault, in a password manager, or printed in a safe. Never send it to anyone.", style: .danger)
            if let revealed {
                CopyableText(text: revealed)
            }
            HStack {
                Button(revealed == nil ? "Show Private Key" : "Hide") {
                    if revealed == nil { revealed = load() } else { revealed = nil }
                }
                Button("Save to File…") { save() }
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 560)
    }

    private func load() -> String? {
        do {
            return try model.identityStore.identity(id: identity.id).stringValue
        } catch {
            model.show(.error, LocalEncryptError.wrap(error).localizedDescription)
            return nil
        }
    }

    private func save() {
        guard let key = load(),
              let url = FilePanels.save(name: "\(PathSafety.sanitizedFileName(identity.name) ?? "key")-private-key.txt",
                                        message: "Save the private key backup somewhere safe.") else { return }
        let text = """
        # LocalEncrypt private key — KEEP SECRET
        # Name: \(identity.name)
        # Public key: \(identity.publicKey)
        # Fingerprint: \(identity.fingerprint)
        # Import with: LocalEncrypt › Keys & Contacts › Import, or `lenc keys import <file>`
        \(key)

        """
        // Created with owner-only permissions from the start (never briefly world-readable).
        let ok = FileManager.default.createFile(atPath: url.path, contents: Data(text.utf8),
                                                attributes: [.posixPermissions: NSNumber(value: 0o600)])
        if ok {
            model.record(.warning, "Exported the private key “\(identity.name)” to a file.")
            model.show(.success, "Saved. Keep this file safe.")
        } else {
            model.show(.error, "Could not save the key to \(url.path).")
        }
    }
}

private struct AddContactSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var key = ""

    private var recipient: Recipient? { try? Recipient(string: key.trimmingCharacters(in: .whitespacesAndNewlines)) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Add Contact").font(.title2.weight(.semibold))
            TextField("Name", text: $name).textFieldStyle(.roundedBorder)
            TextField("Public key (lenc-pub-…)", text: $key).textFieldStyle(.roundedBorder).font(.body.monospaced())
            if let r = recipient {
                Label("Fingerprint \(r.fingerprint) — check it with the person.", systemImage: "checkmark.seal.fill")
                    .foregroundStyle(.green).font(.callout)
            } else if !key.isEmpty {
                Label("That is not a valid public key.", systemImage: "xmark.octagon.fill").foregroundStyle(.red).font(.callout)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") {
                    guard let r = recipient else { return }
                    model.saveConfig { c in
                        c.contacts.removeAll { $0.publicKey == r.stringValue }
                        c.contacts.append(Contact(name: name.trimmingCharacters(in: .whitespaces), publicKey: r.stringValue))
                    }
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(recipient == nil || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(24)
        .frame(width: 520)
    }
}
