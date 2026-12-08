import AppKit
import LocalEncryptCore
import LocalEncryptSystem
import SwiftUI

struct VaultsView: View {
    @Environment(AppModel.self) private var model
    @State private var showCreate = false
    @State private var passwordRequest: PasswordRequest?
    @State private var removing: VaultRecord?

    var body: some View {
        Page(section: .vaults) {
            InfoNote("A vault is an encrypted drive stored as a single file (an AES-256 encrypted disk image). Open it to use it like any other drive in Finder; close it and everything inside is locked. Closed vaults are safe to back up or sync to the cloud.")

            HStack {
                Button { showCreate = true } label: { Label("New Vault…", systemImage: "plus") }
                    .buttonStyle(.borderedProminent)
                Button { addExisting() } label: { Label("Add Existing…", systemImage: "folder.badge.plus") }
                Spacer()
                Button { model.refreshVaults() } label: { Label("Refresh", systemImage: "arrow.clockwise") }
            }

            if model.config.vaults.isEmpty {
                Card {
                    VStack(spacing: 8) {
                        Image(systemName: "archivebox").font(.system(size: 36)).foregroundStyle(.secondary)
                        Text("No vaults yet").font(.headline)
                        Text("Create a vault to keep a whole set of files encrypted while still using them normally.")
                            .foregroundStyle(.secondary).multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding()
                }
            }

            ForEach(model.config.vaults) { vault in
                VaultCard(vault: vault, status: model.vaultStatus[vault.id],
                          open: { open(vault) }, close: { close(vault) },
                          changePassword: { changePassword(vault) }, remove: { removing = vault })
            }
        }
        .sheet(isPresented: $showCreate) { CreateVaultSheet() }
        .sheet(item: $passwordRequest) { PasswordPromptSheet(request: $0) }
        .confirmationDialog("Remove “\(removing?.name ?? "")” from LocalEncrypt?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } })
        ) {
            Button("Remove from List") {
                if let v = removing { remove(v, trash: false) }
            }
            Button("Move Vault to Trash", role: .destructive) {
                if let v = removing { remove(v, trash: true) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Removing it from the list keeps the vault file. Moving it to the Trash deletes the vault and everything inside once the Trash is emptied.")
        }
        .onAppear { model.refreshVaults() }
    }

    private func addExisting() {
        guard let url = FilePanels.open(files: true, directories: true, message: "Choose an encrypted disk image (.sparsebundle, .sparseimage or .dmg).").first else { return }
        let name = url.deletingPathExtension().lastPathComponent
        if model.config.vaults.contains(where: { $0.path == url.path }) {
            model.show(.info, "That vault is already in the list.")
            return
        }
        Task.detached {
            let encrypted = VaultManager.shared.isEncrypted(url)
            await MainActor.run {
                guard encrypted else {
                    AppModel.shared.show(.error, "“\(url.lastPathComponent)” is not an encrypted disk image.")
                    return
                }
                AppModel.shared.saveConfig { $0.vaults.append(VaultRecord(name: name, path: url.path)) }
                AppModel.shared.refreshVaults()
            }
        }
    }

    private func open(_ vault: VaultRecord) {
        let url = URL(fileURLWithPath: vault.path)
        if vault.rememberPassword, let saved = try? VaultManager.shared.savedPassword(for: vault) {
            model.systemTask("Opened “\(vault.name)”.") {
                let mp = try VaultManager.shared.open(url, password: saved)
                DispatchQueue.main.async { NSWorkspace.shared.open(URL(fileURLWithPath: mp)) }
            }
            return
        }
        passwordRequest = PasswordRequest(
            title: "Open “\(vault.name)”",
            message: "Enter the vault's password. It opens as a drive in Finder.",
            actionTitle: "Open", rememberDefault: vault.rememberPassword
        ) { password, remember in
            model.systemTask("Opened “\(vault.name)”.") {
                let mp = try VaultManager.shared.open(url, password: password)
                if remember {
                    try? VaultManager.shared.savePassword(password, for: vault)
                    DispatchQueue.main.async {
                        AppModel.shared.saveConfig { c in
                            if let i = c.vaults.firstIndex(where: { $0.id == vault.id }) { c.vaults[i].rememberPassword = true }
                        }
                    }
                }
                DispatchQueue.main.async { NSWorkspace.shared.open(URL(fileURLWithPath: mp)) }
            }
        }
    }

    private func close(_ vault: VaultRecord) {
        let url = URL(fileURLWithPath: vault.path)
        model.systemTask("Closed “\(vault.name)”.") {
            try VaultManager.shared.close(url)
        }
    }

    private func changePassword(_ vault: VaultRecord) {
        passwordRequest = PasswordRequest(
            title: "Change password of “\(vault.name)”",
            message: "First enter the current password.",
            actionTitle: "Continue", offerRemember: false
        ) { old, _ in
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 400_000_000) // let the first sheet close
                passwordRequest = PasswordRequest(
                    title: "New password for “\(vault.name)”",
                    message: "Choose the new password. The contents are not re-encrypted, so this is quick.",
                    actionTitle: "Change Password", offerRemember: vault.rememberPassword,
                    rememberDefault: vault.rememberPassword, isNew: true
                ) { new, remember in
                    let url = URL(fileURLWithPath: vault.path)
                    model.systemTask("Changed the password of “\(vault.name)”.") {
                        try VaultManager.shared.changePassword(url, old: old, new: new)
                        if remember { try? VaultManager.shared.savePassword(new, for: vault) } else { VaultManager.shared.forgetPassword(for: vault) }
                    }
                }
            }
        }
    }

    private func remove(_ vault: VaultRecord, trash: Bool) {
        let url = URL(fileURLWithPath: vault.path)
        if trash {
            if model.vaultStatus[vault.id]?.isOpen == true {
                model.show(.warning, "Close the vault before moving it to the Trash.")
                return
            }
            do {
                try FileManager.default.trashItem(at: url, resultingItemURL: nil)
            } catch {
                model.show(.error, "Could not move the vault to the Trash: \(error.localizedDescription)")
                return
            }
        }
        VaultManager.shared.forgetPassword(for: vault)
        model.saveConfig { $0.vaults.removeAll { $0.id == vault.id } }
        model.record(.info, trash ? "Moved vault “\(vault.name)” to the Trash." : "Removed vault “\(vault.name)” from the list.")
        removing = nil
    }
}

private struct VaultCard: View {
    @Environment(AppModel.self) private var model
    let vault: VaultRecord
    let status: VaultStatus?
    let open: () -> Void
    let close: () -> Void
    let changePassword: () -> Void
    let remove: () -> Void
    @State private var expanded = false

    var body: some View {
        Card {
            HStack(spacing: 12) {
                Image(systemName: status?.isOpen == true ? "lock.open.fill" : "lock.fill")
                    .font(.title)
                    .foregroundStyle(status?.isOpen == true ? Color.orange : Color.green)
                    .frame(width: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text(vault.name).font(.headline)
                    Text(statusText).font(.callout).foregroundStyle(.secondary)
                    Text(vault.path).font(.caption).foregroundStyle(.tertiary).lineLimit(1).truncationMode(.middle)
                }
                Spacer()
                if status?.isOpen == true {
                    if let mp = status?.mountPoint {
                        Button("Show in Finder") { NSWorkspace.shared.open(URL(fileURLWithPath: mp)) }
                    }
                    Button { close() } label: { Label("Close", systemImage: "lock.fill") }
                        .buttonStyle(.borderedProminent)
                } else {
                    Button { open() } label: { Label("Open", systemImage: "lock.open") }
                        .buttonStyle(.borderedProminent)
                        .disabled(status?.exists == false)
                }
                Menu {
                    Button("Change Password…", action: changePassword)
                    Button("Show Vault File in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: vault.path)])
                    }
                    if vault.rememberPassword {
                        Button("Forget Saved Password") {
                            VaultManager.shared.forgetPassword(for: vault)
                            update { $0.rememberPassword = false }
                        }
                    }
                    Divider()
                    Button("Remove…", role: .destructive, action: remove)
                } label: { Image(systemName: "ellipsis.circle") }
                    .menuStyle(.button)
                    .buttonStyle(.borderless)
                    .frame(width: 30)
            }
            DisclosureGroup("Automatic locking", isExpanded: $expanded) {
                VStack(alignment: .leading, spacing: 8) {
                    Toggle("Close when the Mac sleeps or the screen locks", isOn: bind(\.closeOnSleep))
                    Picker("Close after inactivity", selection: bind(\.closeAfterIdleMinutes)) {
                        Text("Never").tag(0)
                        ForEach([5, 15, 30, 60, 120], id: \.self) { Text("\($0) minutes").tag($0) }
                    }
                    .frame(maxWidth: 320)
                    Toggle("Open automatically when LocalEncrypt starts (needs a saved password)", isOn: bind(\.openAtLaunch))
                        .disabled(!vault.rememberPassword)
                }
                .padding(.top, 6)
            }
        }
    }

    private var statusText: String {
        guard let status else { return "Checking…" }
        if !status.exists { return "Missing — the vault file was moved or deleted." }
        if status.isOpen { return "Open at \(status.mountPoint ?? "?")" }
        return vault.rememberPassword ? "Closed · password saved in Keychain" : "Closed"
    }

    private func update(_ body: @escaping (inout VaultRecord) -> Void) {
        model.saveConfig { c in
            if let i = c.vaults.firstIndex(where: { $0.id == vault.id }) { body(&c.vaults[i]) }
        }
    }

    private func bind<T>(_ key: WritableKeyPath<VaultRecord, T>) -> Binding<T> {
        Binding(
            get: { vault[keyPath: key] },
            set: { value in update { $0[keyPath: key] = value } }
        )
    }
}

private struct CreateVaultSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = "Private"
    @State private var folder = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
    @State private var sizeGB = 10.0
    @State private var password = ""
    @State private var confirmation = ""
    @State private var remember = false
    @State private var creating = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("New Vault").font(.title2.weight(.semibold))
            Text("A vault only uses as much disk space as the files inside it, up to the maximum size.")
                .foregroundStyle(.secondary)
            Form {
                TextField("Name", text: $name)
                LabeledContent("Location") {
                    HStack {
                        Text(folder.path).lineLimit(1).truncationMode(.middle)
                        Button("Change…") {
                            if let u = FilePanels.chooseFolder(message: "Where should the vault file be stored?") { folder = u }
                        }
                    }
                }
                LabeledContent("Maximum size") {
                    HStack {
                        Slider(value: $sizeGB, in: 1...500, step: 1)
                        Text("\(Int(sizeGB)) GB").monospacedDigit().frame(width: 60, alignment: .trailing)
                    }
                }
            }
            .formStyle(.columns)
            NewPasswordFields(password: $password, confirmation: $confirmation)
            Toggle("Remember the password in my Keychain", isOn: $remember)
            InfoNote("If you forget the password, the vault cannot be opened — not by LocalEncrypt, not by Apple, not by anyone.", style: .warning)
            HStack {
                if creating {
                    ProgressView().controlSize(.small)
                    Text("Creating…").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Create Vault") { create() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(creating || name.trimmingCharacters(in: .whitespaces).isEmpty
                              || !NewPasswordFields.isAcceptable(password: password, confirmation: confirmation))
            }
        }
        .padding(24)
        .frame(width: 520)
    }

    private func create() {
        creating = true
        let cleanName = PathSafety.sanitizedFileName(name.trimmingCharacters(in: .whitespaces)) ?? "Vault"
        let url = folder.appendingPathComponent(cleanName)
        let size = Int(sizeGB) * 1024
        let pw = password
        let rem = remember
        let displayName = name
        Task.detached(priority: .userInitiated) {
            do {
                let created = try VaultManager.shared.create(at: url, volumeName: displayName, sizeMB: size, password: pw)
                let record = VaultRecord(name: displayName, path: created.path, rememberPassword: rem)
                if rem { try? VaultManager.shared.savePassword(pw, for: record) }
                _ = try? VaultManager.shared.open(created, password: pw)
                await MainActor.run {
                    let m = AppModel.shared
                    m.saveConfig { $0.vaults.append(record) }
                    m.record(.success, "Created vault “\(displayName)”.")
                    m.show(.success, "Vault “\(displayName)” created and opened.")
                    m.refreshVaults()
                    creating = false
                    dismiss()
                }
            } catch {
                let message = LocalEncryptError.wrap(error).localizedDescription
                await MainActor.run {
                    AppModel.shared.show(.error, message)
                    creating = false
                }
            }
        }
    }
}
