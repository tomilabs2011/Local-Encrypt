import AppKit
import LocalEncryptCore
import LocalEncryptSystem
import SwiftUI

struct AutomationView: View {
    @Environment(AppModel.self) private var model
    @State private var showAddFolder = false
    @State private var agentInstalled = LaunchAgent.isInstalled

    var body: some View {
        Page(section: .automation) {
            Card(title: "When you step away", systemImage: "moon.zzz") {
                Toggle(isOn: pref(\.lockOnSleep)) {
                    VStack(alignment: .leading) {
                        Text("Lock disks and close vaults when the Mac goes to sleep")
                        Text("Applies to disks and vaults that have “lock on sleep” turned on.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Toggle("Also when the screen locks or you switch users", isOn: pref(\.lockOnScreenLock))
                Button {
                    model.lockEverythingNow()
                } label: { Label("Lock Everything Now", systemImage: "lock.fill") }
                    .help("Locks every encrypted external disk and closes every vault, regardless of their rules.")
            }

            Card(title: "When a disk is connected", systemImage: "externaldrive.badge.plus") {
                Toggle(isOn: pref(\.offerToEncryptNewDisks)) {
                    VStack(alignment: .leading) {
                        Text("Offer to encrypt unencrypted disks")
                        Text("You get a notification and can encrypt the disk with one click.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Text("Automatic unlocking is set per disk in Disks › Automatic unlock & lock.")
                    .font(.callout).foregroundStyle(.secondary)
                Button("Open Disks") { model.section = .disks }.buttonStyle(.link)
            }

            Card(title: "Watch folders", systemImage: "folder.badge.gearshape") {
                Text("Every file placed in a watch folder is encrypted automatically for the people you choose (public keys — no password has to be stored). Ideal for a “To encrypt” folder, scans or exports.")
                    .font(.callout).foregroundStyle(.secondary)
                ForEach(model.config.watchFolders) { folder in
                    WatchFolderRow(folder: folder)
                    Divider()
                }
                Button { showAddFolder = true } label: { Label("Add Watch Folder…", systemImage: "plus") }
            }

            Card(title: "Run in the background", systemImage: "gearshape.2") {
                Toggle(isOn: Binding(get: { agentInstalled }, set: { setAgent($0) })) {
                    VStack(alignment: .leading) {
                        Text("Keep automations running when the app is closed")
                        Text("Installs a small background agent (the `lenc agent` command) that starts when you log in. It applies disk rules, vault rules and watch folders.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Toggle(isOn: Binding(get: { model.launchAtLogin }, set: { model.launchAtLogin = $0 })) {
                    VStack(alignment: .leading) {
                        Text("Open LocalEncrypt at login")
                        Text("Starts the app in the menu bar.").font(.caption).foregroundStyle(.secondary)
                    }
                }
                Toggle("Show LocalEncrypt in the menu bar", isOn: pref(\.showMenuBarIcon))
                Text(agentInstalled
                     ? (LaunchAgent.isRunning ? "Background agent: running." : "Background agent: installed, not running right now.")
                     : "Automations run only while the app is open.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .sheet(isPresented: $showAddFolder) { AddWatchFolderSheet() }
    }

    private func pref<T>(_ key: WritableKeyPath<Preferences, T>) -> Binding<T> {
        Binding(
            get: { model.config.preferences[keyPath: key] },
            set: { value in model.saveConfig { $0.preferences[keyPath: key] = value } }
        )
    }

    private func setAgent(_ on: Bool) {
        do {
            if on {
                guard let lenc = AppPaths.bundledCLI else {
                    model.show(.error, "The command line tool is missing from the app bundle. Reinstall LocalEncrypt.")
                    return
                }
                try LaunchAgent.install(executable: lenc.path)
                model.stopAutomation()
                model.record(.success, "Installed the background agent.")
            } else {
                try LaunchAgent.uninstall()
                model.startAutomation()
                model.record(.info, "Removed the background agent.")
            }
            agentInstalled = LaunchAgent.isInstalled
        } catch {
            model.show(.error, LocalEncryptError.wrap(error).localizedDescription)
            agentInstalled = LaunchAgent.isInstalled
        }
    }
}

enum AppPaths {
    /// The `lenc` binary shipped inside the app bundle.
    static var bundledCLI: URL? {
        let url = Bundle.main.resourceURL?.appendingPathComponent("bin/lenc")
        guard let url, FileManager.default.isExecutableFile(atPath: url.path) else { return nil }
        return url
    }
}

private struct WatchFolderRow: View {
    @Environment(AppModel.self) private var model
    let folder: WatchFolder

    var body: some View {
        HStack(alignment: .top) {
            Image(systemName: folder.enabled ? "folder.fill.badge.gearshape" : "folder")
                .foregroundStyle(folder.enabled ? Color.accentColor : .secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(URL(fileURLWithPath: folder.path).lastPathComponent).font(.headline)
                Text(folder.path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Text(summary).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("Enabled", isOn: Binding(
                get: { folder.enabled },
                set: { on in update { $0.enabled = on } }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
            Button {
                NSWorkspace.shared.open(URL(fileURLWithPath: folder.path))
            } label: { Image(systemName: "folder") }
                .buttonStyle(.borderless)
                .help("Open in Finder")
            Button(role: .destructive) {
                model.saveConfig { $0.watchFolders.removeAll { $0.id == folder.id } }
            } label: { Image(systemName: "trash") }
                .buttonStyle(.borderless)
                .help("Stop watching this folder (files are not touched)")
        }
    }

    private var summary: String {
        let names = folder.recipients.map { key -> String in
            if let c = model.config.contacts.first(where: { $0.publicKey == key }) { return c.name }
            if let i = model.identities.first(where: { $0.publicKey == key }) { return i.name + " (you)" }
            return (try? Recipient(string: key).fingerprint) ?? "unknown key"
        }
        var text = "For: " + names.joined(separator: ", ")
        if let out = folder.outputPath { text += " · saves to \(URL(fileURLWithPath: out).lastPathComponent)" }
        if folder.deleteOriginals { text += " · deletes originals" }
        if folder.hideNames { text += " · hides names" }
        return text
    }

    private func update(_ body: @escaping (inout WatchFolder) -> Void) {
        model.saveConfig { c in
            if let i = c.watchFolders.firstIndex(where: { $0.id == folder.id }) { body(&c.watchFolders[i]) }
        }
    }
}

private struct AddWatchFolderSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var folder: URL?
    @State private var output: URL?
    @State private var recipients: Set<String> = []
    @State private var deleteOriginals = true
    @State private var hideNames = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("New Watch Folder").font(.title2.weight(.semibold))
            HStack {
                Text("Folder:")
                Text(folder?.path ?? "None").foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Spacer()
                Button("Choose…") { folder = FilePanels.chooseFolder(message: "Choose the folder to watch.") }
            }
            HStack {
                Text("Save encrypted files to:")
                Text(output?.path ?? "The same folder").foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Spacer()
                if output != nil { Button("Reset") { output = nil }.buttonStyle(.link) }
                Button("Choose…") { output = FilePanels.chooseFolder(message: "Where should encrypted files go?") }
            }
            Text("Encrypt for:").font(.headline)
            RecipientPicker(selected: $recipients)
            Toggle("Delete originals after they are encrypted and verified", isOn: $deleteOriginals)
            Toggle("Hide file names", isOn: $hideNames)
            InfoNote("Include yourself, or you will not be able to open the encrypted files.", style: .tip)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add") { add() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(folder == nil || recipients.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 540)
        .onAppear {
            if recipients.isEmpty, let mine = model.identities.first { recipients = [mine.publicKey] }
        }
    }

    private func add() {
        guard let folder else { return }
        let entry = WatchFolder(path: folder.path, recipients: recipients.sorted(), outputPath: output?.path,
                                deleteOriginals: deleteOriginals, hideNames: hideNames)
        model.saveConfig { $0.watchFolders.append(entry) }
        model.record(.info, "Watching “\(folder.lastPathComponent)” for new files.")
        dismiss()
    }
}
