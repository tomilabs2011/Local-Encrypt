import AppKit
import LocalEncryptCore
import LocalEncryptSystem
import SwiftUI

struct DisksView: View {
    @Environment(AppModel.self) private var model
    @State private var passwordRequest: PasswordRequest?
    @State private var eraseTarget: DiskVolume?
    @State private var decryptTarget: DiskVolume?

    private var external: [DiskVolume] { model.volumes.filter { !$0.isInternal } }
    private var internalVolumes: [DiskVolume] { model.volumes.filter { $0.isInternal && $0.roles.contains("Data") } }

    var body: some View {
        Page(section: .disks) {
            InfoNote("LocalEncrypt uses the encryption built into macOS (APFS, AES-XTS). An encrypted disk works on any Mac: macOS asks for the password when you plug it in. LocalEncrypt adds automatic unlocking with your Keychain and automatic locking when you step away.")

            if let prompt = model.unencryptedDiskPrompt, external.contains(where: { $0.id == prompt.id && !$0.isEncrypted }) {
                Card(title: "“\(prompt.name)” is not encrypted", systemImage: "exclamationmark.shield") {
                    Text("Anyone who finds this disk can read it. Encrypt it now?")
                    HStack {
                        Button("Encrypt…") { startEncrypt(prompt) }.buttonStyle(.borderedProminent)
                        Button("Not Now") { model.unencryptedDiskPrompt = nil }
                        Spacer()
                        Button("Never Ask") {
                            model.saveConfig { $0.preferences.offerToEncryptNewDisks = false }
                            model.unencryptedDiskPrompt = nil
                        }.buttonStyle(.link)
                    }
                }
            }

            HStack {
                Text("External disks").font(.title2.weight(.semibold))
                Spacer()
                if model.isRefreshingDisks { ProgressView().controlSize(.small) }
                Button { model.refreshDisks() } label: { Label("Refresh", systemImage: "arrow.clockwise") }
            }

            if external.isEmpty {
                Card {
                    VStack(spacing: 8) {
                        Image(systemName: "externaldrive").font(.system(size: 36)).foregroundStyle(.secondary)
                        Text("No external disks connected").font(.headline)
                        Text("Connect a USB drive, SSD or SD card. It appears here automatically.")
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding()
                }
            }

            ForEach(external) { volume in
                DiskCard(volume: volume,
                         unlock: { startUnlock(volume) },
                         encrypt: { startEncrypt(volume) },
                         erase: { eraseTarget = volume },
                         decrypt: { decryptTarget = volume })
            }

            if !internalVolumes.isEmpty {
                Text("This Mac").font(.title2.weight(.semibold)).padding(.top, 8)
                ForEach(internalVolumes) { v in
                    Card {
                        HStack {
                            Image(systemName: v.isFileVault ? "lock.laptopcomputer" : "laptopcomputer")
                                .font(.title).foregroundStyle(v.isFileVault ? .green : .orange).frame(width: 34)
                            VStack(alignment: .leading) {
                                Text("Internal disk (\(v.name))").font(.headline)
                                Text(v.isFileVault ? "Protected by FileVault." : "FileVault is off: anyone with your Mac could read this disk.")
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("FileVault Settings…") {
                                if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?FileVault") {
                                    NSWorkspace.shared.open(url)
                                }
                            }
                        }
                    }
                }
            }
        }
        .sheet(item: $passwordRequest) { PasswordPromptSheet(request: $0) }
        .sheet(item: $eraseTarget) { volume in
            TypeToConfirmSheet(
                title: "Erase “\(volume.name)”?",
                message: "“\(volume.name)” is \(volume.fileSystem), which macOS cannot encrypt in place. The whole disk (\(volume.wholeDisk ?? volume.deviceIdentifier)) will be ERASED and formatted as encrypted APFS. Everything on it — including any other partitions — will be lost. Copy your files elsewhere first.\n\nEncrypted APFS disks can be read by Macs only.",
                word: "ERASE", actionTitle: "Erase Disk"
            ) {
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 400_000_000)
                    startErase(volume)
                }
            }
        }
        .sheet(item: $decryptTarget) { volume in
            TypeToConfirmSheet(
                title: "Remove encryption from “\(volume.name)”?",
                message: "The disk will be decrypted in the background and afterwards anyone can read it without a password.",
                word: "DECRYPT", actionTitle: "Continue"
            ) {
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 400_000_000)
                    startDecrypt(volume)
                }
            }
        }
        .onAppear { model.refreshDisks() }
    }

    // MARK: Actions

    private func startUnlock(_ volume: DiskVolume) {
        if let uuid = volume.volumeUUID, let saved = try? DiskManager.shared.savedPassword(for: uuid) {
            model.systemTask("Unlocked “\(volume.name)”.") { try DiskManager.shared.unlock(volume, password: saved) }
            return
        }
        passwordRequest = PasswordRequest(
            title: "Unlock “\(volume.name)”",
            message: "Enter the disk's password.",
            actionTitle: "Unlock", offerRemember: volume.volumeUUID != nil
        ) { password, remember in
            model.systemTask("Unlocked “\(volume.name)”.") {
                try DiskManager.shared.unlock(volume, password: password)
                if remember { try DiskManager.shared.savePassword(password, for: volume) }
            }
        }
    }

    private func startEncrypt(_ volume: DiskVolume) {
        if volume.needsEraseToEncrypt {
            eraseTarget = volume
            return
        }
        model.unencryptedDiskPrompt = nil
        passwordRequest = PasswordRequest(
            title: "Encrypt “\(volume.name)”",
            message: "Your files stay on the disk. Encryption runs in the background and the disk stays usable meanwhile. Choose a password you will remember — without it the disk cannot be opened.",
            actionTitle: "Encrypt Disk", offerRemember: volume.volumeUUID != nil, rememberDefault: true, isNew: true
        ) { password, remember in
            model.systemTask("Started encrypting “\(volume.name)”. It stays usable while encryption finishes in the background.") {
                try DiskManager.shared.encrypt(volume, password: password)
                if remember { try DiskManager.shared.savePassword(password, for: volume) }
            }
        }
    }

    private func startErase(_ volume: DiskVolume) {
        guard let whole = volume.wholeDisk else {
            model.show(.error, "Could not determine which disk “\(volume.name)” is on.")
            return
        }
        passwordRequest = PasswordRequest(
            title: "Password for the erased disk",
            message: "The disk \(whole) will be erased and protected with this password.",
            actionTitle: "Erase and Encrypt", offerRemember: true, rememberDefault: true, isNew: true, destructive: true
        ) { password, remember in
            let name = volume.name.isEmpty ? "Encrypted" : volume.name
            model.systemTask("Erased \(whole) and created the encrypted volume “\(name)”.") {
                let created = try DiskManager.shared.eraseAndEncrypt(wholeDisk: whole, newName: name, password: password)
                if remember, created.volumeUUID != nil {
                    try DiskManager.shared.savePassword(password, for: created)
                }
            }
        }
    }

    private func startDecrypt(_ volume: DiskVolume) {
        passwordRequest = PasswordRequest(
            title: "Decrypt “\(volume.name)”",
            message: "Enter the disk's current password to remove its encryption.",
            actionTitle: "Remove Encryption", offerRemember: false, destructive: true
        ) { password, _ in
            model.systemTask("Started removing encryption from “\(volume.name)”.") {
                try DiskManager.shared.decrypt(volume, password: password)
                if let uuid = volume.volumeUUID { DiskManager.shared.forgetPassword(for: uuid) }
            }
        }
    }
}

private struct DiskCard: View {
    @Environment(AppModel.self) private var model
    let volume: DiskVolume
    let unlock: () -> Void
    let encrypt: () -> Void
    let erase: () -> Void
    let decrypt: () -> Void
    @State private var showRules = false

    private var rule: DiskRule {
        guard let uuid = volume.volumeUUID else { return DiskRule(volumeUUID: "", name: volume.name) }
        return model.config.rule(forVolume: uuid) ?? DiskRule(volumeUUID: uuid, name: volume.name)
    }

    private var hasSavedPassword: Bool {
        guard let uuid = volume.volumeUUID else { return false }
        return DiskManager.shared.hasSavedPassword(for: uuid)
    }

    var body: some View {
        Card {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .font(.title)
                    .foregroundStyle(color)
                    .frame(width: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text(volume.name).font(.headline)
                    Text(details).font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                actions
                Menu {
                    if let mp = volume.mountPoint {
                        Button("Show in Finder") { NSWorkspace.shared.open(URL(fileURLWithPath: mp)) }
                    }
                    if volume.isEncrypted && !volume.isFileVault {
                        Button("Remove Encryption…", action: decrypt)
                    }
                    if !volume.isEncrypted && volume.isAPFS {
                        Button("Erase and Encrypt Whole Disk…", action: erase)
                    }
                    if hasSavedPassword, let uuid = volume.volumeUUID {
                        Button("Forget Saved Password") {
                            DiskManager.shared.forgetPassword(for: uuid)
                            model.saveConfig { c in
                                if var r = c.rule(forVolume: uuid) { r.autoUnlock = false; c.upsert(r) }
                            }
                            model.show(.info, "Forgot the saved password of “\(volume.name)”.")
                        }
                    }
                    Divider()
                    Button("Eject") { eject() }
                } label: { Image(systemName: "ellipsis.circle") }
                    .menuStyle(.button)
                    .buttonStyle(.borderless)
                    .frame(width: 30)
            }

            if volume.isEncrypted, volume.volumeUUID != nil {
                DisclosureGroup("Automatic unlock & lock", isExpanded: $showRules) {
                    VStack(alignment: .leading, spacing: 8) {
                        Toggle("Unlock automatically when connected", isOn: bind(\.autoUnlock))
                            .disabled(!hasSavedPassword)
                        if !hasSavedPassword {
                            Text("Needs a password saved in your Keychain: unlock the disk once and choose “Remember”.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Toggle("Lock when the Mac sleeps or the screen locks", isOn: bind(\.lockOnSleep))
                        Picker("Lock after inactivity", selection: bind(\.lockAfterIdleMinutes)) {
                            Text("Never").tag(0)
                            ForEach([5, 15, 30, 60, 120], id: \.self) { Text("\($0) minutes").tag($0) }
                        }
                        .frame(maxWidth: 320)
                        if model.automationRunsInAgent {
                            Text("Rules are applied by the LocalEncrypt background agent, even when the app is closed.")
                                .font(.caption).foregroundStyle(.secondary)
                        } else {
                            Text("Rules apply while LocalEncrypt is running. To apply them at all times, turn on the background agent in Automation.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.top, 6)
                }
            }
        }
    }

    @ViewBuilder private var actions: some View {
        if volume.encryptionInProgress {
            Label("Encrypting…", systemImage: "hourglass").foregroundStyle(.secondary)
        } else if volume.isEncrypted {
            if volume.isLocked || !volume.isMounted {
                Button { unlock() } label: { Label("Unlock", systemImage: "lock.open") }
                    .buttonStyle(.borderedProminent)
            } else {
                Button { lock() } label: { Label("Lock", systemImage: "lock.fill") }
                    .buttonStyle(.borderedProminent)
            }
        } else if volume.canEncryptInPlace || volume.needsEraseToEncrypt {
            Button { encrypt() } label: { Label("Encrypt…", systemImage: "lock.shield") }
                .buttonStyle(.borderedProminent)
        }
    }

    private var icon: String {
        if volume.isEncrypted { return volume.isLocked ? "lock.fill" : "lock.open.fill" }
        return "externaldrive.trianglebadge.exclamationmark"
    }

    private var color: Color {
        if volume.isEncrypted { return volume.isLocked ? .green : .orange }
        return .red
    }

    private var details: String {
        var parts = [volume.statusText, volume.fileSystem, volume.deviceIdentifier]
        if let size = volume.sizeBytes { parts.append(size.fileSize) }
        if hasSavedPassword { parts.append("password in Keychain") }
        return parts.joined(separator: " · ")
    }

    private func lock() {
        let v = volume
        model.systemTask("Locked “\(v.name)”.") { try DiskManager.shared.lock(v) }
    }

    private func eject() {
        let v = volume
        model.systemTask("Ejected “\(v.name)”. You can unplug it now.") {
            if v.isEncrypted && v.isMounted { try? DiskManager.shared.lock(v) }
            try DiskManager.shared.eject(v)
        }
    }

    private func bind<T>(_ key: WritableKeyPath<DiskRule, T>) -> Binding<T> {
        Binding(
            get: { rule[keyPath: key] },
            set: { value in
                guard volume.volumeUUID != nil else { return }
                var r = rule
                r[keyPath: key] = value
                r.name = volume.name
                model.saveConfig { $0.upsert(r) }
            }
        )
    }
}
