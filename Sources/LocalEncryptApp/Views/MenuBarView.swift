import AppKit
import LocalEncryptCore
import LocalEncryptSystem
import SwiftUI

/// The menu bar extra: quick access to disks, vaults and locking.
struct MenuBarView: View {
    @Environment(AppModel.self) private var model

    private var encryptedDisks: [DiskVolume] { model.volumes.filter { !$0.isInternal && $0.isEncrypted } }
    private var plainDisks: [DiskVolume] { model.volumes.filter { !$0.isInternal && !$0.isEncrypted } }

    var body: some View {
        Button("Open LocalEncrypt") { model.showMainWindow() }
        Button("Lock Everything") { model.lockEverythingNow() }
            .keyboardShortcut("l", modifiers: [.command, .shift])
        Divider()

        if !model.config.vaults.isEmpty {
            Text("Vaults")
            ForEach(model.config.vaults) { vault in
                let open = model.vaultStatus[vault.id]?.isOpen == true
                Button("\(open ? "🔓" : "🔒") \(vault.name) — \(open ? "Close" : "Open…")") {
                    if open {
                        let url = URL(fileURLWithPath: vault.path)
                        model.systemTask("Closed “\(vault.name)”.") { try VaultManager.shared.close(url) }
                    } else {
                        model.showMainWindow(section: .vaults)
                    }
                }
            }
            Divider()
        }

        if !encryptedDisks.isEmpty || !plainDisks.isEmpty {
            Text("Disks")
            ForEach(encryptedDisks) { disk in
                Button("\(disk.isLocked ? "🔒" : "🔓") \(disk.name) — \(disk.isLocked ? "Unlock…" : "Lock")") {
                    if disk.isLocked {
                        model.showMainWindow(section: .disks)
                    } else {
                        model.systemTask("Locked “\(disk.name)”.") { try DiskManager.shared.lock(disk) }
                    }
                }
            }
            ForEach(plainDisks) { disk in
                Button("⚠️ \(disk.name) — not encrypted") { model.showMainWindow(section: .disks) }
            }
            Divider()
        }

        Button("Encrypt Files…") {
            let urls = FilePanels.open(files: true, directories: true, multiple: true)
            if !urls.isEmpty { model.open(urls: urls) }
        }
        Button("Decrypt Files…") {
            let urls = FilePanels.open(files: true, multiple: true, types: [.lenc, .data])
            if !urls.isEmpty {
                model.pendingDecrypt.append(contentsOf: urls)
                model.showMainWindow(section: .decrypt)
            }
        }
        Divider()
        SettingsLink { Text("Settings…") }
        Button("Quit LocalEncrypt") { NSApp.terminate(nil) }
            .keyboardShortcut("q")
    }
}
