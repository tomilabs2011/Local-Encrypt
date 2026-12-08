import AppKit
import LocalEncryptCore
import LocalEncryptSystem
import SwiftUI

@main
struct LocalEncryptApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    private let model = AppModel.shared

    var body: some Scene {
        Window("LocalEncrypt", id: "main") {
            RootView()
                .environment(model)
        }
        .defaultSize(width: 1040, height: 760)
        .commands { AppCommands(model: model) }

        Settings {
            SettingsView()
                .environment(model)
        }

        MenuBarExtra("LocalEncrypt", systemImage: "lock.shield", isInserted: Binding(
            get: { model.config.preferences.showMenuBarIcon },
            set: { on in model.saveConfig { $0.preferences.showMenuBarIcon = on } }
        )) {
            MenuBarView()
                .environment(model)
        }
    }
}

struct AppCommands: Commands {
    let model: AppModel

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("Encrypt Files…") {
                let urls = FilePanels.open(files: true, directories: true, multiple: true)
                if !urls.isEmpty { model.open(urls: urls) }
            }
            .keyboardShortcut("e")
            Button("Decrypt Files…") {
                let urls = FilePanels.open(files: true, multiple: true, types: [.lenc, .data])
                if !urls.isEmpty {
                    model.pendingDecrypt.append(contentsOf: urls)
                    model.showMainWindow(section: .decrypt)
                }
            }
            .keyboardShortcut("d")
        }
        CommandMenu("Security") {
            Button("Lock Everything") { model.lockEverythingNow() }
                .keyboardShortcut("l", modifiers: [.command, .shift])
            Button("Lock LocalEncrypt") { model.lockApp() }
                .keyboardShortcut("l", modifiers: [.command, .control])
                .disabled(!model.config.preferences.requireAuthenticationToOpenApp)
            Divider()
            Button("Refresh Disks and Vaults") {
                model.refreshDisks()
                model.refreshVaults()
            }
            .keyboardShortcut("r")
        }
        CommandGroup(after: .sidebar) {
            ForEach(Array(AppSection.allCases.enumerated()), id: \.element) { index, section in
                Button(section.title) { model.showMainWindow(section: section) }
                    .keyboardShortcut(KeyEquivalent(Character("\(index + 1 == 10 ? 0 : index + 1)")), modifiers: .command)
            }
        }
        CommandGroup(replacing: .help) {
            Button("Welcome Tour") {
                model.showMainWindow()
                model.showTour = true
            }
            .keyboardShortcut("t", modifiers: [.command, .shift])
            Button("LocalEncrypt Help") { model.showMainWindow(section: .help) }
                .keyboardShortcut("?", modifiers: .command)
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
        NSUpdateDynamicServices()
        MainActor.assumeIsolated {
            AppModel.shared.start()
        }
    }

    /// Finder "Open With", double-clicking a .lenc file, or dropping onto the Dock icon.
    func application(_ application: NSApplication, open urls: [URL]) {
        MainActor.assumeIsolated {
            AppModel.shared.open(urls: urls.filter(\.isFileURL))
        }
    }

    /// Keep running in the menu bar after the window is closed, if the menu bar icon is on.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        MainActor.assumeIsolated {
            !AppModel.shared.config.preferences.showMenuBarIcon
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            MainActor.assumeIsolated { AppModel.shared.showMainWindow() }
        }
        return true
    }

    // MARK: Services (Finder › right-click › Services). Names match NSServices in Info.plist.

    @objc func encryptFiles(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = fileURLs(from: pboard)
        guard !urls.isEmpty else {
            error.pointee = "No files were selected." as NSString
            return
        }
        MainActor.assumeIsolated {
            AppModel.shared.pendingEncrypt.append(contentsOf: urls)
            AppModel.shared.showMainWindow(section: .encrypt)
        }
    }

    @objc func decryptFiles(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = fileURLs(from: pboard)
        guard !urls.isEmpty else {
            error.pointee = "No files were selected." as NSString
            return
        }
        MainActor.assumeIsolated {
            AppModel.shared.pendingDecrypt.append(contentsOf: urls)
            AppModel.shared.showMainWindow(section: .decrypt)
        }
    }

    private func fileURLs(from pboard: NSPasteboard) -> [URL] {
        (pboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL]) ?? []
    }
}
