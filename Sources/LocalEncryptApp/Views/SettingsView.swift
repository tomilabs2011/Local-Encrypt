import LocalEncryptCore
import LocalEncryptSystem
import SwiftUI

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }
            EncryptionSettings().tabItem { Label("Encryption", systemImage: "lock") }
            SecuritySettings().tabItem { Label("Security", systemImage: "hand.raised") }
        }
        .frame(width: 520)
        .padding(20)
    }
}

@MainActor
private func prefBinding<T>(_ model: AppModel, _ key: WritableKeyPath<Preferences, T>) -> Binding<T> {
    Binding(
        get: { model.config.preferences[keyPath: key] },
        set: { value in model.saveConfig { $0.preferences[keyPath: key] = value } }
    )
}

private struct GeneralSettings: View {
    @Environment(AppModel.self) private var model
    @AppStorage("hasCompletedTour") private var hasCompletedTour = false

    var body: some View {
        Form {
            Toggle("Show LocalEncrypt in the menu bar", isOn: prefBinding(model, \.showMenuBarIcon))
            Toggle("Open LocalEncrypt at login", isOn: Binding(get: { model.launchAtLogin }, set: { model.launchAtLogin = $0 }))
            Toggle("Keep an activity log", isOn: prefBinding(model, \.keepActivityLog))
            LabeledContent("Welcome tour") {
                Button("Show Again") {
                    model.showMainWindow()
                    model.showTour = true
                }
            }
            LabeledContent("Settings file") {
                Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([model.store.fileURL])
                }
            }
        }
        .formStyle(.grouped)
    }
}

private struct EncryptionSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Picker("Password hardening", selection: prefBinding(model, \.keyStrength)) {
                ForEach(KeyStrength.allCases) { Text($0.displayName).tag($0) }
            }
            Text(model.preferences.keyStrength.explanation).font(.caption).foregroundStyle(.secondary)
            Picker("Cipher", selection: prefBinding(model, \.cipher)) {
                ForEach(CipherSuite.allCases) { Text($0.displayName).tag($0) }
            }
            Toggle("Hide file names by default", isOn: prefBinding(model, \.hideFileNames))
            Toggle("Delete originals after encrypting by default", isOn: prefBinding(model, \.deleteOriginalsAfterEncrypting))
            Text("These are defaults for new encryptions in the app and the `lenc` command. You can still change them each time.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .formStyle(.grouped)
    }
}

private struct SecuritySettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Toggle("Require Touch ID or password to open LocalEncrypt", isOn: prefBinding(model, \.requireAuthenticationToOpenApp))
            Picker("Lock the app after inactivity", selection: prefBinding(model, \.appLockAfterIdleMinutes)) {
                Text("Never").tag(0)
                ForEach([1, 5, 15, 30, 60], id: \.self) { Text("\($0) minute\($0 == 1 ? "" : "s")").tag($0) }
            }
            .disabled(!model.preferences.requireAuthenticationToOpenApp)
            Text("Stops someone using your unlocked Mac from opening LocalEncrypt. It does not protect the Keychain itself — always lock your Mac when you leave it.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Lock disks and close vaults when the Mac sleeps", isOn: prefBinding(model, \.lockOnSleep))
            Toggle("…and when the screen locks", isOn: prefBinding(model, \.lockOnScreenLock))
            Toggle("Offer to encrypt unencrypted disks", isOn: prefBinding(model, \.offerToEncryptNewDisks))
        }
        .formStyle(.grouped)
    }
}
