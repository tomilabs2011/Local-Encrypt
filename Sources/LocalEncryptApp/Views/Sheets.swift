import LocalEncryptCore
import SwiftUI

/// A request for a password, shown as a sheet. Used for vaults and disks.
struct PasswordRequest: Identifiable {
    let id = UUID()
    var title: String
    var message: String
    var actionTitle: String
    /// Show "Remember in Keychain".
    var offerRemember: Bool = true
    var rememberDefault: Bool = false
    /// Ask for a new password (with confirmation and strength meter) instead of an existing one.
    var isNew: Bool = false
    var destructive: Bool = false
    let completion: @MainActor (_ password: String, _ remember: Bool) -> Void
}

struct PasswordPromptSheet: View {
    let request: PasswordRequest
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var confirmation = ""
    @State private var remember = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(request.title).font(.title2.weight(.semibold))
            Text(request.message)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if request.isNew {
                NewPasswordFields(password: $password, confirmation: $confirmation)
            } else {
                UnlockPasswordField(title: "Password", text: $password) { submit() }
            }
            if request.offerRemember {
                Toggle("Remember this password in my Keychain", isOn: $remember)
                Text("Lets LocalEncrypt unlock it automatically. Anyone logged in to your Mac account could then open it.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(request.actionTitle, role: request.destructive ? .destructive : nil) { submit() }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(!valid)
            }
        }
        .padding(24)
        .frame(width: 460)
        .onAppear { remember = request.rememberDefault }
    }

    private var valid: Bool {
        request.isNew
            ? NewPasswordFields.isAcceptable(password: password, confirmation: confirmation)
            : !password.isEmpty
    }

    private func submit() {
        guard valid else { return }
        let pw = password
        let rem = remember
        dismiss()
        request.completion(pw, rem)
    }
}

/// Asks the user to type a word to confirm a destructive action.
struct TypeToConfirmSheet: View {
    let title: String
    let message: String
    let word: String
    let actionTitle: String
    let action: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var typed = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(title, systemImage: "exclamationmark.triangle.fill")
                .font(.title2.weight(.semibold))
                .foregroundStyle(.red)
            Text(message).fixedSize(horizontal: false, vertical: true)
            Text("Type “\(word)” to confirm:").font(.callout)
            TextField(word, text: $typed).textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(actionTitle, role: .destructive) {
                    dismiss()
                    action()
                }
                .disabled(typed != word)
            }
        }
        .padding(24)
        .frame(width: 460)
    }
}
