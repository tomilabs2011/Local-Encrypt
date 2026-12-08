import LocalEncryptCore
import SwiftUI

/// The welcome tour. Shown automatically on first launch; available any time from
/// Help › Welcome Tour (⇧⌘T) or the Help page.
struct TourView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @AppStorage("hasCompletedTour") private var hasCompletedTour = false
    @State private var page = 0

    private let pages: [TourPage] = TourPage.all

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Spacer()
                Button("Skip Tour") { finish() }
                    .buttonStyle(.link)
                    .keyboardShortcut(.cancelAction)
            }
            .padding([.top, .horizontal], 16)

            Group {
                if pages[page].isDemo {
                    TryItPage()
                } else {
                    InfoPage(page: pages[page])
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(.horizontal, 40)
            .id(page)
            .transition(.asymmetric(insertion: .move(edge: .trailing).combined(with: .opacity),
                                    removal: .opacity))

            HStack {
                Button("Back") { withAnimation { page -= 1 } }
                    .disabled(page == 0)
                Spacer()
                HStack(spacing: 6) {
                    ForEach(pages.indices, id: \.self) { i in
                        Circle()
                            .fill(i == page ? Color.accentColor : Color.secondary.opacity(0.3))
                            .frame(width: 7, height: 7)
                            .onTapGesture { withAnimation { page = i } }
                    }
                }
                .accessibilityElement()
                .accessibilityLabel("Page \(page + 1) of \(pages.count)")
                Spacer()
                if page == pages.count - 1 {
                    Button("Get Started") { finish() }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                } else {
                    Button("Next") { withAnimation { page += 1 } }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                }
            }
            .padding(20)
        }
        .frame(width: 680, height: 560)
    }

    private func finish() {
        hasCompletedTour = true
        dismiss()
        model.showTour = false
    }
}

struct TourPage {
    var symbol: String
    var color: Color
    var title: String
    var text: String
    var bullets: [String] = []
    var isDemo = false

    static let all: [TourPage] = [
        TourPage(symbol: "lock.shield.fill", color: .accentColor, title: "Welcome to LocalEncrypt",
                 text: "Keep your files, folders, disks and messages private — with strong, modern encryption that runs entirely on your Mac.",
                 bullets: ["No accounts, no cloud, no network access.",
                           "Nothing leaves your Mac unless you send it.",
                           "This tour takes about a minute. You can skip it and reopen it any time from the Help menu."]),
        TourPage(symbol: "lock.doc.fill", color: .blue, title: "Encrypt files and folders",
                 text: "Drop anything onto Encrypt and choose a password. You get one .lenc file you can store, back up or send anywhere.",
                 bullets: ["Double-click a .lenc file to open it again.",
                           "Folders keep their structure, names and dates.",
                           "Optional: hide file names, add a recovery key, delete originals safely."]),
        TourPage(symbol: "hand.tap.fill", color: .purple, title: "Try it", text: "", isDemo: true),
        TourPage(symbol: "externaldrive.fill.badge.checkmark", color: .green, title: "Disks and vaults",
                 text: "Encrypt USB drives and SSDs with the encryption built into macOS, or create a vault: an encrypted drive stored as a single file.",
                 bullets: ["Trusted disks can unlock automatically when you plug them in.",
                           "Everything locks when your Mac sleeps or the screen locks.",
                           "New unencrypted disks? LocalEncrypt offers to encrypt them."]),
        TourPage(symbol: "person.2.badge.key.fill", color: .orange, title: "Share without sharing passwords",
                 text: "Create a key pair and give people your public key. They can encrypt files that only you can open — and you can do the same for them.",
                 bullets: ["Your private key stays in your Keychain.",
                           "Check fingerprints to be sure a key is genuine.",
                           "Encrypted messages work in any chat or e-mail."]),
        TourPage(symbol: "terminal.fill", color: .gray, title: "You're all set",
                 text: "A few more things worth knowing:",
                 bullets: ["The menu bar icon gives quick access to disks, vaults and “Lock Everything”.",
                           "Right-click files in Finder › Services › Encrypt with LocalEncrypt.",
                           "Everything also works in Terminal: run `lenc` to get started.",
                           "Reopen this tour any time: Help › Welcome Tour (⇧⌘T)."]),
    ]
}

private struct InfoPage: View {
    let page: TourPage

    var body: some View {
        VStack(spacing: 18) {
            Spacer(minLength: 0)
            Image(systemName: page.symbol)
                .font(.system(size: 64))
                .foregroundStyle(page.color)
                .symbolRenderingMode(.hierarchical)
            Text(page.title).font(.largeTitle.weight(.semibold)).multilineTextAlignment(.center)
            Text(page.text).font(.title3).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 8) {
                ForEach(page.bullets, id: \.self) { bullet in
                    Label {
                        Text(.init(bullet))
                    } icon: {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                    }
                }
            }
            .frame(maxWidth: 480, alignment: .leading)
            Spacer(minLength: 0)
        }
    }
}

/// Interactive demo: encrypt a message, see the result, then try the right and a wrong password.
private struct TryItPage: View {
    @State private var message = "Meet me at the old library at 7."
    @State private var password = "correct horse battery staple"
    @State private var encrypted: String?
    @State private var attempt = ""
    @State private var result: (ok: Bool, text: String)?
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(systemName: "hand.tap.fill").font(.title).foregroundStyle(.purple)
                Text("Try it — nothing is saved").font(.title.weight(.semibold))
            }
            Text("1. Encrypt a message with a password").font(.headline)
            HStack {
                TextField("Message", text: $message).textFieldStyle(.roundedBorder)
                TextField("Password", text: $password).textFieldStyle(.roundedBorder).frame(width: 200)
                Button("Encrypt") { encrypt() }
                    .disabled(message.isEmpty || password.isEmpty || busy)
            }
            if let encrypted {
                Text("2. This is all anyone without the password sees:").font(.headline)
                ScrollView {
                    Text(encrypted)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(height: 90)
                .padding(6)
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
                Text("3. Now try to open it — with a wrong password first, then the right one").font(.headline)
                HStack {
                    TextField("Password", text: $attempt).textFieldStyle(.roundedBorder)
                    Button("Decrypt") { decrypt() }.disabled(attempt.isEmpty || busy)
                }
                if let result {
                    Label(result.text, systemImage: result.ok ? "checkmark.seal.fill" : "xmark.octagon.fill")
                        .foregroundStyle(result.ok ? .green : .red)
                }
            }
            if busy { ProgressView().controlSize(.small) }
            Spacer(minLength: 0)
            Text("The real app uses the same engine for files, folders and messages. Each guess at a password costs an attacker the same effort it took here — billions of guesses become impractical.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(.top, 4)
    }

    private var demoOptions: EncryptionOptions {
        var o = EncryptionOptions(passwords: [PasswordCredential(password)], strength: .fast)
        o.enforcePasswordPolicy = false
        return o
    }

    private func encrypt() {
        busy = true
        result = nil
        attempt = ""
        let text = message
        let options = demoOptions
        Task.detached {
            let out = try? LocalEncryptor.encrypt(text: text, options: options)
            await MainActor.run {
                encrypted = out
                busy = false
            }
        }
    }

    private func decrypt() {
        guard let encrypted else { return }
        busy = true
        let pw = attempt
        Task.detached {
            let outcome: (ok: Bool, text: String)
            do {
                let text = try LocalEncryptor.decrypt(text: encrypted, credentials: DecryptionCredentials(passwords: [pw]))
                outcome = (true, "Unlocked: “\(text)”")
            } catch {
                outcome = (false, LocalEncryptError.wrap(error).localizedDescription + " Nothing was revealed.")
            }
            await MainActor.run {
                result = outcome
                busy = false
            }
        }
    }
}
