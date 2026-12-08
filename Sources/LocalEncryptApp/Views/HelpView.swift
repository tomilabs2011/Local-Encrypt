import AppKit
import LocalEncryptCore
import SwiftUI

struct HelpView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Page(section: .help) {
            HStack {
                Button { model.showTour = true } label: { Label("Show the Welcome Tour", systemImage: "sparkles") }
                    .buttonStyle(.borderedProminent)
                Spacer()
                Text("LocalEncrypt \(LocalEncryptVersion.string)").foregroundStyle(.secondary)
            }

            Card(title: "Quick start", systemImage: "flag.checkered") {
                Step(n: 1, title: "Encrypt a file", text: "Drag it onto Encrypt, choose a password, click Encrypt. You get a .lenc file next to it.")
                Step(n: 2, title: "Open it again", text: "Double-click the .lenc file (or drop it onto Decrypt) and enter the password.")
                Step(n: 3, title: "Protect a USB drive", text: "Plug it in, open Disks and click Encrypt. Turn on automatic unlock so your Mac opens it for you.")
                Step(n: 4, title: "Share securely", text: "Create a key pair in Keys & Contacts and send your public key. People can then encrypt files only you can open — no passwords to exchange.")
            }

            ForEach(HelpTopic.all) { topic in
                Card(title: topic.title, systemImage: topic.symbol) {
                    ForEach(topic.items, id: \.question) { item in
                        DisclosureGroup(item.question) {
                            Text(item.answer)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 4)
                        }
                    }
                }
            }

            Card(title: "Command line", systemImage: "terminal") {
                Text("Everything in this app can also be done in Terminal with the `lenc` command — handy for scripts and servers. Run `lenc` for an introduction, `lenc help` for all commands.")
                    .font(.callout).foregroundStyle(.secondary)
                if let cli = AppPaths.bundledCLI {
                    Text("To install it, run this once in Terminal:").font(.callout)
                    CopyableText(text: "sudo ln -sf '\(cli.path)' /usr/local/bin/lenc", lineLimit: 2)
                }
                CopyableText(text: "lenc encrypt report.pdf        # then: lenc decrypt report.pdf.lenc")
            }
        }
    }
}

private struct Step: View {
    let n: Int
    let title: String
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(n)")
                .font(.headline)
                .frame(width: 26, height: 26)
                .background(Circle().fill(Color.accentColor.opacity(0.18)))
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline)
                Text(text).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

struct HelpTopic: Identifiable {
    struct Item { let question: String; let answer: String }
    var id: String { title }
    let title: String
    let symbol: String
    let items: [Item]

    static let all: [HelpTopic] = [
        HelpTopic(title: "Files & folders", symbol: "doc.on.doc", items: [
            Item(question: "How secure is a .lenc file?",
                 answer: "Contents are encrypted with AES-256-GCM (or ChaCha20-Poly1305) in authenticated chunks. Passwords are hardened with scrypt, which makes each guess cost real memory and time. Any change to the file — even one bit — is detected and the file is refused rather than decrypted wrongly."),
            Item(question: "What happens to the original file?",
                 answer: "By default it stays where it is. Turn on “Securely delete the originals” to remove it — this only happens after the encrypted copy has been completely re-read and verified."),
            Item(question: "Can I encrypt a whole folder?",
                 answer: "Yes. The folder, with its subfolders, file names, dates and permissions, is packed into one .lenc file. Decrypting it restores the folder."),
            Item(question: "What does “Hide the file name” do?",
                 answer: "The .lenc file gets a random name, so nobody can tell from the name what it contains. The real name is stored inside, encrypted, and restored on decryption."),
            Item(question: "What is a recovery key?",
                 answer: "An additional random key that can open the file instead of the password. Print it or keep it in a safe place: if you forget the password, the recovery key still works. You can type it with or without dashes."),
            Item(question: "What if I forget my password?",
                 answer: "Without the password, a recovery key, a key file or a private key that the file was encrypted for, nobody can open it — that is the point of encryption. There is no backdoor."),
        ]),
        HelpTopic(title: "Vaults & disks", symbol: "externaldrive", items: [
            Item(question: "Vault or encrypted file — which should I use?",
                 answer: "Use encrypted files to send or archive individual items. Use a vault for a set of files you work with regularly: open it, use the files normally in any app, close it."),
            Item(question: "Will my encrypted USB drive work on other computers?",
                 answer: "Disks are encrypted with macOS's built-in APFS encryption. They open on any Mac (macOS asks for the password) but not on Windows or Linux. For cross-platform exchange, put .lenc files on an unencrypted drive and use the lenc command on the other computer."),
            Item(question: "Why does encrypting some disks require erasing them?",
                 answer: "macOS can only encrypt APFS volumes in place. Drives formatted as exFAT, FAT32 or NTFS must be erased and reformatted as encrypted APFS. LocalEncrypt asks you to confirm and never erases without that."),
            Item(question: "Where are saved passwords stored?",
                 answer: "In your login Keychain, protected by macOS. They are only used to unlock the disks and vaults you allowed. You can forget a saved password at any time."),
        ]),
        HelpTopic(title: "Automation", symbol: "gearshape.2", items: [
            Item(question: "What can LocalEncrypt do automatically?",
                 answer: "Unlock trusted disks when they are connected; lock disks and close vaults when the Mac sleeps, the screen locks, or after a period of inactivity; open vaults when you log in; offer to encrypt new unencrypted disks; and encrypt every file dropped into a watch folder."),
            Item(question: "Do automations run when the app is closed?",
                 answer: "Only if you turn on “Keep automations running when the app is closed” in Automation. This installs a lightweight background agent that starts at login. Otherwise they run while the app is open (it can live in the menu bar)."),
        ]),
        HelpTopic(title: "Privacy & security", symbol: "hand.raised", items: [
            Item(question: "Does LocalEncrypt send anything over the internet?",
                 answer: "No. LocalEncrypt never connects to the network. There are no accounts, no analytics and no cloud — everything happens on your Mac."),
            Item(question: "Can secure deletion guarantee a file is gone?",
                 answer: "Not on modern SSDs and APFS, where the system can keep old copies of data. LocalEncrypt overwrites the file and deletes it, which defeats ordinary undelete tools. The reliable protection is to keep FileVault on and keep sensitive files encrypted."),
            Item(question: "What does “Require Touch ID to open LocalEncrypt” protect?",
                 answer: "It stops someone using your unlocked Mac from opening the app and, for example, decrypting files with your stored keys. It does not protect the Keychain itself — always lock your Mac when you leave it."),
        ]),
    ]
}
