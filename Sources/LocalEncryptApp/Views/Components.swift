import AppKit
import LocalEncryptCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Page scaffolding

/// Standard page layout: a title, a one-line explanation and scrolling content.
struct Page<Content: View>: View {
    let section: AppSection
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                VStack(alignment: .leading, spacing: 4) {
                    Label(section.title, systemImage: section.symbol)
                        .font(.largeTitle.weight(.semibold))
                    Text(section.subtitle)
                        .font(.title3)
                        .foregroundStyle(.secondary)
                }
                content
            }
            .padding(28)
            .frame(maxWidth: 900, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// A rounded box grouping related controls.
struct Card<Content: View>: View {
    var title: String?
    var systemImage: String?
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let title {
                if let systemImage {
                    Label(title, systemImage: systemImage).font(.headline)
                } else {
                    Text(title).font(.headline)
                }
            }
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator, lineWidth: 0.5))
    }
}

/// A short explanatory note with an icon.
struct InfoNote: View {
    enum Style { case info, tip, warning, danger }
    var style: Style = .info
    let text: String

    init(_ text: String, style: Style = .info) {
        self.text = text
        self.style = style
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon).foregroundStyle(color)
            Text(text)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
    }

    private var icon: String {
        switch style {
        case .info: return "info.circle.fill"
        case .tip: return "lightbulb.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .danger: return "exclamationmark.octagon.fill"
        }
    }

    private var color: Color {
        switch style {
        case .info: return .blue
        case .tip: return .green
        case .warning: return .orange
        case .danger: return .red
        }
    }
}

/// Small "(?)" button that shows an explanation in a popover.
struct HelpButton: View {
    let text: String
    @State private var shown = false

    init(_ text: String) { self.text = text }

    var body: some View {
        Button {
            shown.toggle()
        } label: {
            Image(systemName: "questionmark.circle")
        }
        .buttonStyle(.borderless)
        .help(text)
        .popover(isPresented: $shown, arrowEdge: .bottom) {
            Text(text)
                .font(.callout)
                .padding()
                .frame(width: 320)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

// MARK: - Drop zone

struct DropZone: View {
    let title: String
    let subtitle: String
    let symbol: String
    var allowsDirectories = true
    var allowedTypes: [UTType]? = nil
    let onURLs: ([URL]) -> Void

    @State private var targeted = false

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: symbol)
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(targeted ? Color.accentColor : .secondary)
            Text(title).font(.title3.weight(.medium))
            Text(subtitle).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button("Choose…") { choose() }
                .controlSize(.large)
        }
        .padding(28)
        .frame(maxWidth: .infinity, minHeight: 190)
        .background(
            RoundedRectangle(cornerRadius: 14)
                .fill(targeted ? Color.accentColor.opacity(0.10) : Color.secondary.opacity(0.05))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [8, 6]))
                .foregroundStyle(targeted ? Color.accentColor : Color.secondary.opacity(0.4))
        )
        .dropDestination(for: URL.self) { urls, _ in
            let files = urls.filter(\.isFileURL)
            guard !files.isEmpty else { return false }
            onURLs(files)
            return true
        } isTargeted: { targeted = $0 }
        .accessibilityElement(children: .combine)
        .accessibilityHint("Drop files here or choose them with the button.")
    }

    private func choose() {
        let urls = FilePanels.open(files: true, directories: allowsDirectories, multiple: true, types: allowedTypes)
        if !urls.isEmpty { onURLs(urls) }
    }
}

// MARK: - File panels

@MainActor
enum FilePanels {
    static func open(files: Bool = true, directories: Bool = false, multiple: Bool = false,
                     types: [UTType]? = nil, message: String? = nil, prompt: String? = nil) -> [URL] {
        let panel = NSOpenPanel()
        panel.canChooseFiles = files
        panel.canChooseDirectories = directories
        panel.allowsMultipleSelection = multiple
        panel.canCreateDirectories = directories
        panel.resolvesAliases = true
        if let types { panel.allowedContentTypes = types }
        if let message { panel.message = message }
        if let prompt { panel.prompt = prompt }
        return panel.runModal() == .OK ? panel.urls : []
    }

    static func save(name: String, message: String? = nil, types: [UTType]? = nil) -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        if let types { panel.allowedContentTypes = types }
        if let message { panel.message = message }
        return panel.runModal() == .OK ? panel.url : nil
    }

    static func chooseFolder(message: String) -> URL? {
        open(files: false, directories: true, multiple: false, message: message, prompt: "Choose").first
    }
}

extension UTType {
    static let lenc = UTType(exportedAs: "com.localencrypt.lenc", conformingTo: .data)
}

// MARK: - Password entry

/// Password + confirmation with a live strength meter and a generator.
struct NewPasswordFields: View {
    @Binding var password: String
    @Binding var confirmation: String
    var allowWeak = false
    @State private var reveal = false

    var strength: PasswordStrength { PasswordStrength.evaluate(password) }

    var mismatch: Bool { !confirmation.isEmpty && confirmation != password }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Group {
                    if reveal {
                        TextField("Password", text: $password)
                    } else {
                        SecureField("Password", text: $password)
                    }
                }
                .textFieldStyle(.roundedBorder)
                .textContentType(.newPassword)
                Button {
                    reveal.toggle()
                } label: {
                    Image(systemName: reveal ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
                .help(reveal ? "Hide password" : "Show password")
                Button("Generate") {
                    let generated = PasswordGenerator.generate()
                    password = generated
                    confirmation = generated
                    reveal = true
                }
                .help("Create a strong random password. Remember to save it somewhere safe, such as a password manager.")
            }
            if !reveal {
                SecureField("Confirm password", text: $confirmation)
                    .textFieldStyle(.roundedBorder)
            }
            if !password.isEmpty {
                StrengthMeter(strength: strength)
            }
            if mismatch && !reveal {
                Label("The passwords don't match.", systemImage: "xmark.circle.fill")
                    .foregroundStyle(.red).font(.callout)
            }
            if !password.isEmpty && !allowWeak, let problem = policyProblem {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange).font(.callout)
            }
        }
        // While the password is visible there is no confirmation field: keep them in sync.
        .onChange(of: password) { _, new in if reveal { confirmation = new } }
        .onChange(of: reveal) { _, on in if on { confirmation = password } }
    }

    private var policyProblem: String? {
        do { try PasswordPolicy.check(password); return nil } catch { return error.localizedDescription }
    }

    /// Whether a password + confirmation pair may be used for encrypting.
    static func isAcceptable(password: String, confirmation: String, allowWeak: Bool = false) -> Bool {
        guard !password.isEmpty, password == confirmation else { return false }
        return allowWeak || (try? PasswordPolicy.check(password)) != nil
    }
}

struct StrengthMeter: View {
    let strength: PasswordStrength

    var color: Color {
        switch strength.level {
        case .veryWeak: return .red
        case .weak: return .orange
        case .fair: return .yellow
        case .strong: return .green
        case .veryStrong: return .mint
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                ProgressView(value: strength.fraction)
                    .tint(color)
                    .frame(maxWidth: 260)
                Text("\(strength.level.label) · about \(Int(strength.bits)) bits")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ForEach(strength.feedback, id: \.self) { tip in
                Text("• " + tip).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// A password field with a reveal toggle, for unlocking.
struct UnlockPasswordField: View {
    let title: String
    @Binding var text: String
    var onSubmit: () -> Void = {}
    @State private var reveal = false

    var body: some View {
        HStack {
            Group {
                if reveal {
                    TextField(title, text: $text)
                } else {
                    SecureField(title, text: $text)
                }
            }
            .textFieldStyle(.roundedBorder)
            .textContentType(.password)
            .onSubmit(onSubmit)
            Button {
                reveal.toggle()
            } label: {
                Image(systemName: reveal ? "eye.slash" : "eye")
            }
            .buttonStyle(.borderless)
            .help(reveal ? "Hide password" : "Show password")
        }
    }
}

// MARK: - Key file picker

struct KeyFilePicker: View {
    @Binding var url: URL?
    var label = "Key file"

    var body: some View {
        HStack {
            Image(systemName: "key.horizontal")
            if let url {
                Text(url.lastPathComponent).lineLimit(1).truncationMode(.middle)
                Button("Remove") { self.url = nil }.buttonStyle(.link)
            } else {
                Text("No \(label.lowercased()) selected").foregroundStyle(.secondary)
            }
            Spacer()
            Button("Choose…") {
                if let u = FilePanels.open(message: "Choose the key file. Any file works, as long as it never changes.").first {
                    url = u
                }
            }
        }
    }
}

// MARK: - Recipients

/// Lets the user pick contacts and their own keys as recipients.
struct RecipientPicker: View {
    @Environment(AppModel.self) private var model
    @Binding var selected: Set<String> // public key strings

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if model.identities.isEmpty && model.config.contacts.isEmpty {
                Text("You have no keys or contacts yet. Create a key pair or add a contact in Keys & Contacts.")
                    .font(.callout).foregroundStyle(.secondary)
                Button("Open Keys & Contacts") { model.section = .keys }
            }
            ForEach(model.identities) { id in
                Toggle(isOn: binding(for: id.publicKey)) {
                    HStack {
                        Image(systemName: "person.crop.circle.badge.checkmark")
                        Text("\(id.name) (you)")
                        Text(id.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
            ForEach(model.config.contacts) { contact in
                Toggle(isOn: binding(for: contact.publicKey)) {
                    HStack {
                        Image(systemName: "person.crop.circle")
                        Text(contact.name)
                        Text(contact.recipient?.fingerprint ?? "invalid key")
                            .font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func binding(for key: String) -> Binding<Bool> {
        Binding(
            get: { selected.contains(key) },
            set: { on in if on { selected.insert(key) } else { selected.remove(key) } }
        )
    }
}

// MARK: - Jobs

struct JobList: View {
    @Environment(AppModel.self) private var model
    let kind: Job.Kind

    var body: some View {
        let jobs = model.jobs.filter { $0.kind == kind }
        if !jobs.isEmpty {
            Card(title: "Progress", systemImage: "list.bullet.rectangle") {
                ForEach(jobs) { job in
                    JobRow(job: job)
                    if job.id != jobs.last?.id { Divider() }
                }
                if jobs.contains(where: { !$0.isRunning }) {
                    Button("Clear Finished") { model.clearFinishedJobs(kind: kind) }
                        .buttonStyle(.link)
                }
            }
        }
    }
}

struct JobRow: View {
    let job: Job

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            icon.frame(width: 22)
            VStack(alignment: .leading, spacing: 3) {
                Text(job.title).lineLimit(1).truncationMode(.middle)
                switch job.state {
                case .running:
                    if let f = job.fraction {
                        ProgressView(value: f)
                        Text("\(ByteCountFormatter.string(fromByteCount: job.done, countStyle: .file)) of \(ByteCountFormatter.string(fromByteCount: job.total, countStyle: .file))")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        ProgressView().progressViewStyle(.linear)
                        Text("Preparing… (deriving the key takes a moment by design)")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                case .done:
                    if let detail = job.detail {
                        Text(detail).font(.caption).foregroundStyle(.secondary)
                    }
                case .failed(let message):
                    Text(message).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                case .cancelled:
                    Text("Cancelled. Nothing was written.").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            switch job.state {
            case .running:
                Button("Cancel") { job.control.cancel() }
            case .done(let url?):
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
            default:
                EmptyView()
            }
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder private var icon: some View {
        switch job.state {
        case .running: ProgressView().controlSize(.small)
        case .done: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
        case .failed: Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
        case .cancelled: Image(systemName: "stop.circle").foregroundStyle(.secondary)
        }
    }
}

// MARK: - Misc

/// Monospaced text with a copy button.
struct CopyableText: View {
    let text: String
    var lineLimit: Int? = 1
    @State private var copied = false

    var body: some View {
        HStack {
            Text(text)
                .font(.body.monospaced())
                .lineLimit(lineLimit)
                .truncationMode(.middle)
                .textSelection(.enabled)
            Spacer(minLength: 4)
            Button {
                Clipboard.copy(text)
                copied = true
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 1_500_000_000)
                    copied = false
                }
            } label: {
                Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
            }
        }
    }
}

enum Clipboard {
    /// Copies text. With `sensitive`, the item is marked concealed so clipboard managers skip it.
    @MainActor
    static func copy(_ text: String, sensitive: Bool = false) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        if sensitive {
            pb.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        }
    }

    @MainActor
    static func string() -> String? {
        NSPasteboard.general.string(forType: .string)
    }
}

extension Int64 {
    var fileSize: String { ByteCountFormatter.string(fromByteCount: self, countStyle: .file) }
}

extension UInt64 {
    var fileSize: String { ByteCountFormatter.string(fromByteCount: Int64(clamping: self), countStyle: .file) }
}

/// List of picked files with remove buttons.
struct FileChips: View {
    @Binding var urls: [URL]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(urls, id: \.self) { url in
                HStack {
                    Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                        .resizable().frame(width: 20, height: 20)
                    Text(url.lastPathComponent).lineLimit(1).truncationMode(.middle)
                    Text(url.deletingLastPathComponent().path)
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.head)
                    Spacer()
                    Button {
                        urls.removeAll { $0 == url }
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                    }
                    .buttonStyle(.borderless)
                    .help("Remove from the list")
                }
            }
        }
    }
}
