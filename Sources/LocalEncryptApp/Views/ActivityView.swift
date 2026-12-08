import LocalEncryptCore
import SwiftUI

struct ActivityView: View {
    @Environment(AppModel.self) private var model
    @State private var filter = ""
    @State private var confirmClear = false

    private var entries: [ActivityEntry] {
        guard !filter.isEmpty else { return model.activity }
        return model.activity.filter { $0.message.localizedCaseInsensitiveContains(filter) }
    }

    var body: some View {
        Page(section: .activity) {
            HStack {
                TextField("Filter", text: $filter)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 260)
                Spacer()
                Toggle("Keep an activity log", isOn: Binding(
                    get: { model.preferences.keepActivityLog },
                    set: { on in model.saveConfig { $0.preferences.keepActivityLog = on } }
                ))
                Button { model.reloadActivity() } label: { Label("Refresh", systemImage: "arrow.clockwise") }
                Button("Clear…") { confirmClear = true }
            }
            Text("The log records what happened (for example “Locked disk Backup”), never file contents, passwords or keys. It is stored only on this Mac and shared with the `lenc` command.")
                .font(.callout).foregroundStyle(.secondary)

            if entries.isEmpty {
                Text(model.activity.isEmpty ? "Nothing has happened yet." : "No entries match the filter.")
                    .foregroundStyle(.secondary)
                    .padding()
            } else {
                Card {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(entries) { entry in
                            HStack(alignment: .firstTextBaseline, spacing: 10) {
                                Image(systemName: icon(entry.level)).foregroundStyle(color(entry.level))
                                Text(entry.date.formatted(date: .abbreviated, time: .standard))
                                    .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                    .frame(width: 170, alignment: .leading)
                                Text(entry.source).font(.caption).foregroundStyle(.secondary).frame(width: 44, alignment: .leading)
                                Text(entry.message).textSelection(.enabled)
                                Spacer(minLength: 0)
                            }
                        }
                    }
                }
            }
        }
        .onAppear { model.reloadActivity() }
        .confirmationDialog("Clear the activity log?", isPresented: $confirmClear) {
            Button("Clear Log", role: .destructive) {
                model.log.clear()
                model.reloadActivity()
            }
        }
    }

    private func icon(_ level: ActivityEntry.Level) -> String {
        switch level {
        case .info: return "info.circle"
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    private func color(_ level: ActivityEntry.Level) -> Color {
        switch level {
        case .info: return .secondary
        case .success: return .green
        case .warning: return .orange
        case .error: return .red
        }
    }
}
