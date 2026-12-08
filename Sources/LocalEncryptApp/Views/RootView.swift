import LocalEncryptCore
import LocalEncryptSystem
import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @AppStorage("hasCompletedTour") private var hasCompletedTour = false

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            List(selection: $model.section) {
                Section("Protect") {
                    row(.encrypt)
                    row(.decrypt)
                    row(.text)
                }
                Section("Drives") {
                    row(.vaults)
                    row(.disks)
                    row(.automation)
                }
                Section("Manage") {
                    row(.keys)
                    row(.tools)
                    row(.activity)
                    row(.help)
                }
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 220)
            .safeAreaInset(edge: .bottom) {
                Button {
                    model.lockEverythingNow()
                } label: {
                    Label("Lock Everything", systemImage: "lock.fill").frame(maxWidth: .infinity)
                }
                .controlSize(.large)
                .padding(12)
                .help("Lock all encrypted disks and close all vaults now (⇧⌘L)")
            }
        } detail: {
            detail
                .frame(minWidth: 560, minHeight: 480)
        }
        .overlay(alignment: .top) { BannerView() }
        .overlay { if model.isLocked { LockScreen() } }
        .sheet(isPresented: $model.showTour) { TourView() }
        .onAppear {
            model.openWindowAction = openWindow
            if !hasCompletedTour { model.showTour = true }
        }
        .onContinuousHover { _ in model.noteActivity() }
    }

    private func row(_ section: AppSection) -> some View {
        Label(section.title, systemImage: section.symbol)
            .badge(badge(for: section))
            .tag(section)
    }

    private func badge(for section: AppSection) -> Int {
        switch section {
        case .encrypt: return model.jobs.filter { $0.kind == .encrypt && $0.isRunning }.count
        case .decrypt: return model.jobs.filter { $0.kind == .decrypt && $0.isRunning }.count
        case .vaults: return model.vaultStatus.values.filter(\.isOpen).count
        case .disks: return model.volumes.filter { !$0.isInternal && !$0.isEncrypted }.count
        default: return 0
        }
    }

    @ViewBuilder private var detail: some View {
        switch model.section ?? .encrypt {
        case .encrypt: EncryptView()
        case .decrypt: DecryptView()
        case .text: TextView()
        case .vaults: VaultsView()
        case .disks: DisksView()
        case .automation: AutomationView()
        case .keys: KeysView()
        case .tools: ToolsView()
        case .activity: ActivityView()
        case .help: HelpView()
        }
    }
}

private struct BannerView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let banner = model.banner {
            HStack(spacing: 10) {
                Image(systemName: icon(banner.style)).foregroundStyle(color(banner.style))
                Text(banner.message).lineLimit(3)
                Button {
                    model.banner = nil
                } label: { Image(systemName: "xmark") }
                    .buttonStyle(.borderless)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.regularMaterial, in: Capsule())
            .shadow(radius: 6, y: 2)
            .padding(.top, 10)
            .transition(.move(edge: .top).combined(with: .opacity))
            .id(banner.id)
            .accessibilityElement(children: .combine)
        }
    }

    private func icon(_ s: AppModel.Banner.Style) -> String {
        switch s {
        case .success: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    private func color(_ s: AppModel.Banner.Style) -> Color {
        switch s {
        case .success: return .green
        case .info: return .blue
        case .warning: return .orange
        case .error: return .red
        }
    }
}

/// Covers the window while the app is locked (Touch ID / password required).
private struct LockScreen: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ZStack {
            Rectangle().fill(.ultraThickMaterial)
            VStack(spacing: 16) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 60))
                    .foregroundStyle(Color.accentColor)
                Text("LocalEncrypt is locked").font(.title.weight(.semibold))
                Text("Unlock with Touch ID or your Mac password.").foregroundStyle(.secondary)
                Button("Unlock") { model.unlockApp() }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .ignoresSafeArea()
    }
}
