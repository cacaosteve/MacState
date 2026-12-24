import SwiftUI
import AppKit

struct EndpointView: View {
    @ObservedObject var model: EndpointModel
    @Environment(\.scenePhase) private var scenePhase

    private var monitoring: Bool {
        model.phase == .enabled && model.snapshot?.state == .monitoring
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("File activity").font(.largeTitle.bold())
                    Text("Installed service • Endpoint Security").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Refresh") { model.refresh() }.disabled(model.busy)
                if model.phase == .enabled {
                    Button("Update extension") { model.setEnabled(true) }
                        .disabled(model.busy)
                    Button("Disable extension") { model.setEnabled(false) }
                        .disabled(model.busy)
                } else if model.phase != .needsRestart {
                    Button("Enable extension") { model.setEnabled(true) }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.busy)
                }
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 11) {
                    HStack {
                        Image(systemName: monitoring ? "checkmark.circle.fill" : "info.circle")
                            .font(.title2)
                            .foregroundStyle(monitoring ? Color.green : Color.secondary)
                        Text(title).font(.title2.bold())
                        Spacer()
                        if model.busy { ProgressView().controlSize(.small) }
                    }
                    Text(MonitorIdentity.target).font(.callout.monospaced()).textSelection(.enabled)
                    Text(detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if model.phase == .enabled, model.snapshot?.historyPersistent == false {
                        Text("The protected history file is unavailable. New events remain in memory until storage is safe and writable.")
                            .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    }
                    if let error = model.error {
                        Text(error).foregroundStyle(.red).textSelection(.enabled)
                    }
                    if model.phase == .needsApproval || model.snapshot?.state == .needsFullDiskAccess {
                        Button("Open System Settings") { openSettings() }
                    }
                    if model.phase == .enabled, let state = model.snapshot?.state, state != .monitoring {
                        Button("Retry monitoring") { model.poll(retry: true) }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(9)
            }

            HStack {
                Text("Recent operations").font(.headline)
                Spacer()
                Text(model.snapshot?.historyPersistent == true
                     ? "Last \(MonitorSnapshot.capacity) • Saved on this Mac"
                     : "Last \(MonitorSnapshot.capacity) • Temporary until saved")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if let events = model.snapshot?.events, !events.isEmpty {
                Table(events) {
                    TableColumn("Process") { row in
                        Text(row.process).fontWeight(.medium).lineLimit(1).textSelection(.enabled)
                    }.width(min: 170, ideal: 240)
                    TableColumn("PID") { row in
                        Text(String(row.pid)).monospacedDigit()
                    }.width(65)
                    TableColumn("Code identity") { row in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(row.signingIdentifier ?? "Unsigned or unavailable")
                                .fontWeight(.medium).lineLimit(1).textSelection(.enabled)
                            if let team = row.teamIdentifier {
                                Text("Team \(team)").font(.caption).foregroundStyle(.secondary)
                                    .lineLimit(1).textSelection(.enabled)
                            }
                        }
                    }.width(min: 190, ideal: 260)
                    TableColumn("Operation") { row in
                        Text(row.label)
                    }.width(min: 150, ideal: 190)
                    TableColumn("Time") { row in
                        Text(row.time.formatted(date: .abbreviated, time: .standard)).monospacedDigit()
                    }.width(min: 175, ideal: 210)
                }
            } else {
                VStack(spacing: 10) {
                    Image(systemName: "doc.text.magnifyingglass").font(.largeTitle)
                    Text(monitoring ? "Waiting for the first change" : "No file activity to display")
                        .font(.headline)
                    Text(monitoring ? "Routine checks that leave the file unchanged won’t appear here."
                         : "Activity appears once the extension is monitoring the installed file.")
                }
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            Text("Each row names the process macOS observed. One save can produce several operations. The Policy tab shows what MacState verified or repaired.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(22)
        .task {
            model.refresh()
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 2_000_000_000) } catch { break }
                model.poll()
            }
        }
        .onChange(of: scenePhase) { phase in
            if phase == .active { model.refresh() }
        }
    }

    private var title: String {
        switch model.phase {
        case .checking: return "Checking extension status"
        case .off: return "Monitoring is off"
        case .changing: return "Updating extension"
        case .needsApproval: return "Waiting for macOS approval"
        case .needsRestart: return "Restart required"
        case .failed: return "Extension request failed"
        case .enabled:
            switch model.snapshot?.state {
            case .monitoring: return "Monitoring"
            case .needsFullDiskAccess: return "Full Disk Access required"
            case .notEntitled: return "Endpoint Security entitlement missing"
            case .notPrivileged: return "Extension privileges missing"
            case .tooManyClients: return "Endpoint Security client limit reached"
            case .filterFailed: return "File filter failed"
            case .subscriptionFailed: return "Subscription failed"
            case .connectionFailed: return "Endpoint Security unavailable"
            case nil: return model.error == nil ? "Connecting to extension" : "Extension unavailable"
            }
        }
    }

    private var detail: String {
        switch model.phase {
        case .checking, .changing: return "Waiting for macOS to report the extension state."
        case .off: return "Enable the extension to see which process changes the installed file. Local demo files are excluded."
        case .needsApproval: return "Approve MacState File Monitor in System Settings. Keep this app open while approving."
        case .needsRestart: return "Restart your Mac to finish the extension change."
        case .failed: return "Check the app’s location, signing and approval, then refresh."
        case .enabled:
            switch model.snapshot?.state {
            case .monitoring: return "Watching for writes, permission changes, renames and removal. No file contents are collected."
            case .needsFullDiskAccess: return "In Privacy & Security → Full Disk Access, enable MacState File Monitor, then retry monitoring."
            case .notEntitled: return "The extension needs a provisioning profile with Endpoint Security enabled."
            case .notPrivileged: return "Use the system extension installed by macOS."
            case .filterFailed, .subscriptionFailed: return "The extension could not subscribe to just this file. Monitoring is stopped."
            case .tooManyClients, .connectionFailed: return "macOS could not start another Endpoint Security client. Retry when available."
            case nil: return "macOS enabled the extension. A live subscription has yet to be confirmed."
            }
        }
    }

    private func openSettings() {
        if model.snapshot?.state == .needsFullDiskAccess,
           let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"),
           NSWorkspace.shared.open(url) { return }
        NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/System Settings.app"))
    }
}

private extension FileActivity {
    var label: String {
        switch operation {
        case .permissions: return mode.map { "Set permissions to \($0)" } ?? "Set permissions"
        case .ownership: return "Set ownership"
        case .write: return "Wrote data"
        case .truncated: return "Truncated file"
        case .created: return "Created file"
        case .replaced: return "Replaced file"
        case .renamedIn: return "Renamed into place"
        case .renamedAway: return "Renamed away"
        case .removed: return "Removed file"
        }
    }
}
