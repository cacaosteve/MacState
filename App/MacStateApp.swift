import SwiftUI

@main
struct MacStateApp: App {
    @StateObject private var model = AgentModel()
    #if MACSTATE_ENDPOINT
    @StateObject private var endpoint = EndpointModel()
    #endif
    var body: some Scene {
        WindowGroup("MacState") {
            Group {
                #if MACSTATE_ENDPOINT
                TabView {
                    EndpointView(model: endpoint)
                        .tabItem { Label("File activity", systemImage: "waveform.path.ecg") }
                    ContentView(model: model)
                        .tabItem { Label("Policy", systemImage: "checkmark.shield") }
                }
                #else
                ContentView(model: model)
                #endif
            }
                .frame(minWidth: 740, minHeight: 680)
                .task {
                    await model.request(reconcile: false, automatic: true)
                    while !Task.isCancelled {
                        do { try await Task.sleep(nanoseconds: 3_000_000_000) }
                        catch { break }
                        await model.request(reconcile: false, automatic: true)
                    }
                }
        }
        .defaultSize(width: 900, height: 840)
    }
}

struct ContentView: View {
    @ObservedObject var model: AgentModel
    @State private var confirmDisconnect = false
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("MacState").font(.largeTitle.bold())
                    Text("Endpoint policy • Status and recent activity").foregroundStyle(.secondary)
                }
                Spacer()
                Picker("Connection", selection: $model.mode) {
                    ForEach(ConnectionMode.allCases) { Text($0.rawValue).tag($0) }
                }
                .labelsHidden().frame(width: 180).disabled(model.busy)
                .onChange(of: model.mode) { _ in model.switchMode() }
            }
            GroupBox {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 10) {
                        Image(systemName: statusIcon).font(.title2).foregroundStyle(statusColor)
                        VStack(alignment: .leading) {
                            Text(model.statusTitle).font(.title2.bold())
                            if let updated = model.lastUpdated {
                                Text("Checked \(updated.formatted(date: .omitted, time: .standard))")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if model.busy { ProgressView().controlSize(.small) }
                        Button("Refresh") { Task { await model.request(reconcile: false) } }
                        Button("Reconcile") { Task { await model.request(reconcile: true) } }
                            .buttonStyle(.borderedProminent)
                    }
                    .disabled(model.busy)
                    Text(model.statePath).font(.caption.monospaced()).textSelection(.enabled)
                    if let metadata = model.latestMetadata {
                        Text("Mode \(metadata.mode)   Owner \(metadata.uid):\(metadata.gid)   Size \(metadata.size) bytes")
                            .font(.callout.monospaced())
                    }
                    if let reasons = model.report?.observation?.reasons, !reasons.isEmpty {
                        Text("Drift: " + reasons.joined(separator: ", ")).foregroundStyle(.orange)
                    }
                    if let error = model.error ?? model.report?.error {
                        Text(error.trimmingCharacters(in: .whitespacesAndNewlines))
                            .foregroundStyle(.red).textSelection(.enabled)
                    }
                    if model.mode == .demo {
                        Divider()
                        HStack {
                            Text("Local demo runs as your account. It keeps enforcing when this window closes.")
                                .font(.caption).foregroundStyle(.secondary)
                            Spacer()
                            Button(model.demoRunning ? "Restart demo service" : "Start demo service") {
                                Task { await model.startDemo() }
                            }
                            if model.demoRunning {
                                Button("Stop demo service") { Task { await model.stopDemo() } }
                            }
                        }.disabled(model.busy)
                    }
                }.padding(8)
            }
            GroupBox("Fleet connection") {
                VStack(alignment: .leading, spacing: 9) {
                    HStack {
                        Text(model.fleetSummary).font(.headline)
                        Spacer()
                        if !model.fleetEnrollmentPending, let url = URL(string: model.fleetServerURL), ["http", "https"].contains(url.scheme ?? "") {
                            Link("Open dashboard", destination: url)
                        }
                        if model.fleetStatus != nil || model.fleetStateUnavailable || model.fleetEnrollmentPending {
                            if let checked = model.fleetStatus?.lastCheckIn {
                                Text("Last contact \(checked.formatted(date: .abbreviated, time: .standard))")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            if !model.fleetEnrollmentPending {
                                Button("Reconnect") { Task { await model.reconnectFleet() } }
                                    .disabled(!model.fleetCanEnroll)
                            }
                            Button("Disconnect") { confirmDisconnect = true }
                        }
                    }
                    if model.fleetStateUnavailable {
                        Text("The local enrollment or status is missing, unreadable, or unsafe. Reconnect to retry, or disconnect to remove the local enrollment. Check the sync directory's permissions if the problem persists.")
                            .font(.caption).foregroundStyle(.red)
                    } else if model.fleetSystemState == .unavailable {
                        Text("System reporting configuration is unsafe or belongs to another account. Ask an administrator to check it.")
                            .font(.caption).foregroundStyle(.red)
                    } else if model.fleetEnrollmentPending {
                        Text("Enrollment was interrupted. Resume it using the saved request, or disconnect to discard local state. The server may already have created a device.")
                            .font(.caption).foregroundStyle(.secondary)
                        Button("Resume enrollment") { Task { await model.resumeFleetEnrollment() } }
                            .disabled(!model.fleetCanEnroll)
                    } else if model.fleetStatus == nil {
                        HStack {
                            TextField("Server URL", text: $model.fleetServerURL)
                            TextField("Device name", text: $model.fleetDeviceName)
                        }
                        HStack {
                            SecureField("One-time enrollment token from the dashboard", text: $model.fleetEnrollmentToken)
                            Button("Enroll & connect") { Task { await model.enrollFleet() } }
                                .disabled(!model.fleetCanEnroll || model.fleetEnrollmentToken.isEmpty)
                        }
                        Text(model.fleetCanEnroll ? "Sign in to the web dashboard to create an enrollment token." : "Start the local demo service before enrolling.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else if let status = model.fleetStatus {
                        Text("\(status.serverURL) · Device \(status.deviceID.uuidString)")
                            .font(.caption.monospaced()).textSelection(.enabled)
                        if let guidance = status.guidance() {
                            Text(guidance).font(.caption).foregroundStyle(.orange)
                        }
                        if status.pending { Text("A snapshot is queued for retry. Local enforcement continues offline.").font(.caption) }
                        if let retry = status.scheduledRetry() {
                            if let date = retry.notBefore {
                                Text("\(retry.failures) consecutive reporting \(retry.failures == 1 ? "failure" : "failures"). Retry after \(date.formatted(date: .abbreviated, time: .standard)); launchd may run it later.")
                                    .font(.caption).foregroundStyle(.orange)
                            } else {
                                Text("\(retry.failures) consecutive reporting \(retry.failures == 1 ? "failure" : "failures"). Eligible to retry on the next scheduled run.")
                                    .font(.caption).foregroundStyle(.orange)
                            }
                        }
                        if model.mode == .installed {
                            Text(model.fleetSystemState == .configured
                                 ? "System reporting is configured. Select Reconnect to hand over from any login agent; check-ins can continue after logout."
                                 : "Fleet reporting runs while this user is logged in. The local policy service continues after logout.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if let failure = model.fleetError { Text(failure).font(.caption).foregroundStyle(.red) }
                }.padding(6).disabled(model.busy)
            }
            HStack {
                Text("Recent events").font(.headline)
                Spacer()
                Text("Last 100 • Clears when the service restarts").font(.caption).foregroundStyle(.secondary)
            }
            if model.events.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "list.bullet.rectangle").font(.largeTitle).foregroundStyle(.secondary)
                    Text("No events yet").font(.headline)
                    Text("Start the demo service to see live policy checks and repairs.")
                        .foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(Array(model.events.enumerated()), id: \.offset) { _, event in
                            EventRow(event: event)
                        }
                    }
                }
            }
            Text("Reconcile restores the approved policy. This app cannot change the policy or choose another target.")
                .font(.caption).foregroundStyle(.secondary)
        }.padding(22)
            .confirmationDialog("Disconnect from fleet?", isPresented: $confirmDisconnect, titleVisibility: .visible) {
                Button("Disconnect", role: .destructive) { Task { await model.disconnectFleet() } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This removes the local credential, any pending enrollment and queued snapshot. If enrollment may have reached the server, check the dashboard and revoke the device separately. Local policy enforcement continues.")
            }
    }
    private var statusIcon: String {
        if model.error != nil || model.report?.error != nil { return "exclamationmark.triangle.fill" }
        return model.report?.observation?.compliant == true ? "checkmark.shield.fill" : "circle.dashed"
    }
    private var statusColor: Color {
        if model.error != nil || model.report?.error != nil { return .orange }
        return model.report?.observation?.compliant == true ? .green : .secondary
    }
}

struct EventRow: View {
    let event: Event
    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 7) {
                HStack {
                    Text(event.outcome.capitalized).font(.headline)
                        .foregroundStyle(event.outcome == "error" ? Color.red : Color.primary)
                    Text(event.trigger).foregroundStyle(.secondary)
                    Spacer()
                    Text(event.time.formatted(date: .abbreviated, time: .standard))
                        .font(.caption).foregroundStyle(.secondary)
                }
                if !event.details.isEmpty { Text(event.details.joined(separator: ", ")).font(.callout) }
                DisclosureGroup("Before and after") {
                    HStack(alignment: .top) {
                        metadata("Before", observation: event.before)
                        Spacer()
                        Image(systemName: "arrow.right").foregroundStyle(.secondary)
                        Spacer()
                        metadata("After", observation: event.after)
                    }.padding(.top, 5)
                }
                if let failure = event.failure {
                    Text("Failed at \(failure.stage.rawValue) • Replacement \(failure.replacementCommitted ? "already applied" : "not applied")")
                        .font(.caption.bold()).foregroundStyle(.red)
                }
                if let secondary = event.afterInspectionError {
                    Text("After inspection: " + secondary).font(.caption).foregroundStyle(.red)
                }
            }.padding(6).textSelection(.enabled)
        }
    }
    @ViewBuilder private func metadata(_ title: String, observation: Observation?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            if let metadata = observation?.metadata {
                Text("\(metadata.mode) · \(metadata.uid):\(metadata.gid) · \(metadata.size) B").font(.caption.monospaced())
                Text("inode \(metadata.inode)").font(.caption2.monospaced()).foregroundStyle(.secondary)
            } else {
                Text(observation?.reasons.contains("missing") == true ? "Missing file" : "Unavailable")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}
