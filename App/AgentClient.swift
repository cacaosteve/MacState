import Foundation
import Combine
import Darwin
import Security

struct CommandResult {
    let data: Data
    let error: String
    let status: Int32
}

// Run helpers off the main thread and drain both pipes concurrently. The UI never
// gains root privileges or sends arbitrary commands through the daemon's XPC API.
enum Commands {
    static func run(_ executable: URL, _ arguments: [String], input: Data? = nil, timeout: TimeInterval = 20) async throws -> CommandResult {
        try await Task.detached(priority: .userInitiated) {
            guard (input?.count ?? 0) <= 16_384 else { throw StateError.message("Helper input is too large") }
            let process = Process()
            process.executableURL = executable
            process.arguments = arguments
            let output = Pipe(), errors = Pipe()
            process.standardOutput = output; process.standardError = errors
            let incoming = input.map { _ in Pipe() }
            if let incoming { process.standardInput = incoming } else { process.standardInput = FileHandle.nullDevice }
            try process.run()
            let watchdog = DispatchWorkItem { if process.isRunning { process.terminate() } }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)
            let errorTask = Task.detached { errors.fileHandleForReading.readDataToEndOfFile() }
            if let input, let incoming {
                try incoming.fileHandleForWriting.write(contentsOf: input)
                try incoming.fileHandleForWriting.close()
            }
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            watchdog.cancel()
            let errorData = await errorTask.value
            return CommandResult(data: data, error: String(decoding: errorData, as: UTF8.self),
                                 status: process.terminationStatus)
        }.value
    }
    static func checked(_ executable: String, _ arguments: [String]) async throws {
        let result = try await run(URL(fileURLWithPath: executable), arguments)
        guard result.status == 0 else {
            throw StateError.message(result.error.isEmpty ? "Command failed (\(result.status))" : result.error)
        }
    }
}

enum ConnectionMode: String, CaseIterable, Identifiable {
    case demo = "Local demo", installed = "Installed service"
    var id: Self { self }
}

@MainActor
final class AgentModel: ObservableObject {
    #if MACSTATE_ENDPOINT
    @Published var mode: ConnectionMode = .installed
    #else
    @Published var mode: ConnectionMode = .demo
    #endif
    @Published var report: Report?
    @Published var error: String?
    @Published var busy = false
    @Published var lastUpdated: Date?
    @Published var demoRunning = false
    @Published var fleetServerURL = "http://127.0.0.1:8787"
    @Published var fleetDeviceName = Host.current().localizedName ?? "Managed Mac"
    @Published var fleetEnrollmentToken = ""
    @Published var fleetStatus: FleetConnectionStatus?
    @Published var fleetError: String?
    @Published var fleetStateUnavailable = false
    @Published var fleetEnrollmentPending = false
    @Published var fleetSystemState: FleetSystemSync.State = .absent
    private var generation = 0
    private let serviceName: String
    private let directoryOverride: URL?
    init(demoDirectory: URL? = nil, serviceName: String? = nil) {
        directoryOverride = demoDirectory
        self.serviceName = serviceName ?? "dev.macstate.gui-demo.\(getuid())"
    }
    private var domain: String { "gui/\(getuid())" }
    private var demoDirectory: URL {
        directoryOverride ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("MacStateDemo", isDirectory: true)
    }
    private var configURL: URL { demoDirectory.appendingPathComponent("config.json") }
    private var plistURL: URL { demoDirectory.appendingPathComponent(serviceName + ".plist") }
    private var helperDirectory: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers") }
    var statePath: String {
        mode == .demo ? demoDirectory.appendingPathComponent("state/managed.json").path
            : "/Library/Application Support/MacState/state/managed.json"
    }
    var statusTitle: String {
        if error != nil { return "Unable to check" }
        guard let report else { return "Not connected" }
        if report.error != nil { return "Inspection or repair failed" }
        return report.observation?.compliant == true ? "Compliant" : "Needs reconciliation"
    }
    var events: [Event] { report.map { Array($0.events.reversed()) } ?? [] }
    var latestMetadata: FileMetadata? { report?.observation?.metadata }

    func switchMode() {
        generation += 1
        report = nil; error = nil; lastUpdated = nil
        fleetStatus = nil; fleetError = nil; fleetStateUnavailable = false; fleetEnrollmentPending = false
        loadFleetStatus()
        Task { await request(reconcile: false) }
    }
    func request(reconcile: Bool, automatic: Bool = false) async {
        loadFleetStatus()
        guard !busy else { return }
        if automatic && mode == .demo && !FileManager.default.fileExists(atPath: configURL.path) { return }
        busy = true
        let token = generation
        let selectedMode = mode
        defer { busy = false }
        do {
            let executable = selectedMode == .demo ? helperDirectory.appendingPathComponent("macstate")
                : URL(fileURLWithPath: "/Library/Application Support/MacState/bin/macstate")
            if selectedMode == .installed && !FileManager.default.fileExists(atPath: executable.path) {
                throw StateError.message("The system service is not installed. Choose Local demo, or follow the installation steps in README.")
            }
            let arguments = selectedMode == .demo ? ["--lab-config", configURL.path] : []
            let result = try await Commands.run(executable, arguments + [reconcile ? "reconcile" : "status"])
            guard token == generation else { return }
            guard !result.data.isEmpty else {
                throw StateError.message(result.error.isEmpty ? "Service did not respond. Start the demo service, then refresh." : result.error)
            }
            let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
            let decoded = try decoder.decode(Report.self, from: result.data)
            guard decoded.protocolVersion == Contract.version else { throw StateError.message("Unsupported service version") }
            report = decoded; error = nil; lastUpdated = Date()
            if selectedMode == .demo { demoRunning = true }
        } catch {
            guard token == generation else { return }
            self.error = String(describing: error)
            // A stale compliant report must not look like current state.
            report = nil
        }
    }
    private func pin(_ executable: URL) throws -> String {
        var code: SecStaticCode?
        var info: CFDictionary?
        let status = SecStaticCodeCreateWithPath(executable as CFURL, [], &code)
        guard status == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let hash = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else {
            throw StateError.message("Could not validate bundled helper signature")
        }
        return "cdhash H\"" + hash.map { String(format: "%02x", $0) }.joined() + "\""
    }
    func startDemo() async {
        guard !busy else { return }
        busy = true; error = nil
        defer { busy = false }
        do {
            let cli = helperDirectory.appendingPathComponent("macstate")
            let daemon = helperDirectory.appendingPathComponent("macstated")
            let state = demoDirectory.appendingPathComponent("state", isDirectory: true)
            try FileManager.default.createDirectory(at: state, withIntermediateDirectories: true,
                                                   attributes: [.posixPermissions: 0o700])
            let config: [String: Any] = ["serviceName": serviceName, "stateDirectory": state.path,
                "allowedUID": getuid(), "clientRequirement": try pin(cli),
                "serverRequirement": try pin(daemon), "intervalSeconds": 10]
            // Stop the old job before replacing pins, including after an Xcode rebuild.
            _ = try await Commands.run(URL(fileURLWithPath: "/bin/launchctl"), ["bootout", domain + "/" + serviceName])
            try await waitUntilUnloaded(serviceName)
            demoRunning = false; report = nil; lastUpdated = nil
            try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys]).write(to: configURL, options: .atomic)
            let job: [String: Any] = ["Label": serviceName, "ProgramArguments": [daemon.path, "--config", configURL.path],
                "MachServices": [serviceName: true], "RunAtLoad": true, "KeepAlive": true,
                "ThrottleInterval": 10]
            try PropertyListSerialization.data(fromPropertyList: job, format: .xml, options: 0).write(to: plistURL, options: .atomic)
            try await Commands.checked("/bin/launchctl", ["bootstrap", domain, plistURL.path])
            demoRunning = true
            if FileManager.default.fileExists(atPath: fleetDirectory.appendingPathComponent("credential.json").path),
               !FileManager.default.fileExists(atPath: fleetDirectory.appendingPathComponent("enrollment.json").path) {
                do { try await startFleetSync() }
                catch { fleetError = String(describing: error) }
            }
            busy = false
            await request(reconcile: false)
        } catch { self.error = String(describing: error); report = nil }
    }
    func stopDemo() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            try await pauseFleetSync()
            try await Commands.checked("/bin/launchctl", ["bootout", domain + "/" + serviceName])
            try await waitUntilUnloaded(serviceName)
            try FileManager.default.removeItem(at: configURL)
            demoRunning = false; report = nil; error = nil; lastUpdated = nil
        } catch { self.error = String(describing: error) }
    }
}

extension AgentModel {
    private var syncExecutable: URL { helperDirectory.appendingPathComponent("macstatesync") }
    private var fleetDirectory: URL {
        mode == .demo ? demoDirectory.appendingPathComponent("control-plane", isDirectory: true)
            : FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("MacStateFleet", isDirectory: true)
    }
    private var syncName: String {
        mode == .demo ? serviceName + ".sync" : "dev.macstate.installed-sync.\(getuid())"
    }
    private var loginAgentStore: FleetLaunchAgentStore {
        FleetLaunchAgentStore(directory: FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true))
    }
    var fleetSummary: String {
        if fleetSystemState == .unavailable { return "System reporting needs attention" }
        if fleetStateUnavailable { return "Fleet state unavailable" }
        if fleetEnrollmentPending { return "Enrollment needs to be resumed" }
        guard let fleetStatus else { return "Not enrolled" }
        return fleetStatus.summary()
    }
    var fleetCanEnroll: Bool { mode == .installed ? fleetSystemState != .unavailable : demoRunning }
    private func systemSyncState() -> FleetSystemSync.State {
        guard mode == .installed else { return .absent }
        return FleetSystemSync.read(base: URL(fileURLWithPath: "/Library/Application Support/MacState", isDirectory: true),
                                    stateDirectory: fleetDirectory, operatorUID: getuid())
    }
    func loadFleetStatus() {
        fleetSystemState = systemSyncState()
        switch FleetStatusReader.read(directory: fleetDirectory) {
        case .notEnrolled: fleetStatus = nil; fleetStateUnavailable = false; fleetEnrollmentPending = false
        case .enrollmentPending: fleetStatus = nil; fleetStateUnavailable = false; fleetEnrollmentPending = true
        case .unavailable: fleetStatus = nil; fleetStateUnavailable = true; fleetEnrollmentPending = false
        case .connected(let status):
            fleetStatus = status; fleetStateUnavailable = false; fleetEnrollmentPending = false; fleetServerURL = status.serverURL
        }
    }
    private func transport() -> [String: String] {
        if mode == .demo { return ["cliPath": helperDirectory.appendingPathComponent("macstate").path, "configPath": configURL.path] }
        return ["cliPath": "/Library/Application Support/MacState/bin/macstate"]
    }
    private func stopFleetJob() async {
        _ = try? await Commands.run(URL(fileURLWithPath: "/bin/launchctl"), ["bootout", domain + "/" + syncName])
    }
    private func waitUntilUnloaded(_ name: String) async throws {
        for _ in 0..<50 {
            let result = try await Commands.run(URL(fileURLWithPath: "/bin/launchctl"), ["print", domain + "/" + name])
            if result.status != 0 { return }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
        throw StateError.message("Service is still stopping. Try again in a moment.")
    }
    private func syncCommand(_ arguments: [String], input: Data? = nil, timeout: TimeInterval = 20,
                             waitForSystem: Bool = false) async throws -> CommandResult {
        for attempt in 0..<60 {
            let result = try await Commands.run(syncExecutable, arguments, input: input, timeout: timeout)
            if result.status == 0 || !waitForSystem || !result.error.contains("Sync is busy; try again shortly") {
                return result
            }
            if attempt < 59 { try await Task.sleep(nanoseconds: 1_000_000_000) }
        }
        throw StateError.message("System reporting is still busy. Try again in a moment.")
    }
    private func verifySystemJob(_ system: FleetSystemSync.State) async throws {
        if system == .unavailable { throw StateError.message("System reporting configuration is unsafe or belongs to another account.") }
        if system == .configured {
            let job = try await Commands.run(URL(fileURLWithPath: "/bin/launchctl"), ["print", "system/" + FleetSystemSync.label])
            guard job.status == 0 else { throw StateError.message("System reporting is not loaded. Ask an administrator to check its installation.") }
        }
    }
    private func startFleetSync() async throws {
        let system = systemSyncState()
        try await verifySystemJob(system)
        if system == .configured && mode == .installed { try loginAgentStore.remove(label: syncName) }
        await stopFleetJob()
        try await waitUntilUnloaded(syncName)
        let binding = try JSONSerialization.data(withJSONObject: transport())
        let bound = try await syncCommand(["rebind", "--directory", fleetDirectory.path], input: binding,
                                          waitForSystem: system == .configured)
        guard bound.status == 0 else { throw StateError.message(bound.error) }
        if system == .configured { return }
        let job: [String: Any] = ["Label": syncName, "ProgramArguments": [syncExecutable.path, "run", "--directory", fleetDirectory.path],
            "RunAtLoad": true, "KeepAlive": true, "ThrottleInterval": 10]
        let data = try PropertyListSerialization.data(fromPropertyList: job, format: .xml, options: 0)
        let plist: URL
        if mode == .installed {
            plist = try loginAgentStore.install(label: syncName, data: data)
        } else {
            plist = fleetDirectory.appendingPathComponent(syncName + ".plist")
            try data.write(to: plist, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: plist.path)
        }
        do { try await Commands.checked("/bin/launchctl", ["bootstrap", domain, plist.path]) }
        catch {
            // Do not leave a failed registration silently starting at a later login.
            if mode == .installed { try loginAgentStore.remove(label: syncName) }
            throw error
        }
    }
    private func pauseFleetSync() async throws {
        if mode == .installed { try loginAgentStore.remove(label: syncName) }
        await stopFleetJob()
        try await waitUntilUnloaded(syncName)
        if FileManager.default.fileExists(atPath: fleetDirectory.path) {
            let result = try await Commands.run(syncExecutable, ["pause", "--directory", fleetDirectory.path])
            guard result.status == 0 else { throw StateError.message(result.error) }
        }
        loadFleetStatus()
    }
    func enrollFleet() async {
        guard !busy, fleetCanEnroll else { return }
        busy = true; fleetError = nil
        defer { busy = false }
        do {
            try await verifySystemJob(systemSyncState())
            if mode == .installed { try loginAgentStore.remove(label: syncName) }
            await stopFleetJob()
            try await waitUntilUnloaded(syncName)
            var payload = transport()
            payload["serverURL"] = fleetServerURL.trimmingCharacters(in: .whitespacesAndNewlines)
            payload["name"] = fleetDeviceName
            payload["token"] = fleetEnrollmentToken
            let result = try await syncCommand(["enroll", "--directory", fleetDirectory.path],
                input: JSONSerialization.data(withJSONObject: payload), timeout: 50,
                waitForSystem: systemSyncState() == .configured)
            guard result.status == 0 else { throw StateError.message(result.error.isEmpty ? "Enrollment did not complete; resume it to retry." : result.error) }
            fleetEnrollmentToken = ""
            try await startFleetSync()
            loadFleetStatus()
        } catch {
            fleetError = String(describing: error)
            // An unsuccessful new enrollment must not disable an existing one.
            if FileManager.default.fileExists(atPath: fleetDirectory.appendingPathComponent("credential.json").path),
               !FileManager.default.fileExists(atPath: fleetDirectory.appendingPathComponent("enrollment.json").path) {
                try? await startFleetSync()
            }
            loadFleetStatus()
        }
    }
    func resumeFleetEnrollment() async {
        guard !busy, fleetCanEnroll else { return }
        busy = true; fleetError = nil
        defer { busy = false }
        do {
            try await verifySystemJob(systemSyncState())
            await stopFleetJob()
            try await waitUntilUnloaded(syncName)
            let result = try await syncCommand(["resume-enrollment", "--directory", fleetDirectory.path], timeout: 50,
                                               waitForSystem: systemSyncState() == .configured)
            guard result.status == 0 else { throw StateError.message(result.error.isEmpty ? "Enrollment did not complete; resume it to retry." : result.error) }
            fleetEnrollmentToken = ""
            try await startFleetSync()
            loadFleetStatus()
        } catch { fleetError = String(describing: error); loadFleetStatus() }
    }
    func reconnectFleet() async {
        guard !busy, fleetCanEnroll else { return }
        busy = true; fleetError = nil
        defer { busy = false }
        do { try await startFleetSync(); loadFleetStatus() }
        catch { fleetError = String(describing: error) }
    }
    func disconnectFleet() async {
        guard !busy else { return }
        busy = true; fleetError = nil
        defer { busy = false }
        do {
            if mode == .installed { try loginAgentStore.remove(label: syncName) }
            await stopFleetJob()
            try await waitUntilUnloaded(syncName)
            let result = try await syncCommand(["forget", "--directory", fleetDirectory.path],
                                               waitForSystem: systemSyncState() == .configured)
            guard result.status == 0 else { throw StateError.message(result.error) }
            loadFleetStatus()
        } catch { fleetError = String(describing: error) }
    }
}
