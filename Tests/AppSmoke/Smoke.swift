import Foundation
import Darwin

@main
struct AppSmoke {
    @MainActor static func main() async {
        let root = URL(fileURLWithPath: CommandLine.arguments[1])
        let name = "dev.macstate.app-smoke.\(getpid())"
        let model = AgentModel(demoDirectory: root, serviceName: name)
        func require(_ condition: Bool, _ message: String) throws {
            if !condition { throw StateError.message(message) }
        }
        do {
            await model.startDemo()
            // Initial OS signature-framework initialization may outlast one CLI request.
            for _ in 0..<3 where model.report == nil {
                await model.request(reconcile: false)
            }
            try require(model.report?.observation?.compliant == true,
                        "Start/status failed: \(model.error ?? model.report?.error ?? "no report")")
            try require(model.demoRunning, "Demo is not marked running")
            let target = root.appendingPathComponent("state/managed.json")
            try require(chmod(target.path, 0o644) == 0, "Could not introduce permission drift")
            await model.request(reconcile: true)
            try require(model.report?.error == nil && model.report?.repaired == true, "Reconcile did not repair drift")
            try require(model.events.first?.before?.metadata?.mode == "0644", "Missing before metadata")
            try require(model.events.first?.after?.metadata?.mode == "0600", "Missing after metadata")
            await model.request(reconcile: true)
            try require(model.report?.repaired == false, "Compliant file was repaired again")
            try require(model.events.first?.before?.metadata == model.events.first?.after?.metadata, "No-op changed metadata")
            var fleetDeviceID: UUID?
            if let input = ProcessInfo.processInfo.environment["MACSTATE_SMOKE_FLEET_INPUT"] {
                let data = try Data(contentsOf: URL(fileURLWithPath: input))
                let values = try JSONSerialization.jsonObject(with: data) as! [String: String]
                model.fleetServerURL = values["serverURL"]!
                model.fleetDeviceName = values["name"]!
                model.fleetEnrollmentToken = values["token"]!
                await model.enrollFleet()
                try require(model.fleetError == nil, "App enrollment failed: \(model.fleetError ?? "")")
                try require(model.fleetEnrollmentToken.isEmpty, "Enrollment token retained in the form")
                for _ in 0..<60 {
                    model.loadFleetStatus()
                    if model.fleetStatus?.lastCheckIn != nil { break }
                    try await Task.sleep(nanoseconds: 500_000_000)
                }
                try require(model.fleetStatus?.lastCheckIn != nil, "App sync agent did not check in")
                fleetDeviceID = model.fleetStatus?.deviceID
                await model.reconnectFleet()
                try require(model.fleetError == nil && model.fleetStatus?.deviceID == fleetDeviceID,
                            "Reconnect did not preserve enrolled identity")
            }
            let configURL = root.appendingPathComponent("config.json")
            let approved = try Data(contentsOf: configURL)
            var config = try JSONSerialization.jsonObject(with: approved) as! [String: Any]
            config["serverRequirement"] = "cdhash H\"" + String(repeating: "0", count: 40) + "\""
            try JSONSerialization.data(withJSONObject: config).write(to: configURL, options: .atomic)
            await model.request(reconcile: false)
            try require(model.error != nil && model.report == nil, "Failed refresh retained a stale compliant report")
            try approved.write(to: configURL, options: .atomic)
            await model.request(reconcile: false)
            try require(model.error == nil && model.report?.observation?.compliant == true, "Refresh did not recover")
            await model.stopDemo()
            try require(!model.demoRunning && model.report == nil && model.error == nil, "Stop failed")
            try require(!FileManager.default.fileExists(atPath: configURL.path), "Stop left polling enabled")
            let job = try await Commands.run(URL(fileURLWithPath: "/bin/launchctl"), ["print", "gui/\(getuid())/" + name])
            try require(job.status != 0, "Demo job is still loaded")
            if let fleetDeviceID {
                try require(model.fleetStatus?.message == "Sync paused", "Stopping demo did not pause fleet sync")
                let syncJob = try await Commands.run(URL(fileURLWithPath: "/bin/launchctl"), ["print", "gui/\(getuid())/" + name + ".sync"])
                try require(syncJob.status != 0, "Fleet sync job is still loaded")
                await model.disconnectFleet()
                try require(model.fleetError == nil && model.fleetStatus == nil, "Disconnect failed")
                try require(!FileManager.default.fileExists(atPath: root.appendingPathComponent("control-plane/credential.json").path),
                            "Disconnect retained a local credential")
                print("PASS: app fleet enrollment, background check-in, identity-preserving reconnect, pause/unload, disconnect (\(fleetDeviceID))")
            }
            print("PASS: app model start/status, signed CLI/XPC, permission repair, event metadata, no-op, stale-state clearing, recovery, stop/unload")
        } catch {
            await model.stopDemo()
            FileHandle.standardError.write(Data("App smoke test failed: \(error)\n".utf8))
            exit(1)
        }
    }
}
