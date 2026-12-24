import Foundation
import MacStateProtocol

// A batch contains observations collected over time. Use the start of the
// collection as a conservative timestamp for all of them, not the completion
// time of the slowest probe.
enum SnapshotBuilder {
    static func build(now: () -> Date = Date.init,
                      snapshot: () throws -> FleetReport,
                      posture: () async -> MacPosture) async -> DeviceCheckIn {
        let observedAt = now()
        var report: FleetReport
        do { report = try snapshot() }
        catch { report = FleetReport(error: "Local policy service is unavailable") }
        report.agentVersion = AgentVersion.current
        report.posture = await posture()
        return DeviceCheckIn(observedAt: observedAt, report: report)
    }
}
