import Foundation
import Fluent
import SQLKit
import Vapor
import MacStateProtocol

enum InventoryExport {
    static let maxDevices = 10_000
    static let maxBytes = 8 * 1024 * 1024
    static let header = ["device_id", "name", "enrolled_at_utc", "last_contact_utc", "observed_at_utc", "access", "file_policy", "policy_group", "posture_policy", "macos_version", "hardware_model", "filevault", "firewall", "macstate_agent_version"]

    // Prefix every nonempty device-supplied string, including ones beginning
    // with whitespace or control characters, before CSV quoting. The prefix is
    // intentionally retained by ordinary CSV parsers; it is not lossless export.
    static func untrusted(_ value: String?) -> String {
        guard let value, !value.isEmpty else { return "" }
        return "'" + value
    }
    static func line(_ fields: [String]) -> String {
        fields.map { "\"" + $0.replacingOccurrences(of: "\"", with: "\"\"") + "\"" }.joined(separator: ",") + "\r\n"
    }
    static func row(_ device: Device, policy: PosturePolicy, groups: [UUID: PosturePolicyGroup], now: Date) -> String {
        let formatter = ISO8601DateFormatter()
        func date(_ value: Date?) -> String { value.map { formatter.string(from: $0) } ?? "" }
        let report = Pages.report(device)
        let posture = report?.posture
        let group = device.policyGroupID.flatMap { groups[$0] }
        let effectivePolicy: any PostureRequirementSet = group ?? policy
        return line([device.id?.uuidString ?? "", untrusted(device.name), date(device.enrolledAt),
                     date(device.lastSeen), date(device.observedAt), device.revokedAt == nil ? "Active" : "Revoked",
                     Pages.state(device, policy: effectivePolicy, now: now).0, group.map { untrusted($0.name) } ?? "Fleet default",
                     Pages.postureCompliance(device, policy: effectivePolicy, now: now).0,
                     untrusted(posture?.macOSVersion), untrusted(posture?.hardwareModel),
                     posture.map { Pages.postureLabel($0.fileVault) } ?? "Unknown",
                     posture.map { Pages.postureLabel($0.firewall) } ?? "Unknown",
                     untrusted(AgentVersion.validated(report?.agentVersion))])
    }
    static func render(on db: Database, now: Date = Date()) async throws -> String {
        try await db.transaction { transaction in
            guard let sql = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            try await sql.raw("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").run()
            let policy = try await PosturePolicy.current(on: transaction)
            let groups = try await PosturePolicyGroup.query(on: transaction).all()
            let groupByID = Dictionary(uniqueKeysWithValues: groups.compactMap { group in group.id.map { ($0, group) } })
            var output = line(header)
            var byteCount = output.utf8.count
            var emitted = 0
            var cursor: DeviceTimeline.Cursor?
            while true {
                let devices = try await DeviceTimeline.batch(on: transaction, after: cursor, limit: 100)
                for device in devices {
                    guard emitted < maxDevices else { throw Abort(.payloadTooLarge, reason: "Inventory exceeds export limit") }
                    let item = row(device, policy: policy, groups: groupByID, now: now)
                    byteCount += item.utf8.count
                    guard byteCount <= maxBytes else { throw Abort(.payloadTooLarge, reason: "Inventory exceeds export limit") }
                    output += item
                    emitted += 1
                }
                if devices.count < 100 { break }
                if let last = devices.last { cursor = try DeviceTimeline.Cursor(last) }
            }
            return output
        }
    }
}
