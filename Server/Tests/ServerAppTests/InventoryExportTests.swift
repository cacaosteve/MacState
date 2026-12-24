import XCTest
import MacStateProtocol
@testable import ServerApp

final class InventoryExportTests: XCTestCase {
    func testCSVQuotesUntrustedValuesAndPrefixesEvenWhitespaceAndFormulas() {
        let fields = ["=1+1", " \t@SUM(A1)", "-10", "+foo", "ordinary,\"name\"\nsecond line"]
        for value in fields { XCTAssertEqual(InventoryExport.untrusted(value), "'" + value) }
        XCTAssertEqual(InventoryExport.untrusted(nil), "")
        XCTAssertEqual(InventoryExport.line([InventoryExport.untrusted(fields[4]), "safe"]),
                       "\"'ordinary,\"\"name\"\"\nsecond line\",\"safe\"\r\n")
    }
    func testRowsShowStaleAndMissingPostureWithoutClaimingCompliance() throws {
        let device = Device(name: "=danger", platformVersion: "macOS", tokenHash: "SECRET_TOKEN_HASH")
        device.id = UUID(); device.lastSeen = Date(timeIntervalSince1970: 100)
        device.observedAt = Date(timeIntervalSince1970: 100)
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: true)
        let row = InventoryExport.row(device, policy: policy, groups: [:], now: Date(timeIntervalSince1970: 1000))
        XCTAssertTrue(row.contains("\"'=danger\""))
        XCTAssertTrue(row.contains("\"No recent contact\""))
        XCTAssertTrue(row.contains("\"Unknown\",\"Unknown\""))
        XCTAssertFalse(row.contains("SECRET_TOKEN_HASH"))
        XCTAssertFalse(row.contains("\"Compliant\""))
    }
    func testDashboardLinksToFleetWideExport() {
        let page = Pages.dashboard(devices: [], enrollments: [], csrf: "csrf", search: "filter").body.string ?? ""
        XCTAssertTrue(page.contains("href=\"/inventory.csv\""))
    }
    func testDashboardBulkPolicyAssignmentIsAdminOnlyAndTargetsCurrentPage() throws {
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID()
        let group = PosturePolicyGroup(name: "Encrypted Macs", requireFileVault: true, requireFirewall: false,
                                       minimumMacOSVersion: nil, freshnessSeconds: 90)
        group.id = UUID()
        let groups = [try XCTUnwrap(group.id): group]
        let page = Pages.dashboard(devices: [device], enrollments: [], csrf: "csrf",
                                   policyGroups: groups).body.string ?? ""
        XCTAssertTrue(page.contains("action=\"/devices/policy-group/bulk\""))
        XCTAssertTrue(page.contains("name=\"deviceIDs\" value=\"\(device.id!.uuidString)\""))
        XCTAssertTrue(page.contains("<option value=\"\(group.id!.uuidString)\">Encrypted Macs</option>"))
        XCTAssertTrue(page.contains("Assign selected devices on this page"))
        let viewerPage = Pages.dashboard(devices: [device], enrollments: [], csrf: "csrf", canManage: false,
                                         policyGroups: groups).body.string ?? ""
        XCTAssertFalse(viewerPage.contains("bulk-policy-group"))
        XCTAssertFalse(viewerPage.contains("name=\"deviceIDs\""))
    }
    func testReportsRetainObservedPostureAndCompliance() throws {
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        let now = Date(timeIntervalSince1970: 1000)
        device.id = UUID(); device.lastSeen = now; device.observedAt = now
        var report = try JSONDecoder().decode(FleetReport.self, from: Data(#"{"protocolVersion":1,"observation":{"compliant":true,"reasons":[]},"repaired":false,"events":[]}"#.utf8))
        report.posture = MacPosture(macOSVersion: "15.4", hardwareModel: "Mac15,3", fileVault: .enabled, firewall: .disabled)
        device.latestReport = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)
        let row = InventoryExport.row(device, policy: PosturePolicy(requireFileVault: true, requireFirewall: true), groups: [:], now: now)
        XCTAssertTrue(row.contains("\"Compliant\",\"Fleet default\",\"Needs attention\""))
        XCTAssertTrue(row.contains("\"'15.4\",\"'Mac15,3\",\"Enabled\",\"Disabled\""))
        XCTAssertTrue(row.hasSuffix("\"\"\r\n"), row)
    }

    func testAgentVersionAppearsInInventoryAndDashboardSummaryButInvalidVersionIsHidden() throws {
        let now = Date(timeIntervalSince1970: 1000)
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID(); device.lastSeen = now; device.observedAt = now
        var report = FleetReport(error: "ignored")
        report.agentVersion = AgentVersion.current
        report.posture = MacPosture(macOSVersion: "15.4", hardwareModel: "Mac15,3", fileVault: .enabled, firewall: .enabled)
        device.latestReport = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)
        let row = InventoryExport.row(device, policy: PosturePolicy(requireFileVault: false, requireFirewall: false), groups: [:], now: now)
        XCTAssertTrue(row.hasSuffix("\"'\(AgentVersion.current)\"\r\n"), row)
        XCTAssertTrue(Pages.postureSummary(device).contains("MacState agent \(AgentVersion.current)"))

        report.agentVersion = "1.2.3<script>"
        device.latestReport = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)
        XCTAssertTrue(InventoryExport.row(device, policy: PosturePolicy(requireFileVault: false, requireFirewall: false), groups: [:], now: now)
            .hasSuffix("\"\"\r\n"))
        XCTAssertTrue(Pages.postureSummary(device).contains("MacState agent unknown"))
    }

    func testDeviceGroupOverridesFleetDefaultAndAppearsInExport() throws {
        let now = Date(timeIntervalSince1970: 1000)
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID(); device.lastSeen = now; device.observedAt = now
        let group = PosturePolicyGroup(name: "Encrypted Macs", requireFileVault: true, requireFirewall: false,
                                       minimumMacOSVersion: "15.4", freshnessSeconds: 90)
        group.id = UUID(); device.policyGroupID = group.id
        var report = try JSONDecoder().decode(FleetReport.self, from: Data(#"{"protocolVersion":1,"observation":{"compliant":true,"reasons":[]},"repaired":false,"events":[]}"#.utf8))
        report.posture = MacPosture(macOSVersion: "15.3", hardwareModel: "Mac15,3", fileVault: .disabled, firewall: .enabled)
        device.latestReport = String(decoding: try JSONEncoder().encode(report), as: UTF8.self)

        let row = InventoryExport.row(device, policy: PosturePolicy(requireFileVault: false, requireFirewall: false),
                                      groups: [try XCTUnwrap(group.id): group], now: now)
        XCTAssertTrue(row.contains("\"Compliant\",\"'Encrypted Macs\",\"Needs attention\""), row)
        XCTAssertTrue(row.contains("\"'15.3\",\"'Mac15,3\""))
    }
}
