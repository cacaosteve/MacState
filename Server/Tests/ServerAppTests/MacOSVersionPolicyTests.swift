import XCTest
import Foundation
import MacStateProtocol
@testable import ServerApp

final class MacOSVersionPolicyTests: XCTestCase {
    func testAgentVersionComparisonUsesStableNumericSemanticVersions() {
        XCTAssertEqual(AgentVersion.meetsMinimum("0.1.10", minimum: "0.1.9"), true)
        XCTAssertEqual(AgentVersion.meetsMinimum("1.0.0", minimum: "0.99.99"), true)
        XCTAssertEqual(AgentVersion.meetsMinimum("0.1.9", minimum: "0.1.10"), false)
        XCTAssertNil(AgentVersion.meetsMinimum(nil, minimum: "0.1.0"))
        XCTAssertNil(AgentVersion.meetsMinimum("0.2.0-rc.1", minimum: "0.1.0"))
        XCTAssertNil(AgentVersion.meetsMinimum("0.1.0<script>", minimum: "0.1.0"))
        XCTAssertNil(AgentVersion.meetsMinimum("999999999999999999999.1.0", minimum: "0.1.0"))
    }

    func testMinimumAgentPolicyFlagsOldOrUnknownVersionsAndAcceptsNewerVersion() throws {
        let now = Date(timeIntervalSince1970: 1_000)
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.lastSeen = now; device.observedAt = now
        let policy = PosturePolicy(requireFileVault: false, requireFirewall: false, minimumAgentVersion: "0.2.0")
        func report(_ version: String?) throws {
            var snapshot = FleetReport(error: "ignored")
            snapshot.error = nil
            snapshot.agentVersion = version
            snapshot.posture = MacPosture(macOSVersion: "15.4", hardwareModel: "Mac", fileVault: .unknown, firewall: .unknown)
            let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
            device.latestReport = String(decoding: try encoder.encode(snapshot), as: UTF8.self)
        }
        try report("0.1.0")
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Needs attention")
        XCTAssertTrue(Pages.activeAlerts(device, policy: policy, now: now).contains("MacState agent is below required version 0.2.0"))
        try report("0.10.0")
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Compliant")
        XCTAssertFalse(Pages.activeAlerts(device, policy: policy, now: now).contains { $0.contains("agent") })
        try report("0.2.0-rc.1")
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Unknown")
        XCTAssertTrue(Pages.activeAlerts(device, policy: policy, now: now).contains("MacState agent version is unavailable or unsupported"))
        try report(nil)
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Unknown")
    }

    func testAgentVersionPolicyInputRejectsMalformedAndAcceptsBlankOrStableVersion() throws {
        func form(_ version: String) -> PosturePolicyGroupForm {
            PosturePolicyGroupForm(csrf: "csrf", name: "Test", fileVault: "optional", firewall: "optional",
                                  minimumMacOSVersion: nil, minimumAgentVersion: version, freshnessSeconds: "90")
        }
        XCTAssertEqual(try validatedPolicyGroup(form("0.1.0")).minimumAgentVersion, "0.1.0")
        XCTAssertNil(try validatedPolicyGroup(form(" ")).minimumAgentVersion)
        XCTAssertThrowsError(try validatedPolicyGroup(form("0.1.0-rc.1")))
        XCTAssertThrowsError(try validatedPolicyGroup(form("0.1<script>")))
    }

    func testNumericComparisonAndStrictValidation() {
        XCTAssertEqual(MacOSVersion.meets("15.10", minimum: "15.9"), true)
        XCTAssertEqual(MacOSVersion.meets("15.4", minimum: "15.4.0"), true)
        XCTAssertEqual(MacOSVersion.meets("15.4.1", minimum: "15.4.2"), false)
        XCTAssertEqual(MacOSVersion.meets("16", minimum: "15.99.99"), true)
        for invalid in ["", "unknown", "15..1", "15.1.2.3", "-1", "0", "1000", "15.2beta", "１５.４"] {
            XCTAssertNil(MacOSVersion.components(invalid), invalid)
            XCTAssertNil(MacOSVersion.meets(invalid, minimum: "15"), invalid)
        }
    }

    func testComplianceAndAlertsRequireFreshParseableVersion() throws {
        let now = Date(timeIntervalSince1970: 1_000)
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.lastSeen = now; device.observedAt = now
        let policy = PosturePolicy(requireFileVault: false, requireFirewall: false, minimumMacOSVersion: "15.4")
        func report(_ version: String) throws {
            var snapshot = FleetReport(error: "ignored")
            snapshot.error = nil
            snapshot.posture = MacPosture(macOSVersion: version, hardwareModel: "Mac", fileVault: .unknown, firewall: .unknown)
            let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
            device.latestReport = String(decoding: try encoder.encode(snapshot), as: UTF8.self)
        }
        try report("15.3.9")
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Needs attention")
        XCTAssertTrue(Pages.activeAlerts(device, policy: policy, now: now).contains("macOS is below the required version 15.4"))
        try report("15.4.0")
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Compliant")
        XCTAssertFalse(Pages.activeAlerts(device, policy: policy, now: now).contains(where: { $0.hasPrefix("macOS") }))
        try report("Unknown")
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Unknown")
        XCTAssertTrue(Pages.activeAlerts(device, policy: policy, now: now).contains("macOS version is unknown"))
        device.observedAt = now.addingTimeInterval(-91)
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Stale observation")
        XCTAssertEqual(Pages.activeAlerts(device, policy: policy, now: now), ["Device report is stale"])
    }

    func testPosturePolicyPagesDiscloseTheGlobalFirewallMeasurementScope() {
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID()
        let dashboard = Pages.dashboard(devices: [], enrollments: [], csrf: "csrf").body.string ?? ""
        let group = PosturePolicyGroup(name: "Stable", requireFileVault: false, requireFirewall: false,
                                       minimumMacOSVersion: nil, minimumAgentVersion: "0.2.0", freshnessSeconds: 90)
        group.id = UUID()
        let groups = Pages.policyGroups([group], assignmentCounts: [:], canManage: true, csrf: "csrf").body.string ?? ""
        let viewerGroups = Pages.policyGroups([group], assignmentCounts: [:], canManage: false, csrf: "csrf").body.string ?? ""
        let detail = Pages.device(device, csrf: "csrf",
                                  policy: PosturePolicy(requireFileVault: true, requireFirewall: true)).body.string ?? ""
        XCTAssertTrue(dashboard.contains("name=\"minimumAgentVersion\""))
        XCTAssertTrue(groups.contains("name=\"minimumAgentVersion\""))
        XCTAssertTrue(viewerGroups.contains("Minimum agent 0.2.0"))
        XCTAssertTrue(detail.contains("minimum agent none"))
        for html in [dashboard, groups, viewerGroups, detail] {
            XCTAssertTrue(html.contains("FileVault reports encryption status only; recovery-key escrow is not checked"))
            XCTAssertTrue(html.contains("global Application Firewall enabled/disabled state only"))
            XCTAssertTrue(html.contains("individual app exceptions and inbound rules are not inspected"))
            XCTAssertTrue(html.contains("MacState reports settings and does not change them"))
        }
    }
}
