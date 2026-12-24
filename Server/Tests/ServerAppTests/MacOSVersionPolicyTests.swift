import XCTest
import Foundation
import MacStateProtocol
@testable import ServerApp

final class MacOSVersionPolicyTests: XCTestCase {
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
        let groups = Pages.policyGroups([], assignmentCounts: [:], canManage: true, csrf: "csrf").body.string ?? ""
        let viewerGroups = Pages.policyGroups([], assignmentCounts: [:], canManage: false, csrf: "csrf").body.string ?? ""
        let detail = Pages.device(device, csrf: "csrf",
                                  policy: PosturePolicy(requireFileVault: true, requireFirewall: true)).body.string ?? ""
        for html in [dashboard, groups, viewerGroups, detail] {
            XCTAssertTrue(html.contains("FileVault reports encryption status only; recovery-key escrow is not checked"))
            XCTAssertTrue(html.contains("global Application Firewall enabled/disabled state only"))
            XCTAssertTrue(html.contains("individual app exceptions and inbound rules are not inspected"))
            XCTAssertTrue(html.contains("MacState reports settings and does not change them"))
        }
    }
}
