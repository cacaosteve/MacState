import XCTest
import MacStateProtocol
@testable import ServerApp

final class AlertTests: XCTestCase {
    func testDeviceSearchIsEscapedAndPreservedInPagination() {
        let html = Pages.dashboard(devices: [], enrollments: [], csrf: "csrf",
                                   page: 2, pageCount: 3, totalDevices: 201,
                                   search: "Mac & <test>").body.string ?? ""
        XCTAssertTrue(html.contains("name=\"q\""))
        XCTAssertTrue(html.contains("Mac &amp; &lt;test&gt;"))
        XCTAssertFalse(html.contains("Mac & <test>"))
        XCTAssertTrue(html.contains("page=1&amp;q=Mac%20%26%20%3Ctest%3E"))
        XCTAssertTrue(html.contains("page=3&amp;q=Mac%20%26%20%3Ctest%3E"))
        XCTAssertTrue(html.contains("Matching devices"))
        XCTAssertTrue(html.contains("No devices match"))
    }
    private func device(_ name: String, fileVault: PostureState = .enabled,
                        firewall: PostureState = .enabled) throws -> Device {
        let device = Device(name: name, platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID(); device.lastSeen = Date(); device.observedAt = Date()
        var report = try JSONDecoder().decode(FleetReport.self, from: Data(#"{"protocolVersion":1,"observation":{"compliant":true,"reasons":[]},"repaired":false,"events":[]}"#.utf8))
        report.posture = MacPosture(macOSVersion: "15.4", hardwareModel: "Mac", fileVault: fileVault, firewall: firewall)
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        device.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        return device
    }

    func testDashboardShowsActionableProtectionAndOfflineAlerts() throws {
        let bad = try device("<Mac A>", fileVault: .disabled, firewall: .unknown)
        let offline = try device("Mac B")
        offline.lastSeen = Date().addingTimeInterval(-120)
        let healthy = try device("Mac C")
        let revoked = try device("Mac D", fileVault: .disabled)
        revoked.revokedAt = Date()
        let html = Pages.dashboard(devices: [bad, offline, healthy, revoked], enrollments: [], csrf: "csrf",
                                   policy: PosturePolicy(requireFileVault: true, requireFirewall: true)).body.string ?? ""
        let alertSection = try XCTUnwrap(html.components(separatedBy: "<!-- alerts:start -->").dropFirst().first?.components(separatedBy: "<!-- alerts:end -->").first)
        XCTAssertTrue(alertSection.contains("&lt;Mac A&gt;"))
        XCTAssertTrue(alertSection.contains("FileVault is disabled"))
        XCTAssertTrue(alertSection.contains("Firewall status is unknown"))
        XCTAssertTrue(alertSection.contains("Mac B"))
        XCTAssertTrue(alertSection.contains("No recent check-in"))
        XCTAssertFalse(alertSection.contains("Mac C"))
        XCTAssertFalse(alertSection.contains("Mac D"))
        XCTAssertFalse(alertSection.contains("<Mac A>"))
    }

    func testResolvedAlertDisappearsAndOptionalProtectionDoesNotAlert() throws {
        let mac = try device("Mac", fileVault: .disabled)
        let optional = Pages.dashboard(devices: [mac], enrollments: [], csrf: "csrf",
                                       policy: PosturePolicy(requireFileVault: false, requireFirewall: false)).body.string ?? ""
        XCTAssertTrue(optional.contains("No active alerts"))
        let fixed = try device("Mac", fileVault: .enabled)
        let resolved = Pages.dashboard(devices: [fixed], enrollments: [], csrf: "csrf",
                                       policy: PosturePolicy(requireFileVault: true, requireFirewall: false)).body.string ?? ""
        XCTAssertTrue(resolved.contains("No active alerts"))
    }

    func testCoreInventoryGapsAlertEvenWhenNoPosturePolicyIsRequired() throws {
        let unknownModel = try device("Unknown model")
        var snapshot = try XCTUnwrap(Pages.report(unknownModel))
        snapshot.posture?.hardwareModel = "Unknown"
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        unknownModel.latestReport = String(decoding: try encoder.encode(snapshot), as: UTF8.self)
        let optional = PosturePolicy(requireFileVault: false, requireFirewall: false)
        XCTAssertEqual(Pages.activeIssues(unknownModel, policy: optional).map(\.code), ["hardware_model_unknown"])
        let dashboard = Pages.dashboard(devices: [unknownModel], enrollments: [], csrf: "csrf", policy: optional).body.string ?? ""
        XCTAssertTrue(dashboard.contains("Hardware model is unknown"))
        XCTAssertTrue(dashboard.contains("Core inventory missing or unknown</span><strong>1</strong>"))

        snapshot.posture?.hardwareModel = "MacBookPro18,3"
        snapshot.posture?.macOSVersion = "unknown"
        unknownModel.latestReport = String(decoding: try encoder.encode(snapshot), as: UTF8.self)
        XCTAssertEqual(Pages.activeIssues(unknownModel, policy: optional).map(\.code), ["macos_unknown"])

        let noPosture = try device("Legacy agent")
        var legacy = try XCTUnwrap(Pages.report(noPosture))
        legacy.posture = nil
        noPosture.latestReport = String(decoding: try encoder.encode(legacy), as: UTF8.self)
        XCTAssertEqual(Pages.activeIssues(noPosture, policy: optional).map(\.code), ["posture_unavailable"])
        let legacyDashboard = Pages.dashboard(devices: [noPosture], enrollments: [], csrf: "csrf", policy: optional).body.string ?? ""
        XCTAssertTrue(legacyDashboard.contains("Security and hardware inventory is unavailable"))
    }

    func testFleetAlertPageEscapesContentAndLinksToOtherPages() {
        let alert = FleetAlert(deviceID: UUID(), deviceName: "<Mac>", reasons: ["<problem>"],
                               guidance: ["<Check this Mac>"])
        let html = Pages.alerts([alert], total: 201, pageNumber: 2, pageCount: 3, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("201 affected devices"))
        XCTAssertTrue(html.contains("&lt;Mac&gt;"))
        XCTAssertTrue(html.contains("&lt;problem&gt;"))
        XCTAssertTrue(html.contains("Suggested checks: &lt;Check this Mac&gt;"))
        XCTAssertFalse(html.contains("<Mac>"))
        XCTAssertTrue(html.contains("href=\"/alerts?page=1\""))
        XCTAssertTrue(html.contains("href=\"/alerts?page=3\""))
    }

    func testAlertCategoriesSeparateIndependentIssuesAndPreserveFilterInLinks() throws {
        let mac = try device("Mac", fileVault: .disabled)
        var snapshot = try XCTUnwrap(Pages.report(mac))
        snapshot.error = "Inspection unavailable"
        snapshot.clockAheadSeconds = 120
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        mac.latestReport = String(decoding: try encoder.encode(snapshot), as: UTF8.self)
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: false)
        let issues = Pages.activeIssues(mac, policy: policy)
        XCTAssertEqual(issues.filter { $0.category == .security }.map(\.message), ["FileVault is disabled"])
        XCTAssertEqual(issues.filter { $0.category == .file }.map(\.message), ["Managed-file inspection failed"])
        XCTAssertEqual(issues.filter { $0.category == .clock }.count, 1)
        XCTAssertTrue(issues.filter { $0.category == .connection }.isEmpty)
        mac.lastSeen = Date().addingTimeInterval(-120)
        XCTAssertEqual(Pages.activeIssues(mac, policy: policy).map(\.category), [.connection])

        let alert = FleetAlert(deviceID: UUID(), deviceName: "Mac", reasons: ["FileVault is disabled"])
        let html = Pages.alerts([alert], total: 201, pageNumber: 2, pageCount: 3,
                                category: .security, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("value=\"security\" selected"))
        XCTAssertTrue(html.contains("201 affected devices in this category"))
        XCTAssertTrue(html.contains("/alerts?page=1&amp;category=security"))
        XCTAssertTrue(html.contains("/alerts?page=3&amp;category=security"))
        XCTAssertTrue(html.contains("/alerts?page=2&amp;category=security"))
        let webhookStatus = Pages.alerts([], total: 0, pageNumber: 1, pageCount: 1, csrf: "csrf",
            deliveryStatus: AlertWebhookStatus(enabled: true, pending: 2, lastDeliveredAt: nil,
                                                lastAttemptFailed: true, lastAttemptError: "http_status_503")).body.string ?? ""
        XCTAssertTrue(webhookStatus.contains("Server notifications"))
        XCTAssertTrue(webhookStatus.contains("2 event(s) pending"))
        XCTAssertTrue(webhookStatus.contains("Latest delivery issue: Receiver returned HTTP 503. The event will retry."))
        XCTAssertTrue(webhookStatus.contains("Send test event"))
        let viewerWebhookStatus = Pages.alerts([], total: 0, pageNumber: 1, pageCount: 1, csrf: "csrf",
            deliveryStatus: AlertWebhookStatus(enabled: true, pending: 0, lastDeliveredAt: nil,
                                                lastAttemptFailed: false, lastAttemptError: nil),
            canManage: false).body.string ?? ""
        XCTAssertFalse(viewerWebhookStatus.contains("Send test event"))
    }

    func testConfiguredFreshnessWindowAppliesToStatusComplianceAndAlerts() throws {
        let mac = try device("Mac")
        let now = Date(timeIntervalSince1970: 2_000)
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: true, freshnessSeconds: 300)
        mac.lastSeen = now.addingTimeInterval(-300)
        mac.observedAt = now.addingTimeInterval(-300)
        XCTAssertEqual(Pages.state(mac, policy: policy, now: now).0, "Compliant")
        XCTAssertEqual(Pages.postureCompliance(mac, policy: policy, now: now).0, "Compliant")
        XCTAssertTrue(Pages.activeIssues(mac, policy: policy, now: now).isEmpty)

        mac.lastSeen = now.addingTimeInterval(-301)
        XCTAssertEqual(Pages.state(mac, policy: policy, now: now).0, "No recent contact")
        XCTAssertEqual(Pages.postureCompliance(mac, policy: policy, now: now).0, "No recent contact")
        XCTAssertEqual(Pages.activeIssues(mac, policy: policy, now: now).map(\.code), ["offline"])

        mac.lastSeen = now
        mac.observedAt = now.addingTimeInterval(-301)
        XCTAssertEqual(Pages.state(mac, policy: policy, now: now).0, "Stale observation")
        XCTAssertEqual(Pages.postureCompliance(mac, policy: policy, now: now).0, "Stale observation")
        XCTAssertEqual(Pages.activeIssues(mac, policy: policy, now: now).map(\.code), ["stale"])

        mac.observedAt = now.addingTimeInterval(-120)
        XCTAssertEqual(Pages.state(mac, policy: policy, now: now).0, "Compliant")
        policy.freshnessSeconds = 90
        XCTAssertEqual(Pages.state(mac, policy: policy, now: now).0, "Stale observation")
    }

    func testClockMismatchPreventsCompliantLabelsAndShowsActionableAlert() throws {
        let mac = try device("Mac")
        var report = try XCTUnwrap(Pages.report(mac))
        report.clockAheadSeconds = 120
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        mac.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: true)
        XCTAssertEqual(Pages.state(mac).0, "Clock mismatch")
        XCTAssertEqual(Pages.postureCompliance(mac, policy: policy).0, "Clock mismatch")
        XCTAssertTrue(Pages.activeAlerts(mac, policy: policy).contains("Device clock appears at least 120 seconds ahead of server"))
        let detail = Pages.device(mac, csrf: "csrf", policy: policy).body.string ?? ""
        XCTAssertTrue(detail.contains("Check the Mac’s date and time"))
        report.clockAheadSeconds = nil
        mac.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        XCTAssertEqual(Pages.state(mac).0, "Compliant")
        XCTAssertEqual(Pages.postureCompliance(mac, policy: policy).0, "Compliant")
        XCTAssertTrue(Pages.activeAlerts(mac, policy: policy).isEmpty)
    }

    func testAlertIdentityDoesNotChangeWithClockOffsetDetails() throws {
        let now = Date()
        let deviceID = UUID()
        let mac = try device("Clock Mac")
        mac.id = deviceID
        var report = try XCTUnwrap(Pages.report(mac))
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        let policy = PosturePolicy(requireFileVault: false, requireFirewall: false)

        report.clockAheadSeconds = 120
        mac.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        let first = alertFingerprintIdentities(deviceID: deviceID,
                                               issues: Pages.activeIssues(mac, policy: policy, now: now))

        report.clockAheadSeconds = 121
        mac.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        let second = alertFingerprintIdentities(deviceID: deviceID,
                                                issues: Pages.activeIssues(mac, policy: policy, now: now))

        XCTAssertEqual(first, second)
        XCTAssertEqual(first, ["\(deviceID.uuidString):clock_ahead"])
    }

    func testDeviceExplainsInspectionFailureAlongsideHealthyPosture() throws {
        let mac = try device("Mac")
        var report = FleetReport(error: "Local policy service is unavailable")
        report.posture = MacPosture(macOSVersion: "15.4", hardwareModel: "Mac", fileVault: .enabled, firewall: .enabled)
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        mac.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: true)
        XCTAssertEqual(Pages.postureCompliance(mac, policy: policy).0, "Compliant")
        XCTAssertEqual(Pages.state(mac).0, "Inspection failed")
        let page = Pages.device(mac, csrf: "csrf", policy: policy).body.string ?? ""
        XCTAssertTrue(page.contains("Managed-file inspection failed"))
        XCTAssertTrue(page.contains("Check the local MacState service"))
        XCTAssertTrue(page.contains("FileVault</dt><dd>Enabled"))
    }

    func testDeviceGuidanceReflectsCurrentIssueAndClearsWhenResolved() throws {
        let mac = try device("Mac", fileVault: .disabled, firewall: .unknown)
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: true)
        let page = Pages.device(mac, csrf: "csrf", policy: policy).body.string ?? ""
        XCTAssertTrue(page.contains("FileVault is disabled"))
        XCTAssertTrue(page.contains("Review FileVault settings on the Mac"))
        XCTAssertTrue(page.contains("Firewall status is unknown"))
        XCTAssertTrue(page.contains("Check whether the Mac can report its firewall status"))
        let healthy = try device("Mac")
        let resolved = Pages.device(healthy, csrf: "csrf", policy: policy).body.string ?? ""
        XCTAssertTrue(resolved.contains("No active alerts for this device"))
        XCTAssertFalse(resolved.contains("Review FileVault settings on the Mac"))
        mac.lastSeen = Date().addingTimeInterval(-120)
        let offline = Pages.device(mac, csrf: "csrf", policy: policy).body.string ?? ""
        XCTAssertTrue(offline.contains("No recent check-in"))
        XCTAssertTrue(offline.contains("Check the Mac’s network connection"))
        XCTAssertFalse(offline.contains("Review FileVault settings on the Mac"))
    }

    func testUnknownPostureAlertExplainsProbeFailureAndKeepsLegacyFallback() throws {
        let mac = try device("Mac", fileVault: .unknown, firewall: .unknown)
        var report = try XCTUnwrap(Pages.report(mac))
        report.posture?.probeDiagnostics = MacPostureProbeDiagnostics(
            hardwareModel: .reported, fileVault: .timedOut, firewall: .outputTooLarge)
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        mac.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: true)
        let issues = Pages.activeIssues(mac, policy: policy)
        let fileVault = try XCTUnwrap(issues.first { $0.code == "filevault_unknown" })
        XCTAssertEqual(fileVault.message, "FileVault status is unknown (timed out (15-second limit))")
        XCTAssertTrue(fileVault.guidance.contains("Check this Mac’s current load"))
        let firewall = try XCTUnwrap(issues.first { $0.code == "firewall_unknown" })
        XCTAssertEqual(firewall.message, "Firewall status is unknown (output exceeded 1 KiB limit)")
        XCTAssertTrue(firewall.guidance.contains("agent version and macOS compatibility"))

        let legacy = try device("Older agent", fileVault: .unknown)
        let legacyIssue = try XCTUnwrap(Pages.activeIssues(legacy, policy: policy).first { $0.code == "filevault_unknown" })
        XCTAssertEqual(legacyIssue.message, "FileVault status is unknown")
        XCTAssertTrue(legacyIssue.guidance.contains("Check whether the Mac can report"))
    }
}
