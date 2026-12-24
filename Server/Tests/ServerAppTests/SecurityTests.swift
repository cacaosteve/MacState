import XCTest
import Vapor
import MacStateProtocol
@testable import ServerApp

final class SecurityTests: XCTestCase {
    func testPlainHTTPRequiresLoopbackOriginAndLoopbackBindAddress() {
        XCTAssertTrue(TransportSecurity.accepts(origin: URL(string: "http://localhost:8080")!, bindHost: "127.0.0.1"))
        XCTAssertTrue(TransportSecurity.accepts(origin: URL(string: "http://127.0.0.1:8080")!, bindHost: "localhost"))
        XCTAssertTrue(TransportSecurity.accepts(origin: URL(string: "http://[::1]:8080")!, bindHost: "::1"))
        XCTAssertFalse(TransportSecurity.accepts(origin: URL(string: "http://localhost:8080")!, bindHost: "0.0.0.0"))
        XCTAssertFalse(TransportSecurity.accepts(origin: URL(string: "http://127.0.0.1:8080")!, bindHost: "::"))
        XCTAssertFalse(TransportSecurity.accepts(origin: URL(string: "http://example.test")!, bindHost: "127.0.0.1"))
        XCTAssertTrue(TransportSecurity.accepts(origin: URL(string: "https://example.test")!, bindHost: "0.0.0.0"))
        XCTAssertFalse(TransportSecurity.accepts(origin: URL(string: "ftp://localhost")!, bindHost: "localhost"))
    }

    func testSecretConfigurationReadsExactPrivateFileAndRejectsAmbiguousOrUnsafeSources() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("secret")
        try Data("secret with spaces ".utf8).write(to: file)
        XCTAssertEqual(try SecretConfiguration.resolve(name: "TEST", direct: nil, file: file.path), "secret with spaces ")
        XCTAssertEqual(try SecretConfiguration.resolve(name: "TEST", direct: "existing", file: nil), "existing")
        XCTAssertNil(try SecretConfiguration.resolve(name: "TEST", direct: nil, file: nil))
        XCTAssertThrowsError(try SecretConfiguration.resolve(name: "TEST", direct: "sensitive", file: file.path)) { error in
            XCTAssertFalse(String(describing: error).contains("sensitive"))
        }
        XCTAssertThrowsError(try SecretConfiguration.resolve(name: "TEST", direct: nil, file: "relative"))
        XCTAssertThrowsError(try SecretConfiguration.resolve(name: "TEST", direct: nil, file: directory.path))
        XCTAssertThrowsError(try SecretConfiguration.resolve(name: "TEST", direct: nil, file: file.path, limit: 3))
        let link = directory.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertThrowsError(try SecretConfiguration.resolve(name: "TEST", direct: nil, file: link.path))
        try Data([0xff]).write(to: file)
        XCTAssertThrowsError(try SecretConfiguration.resolve(name: "TEST", direct: nil, file: file.path))
    }
    func testRateLimitIdentityTrustsOnlyOneValidHeaderFromConfiguredPeer() {
        let proxy = "192.0.2.1"
        XCTAssertEqual(RateLimitIdentity.key(peer: proxy, headers: ["198.51.100.3"], trustedProxy: proxy), "198.51.100.3")
        XCTAssertEqual(RateLimitIdentity.key(peer: proxy, headers: ["198.51.100.3"], trustedProxy: nil), proxy)
        XCTAssertEqual(RateLimitIdentity.key(peer: "192.0.2.2", headers: ["198.51.100.3"], trustedProxy: proxy), "192.0.2.2")
        for headers in [[], ["invalid"], ["198.51.100.3, 198.51.100.4"], ["198.51.100.3", "198.51.100.4"]] {
            XCTAssertEqual(RateLimitIdentity.key(peer: proxy, headers: headers, trustedProxy: proxy), proxy)
        }
        XCTAssertEqual(RateLimitIdentity.key(peer: nil, headers: ["198.51.100.3"], trustedProxy: proxy), "unknown")
        XCTAssertNil(RateLimitIdentity.canonical("192.0.2.1/24"))
        XCTAssertNil(RateLimitIdentity.canonical(""))
    }
    func testRateLimitIdentityCanonicalizesIPv6() {
        let proxy = RateLimitIdentity.canonical("2001:db8::1")!
        XCTAssertEqual(RateLimitIdentity.key(peer: "2001:0db8:0:0:0:0:0:1", headers: ["2001:0db8::2"], trustedProxy: proxy), "2001:db8::2")
    }
    func testPosturePolicyHandlesDisabledUnknownAndStaleReports() throws {
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        let now = Date(timeIntervalSince1970: 1_000)
        device.lastSeen = now; device.observedAt = now
        var report = FleetReport(error: "policy service unavailable")
        report.posture = MacPosture(macOSVersion: "15.4", hardwareModel: "Mac", fileVault: .enabled, firewall: .disabled)
        func setReport() throws {
            let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
            device.latestReport = String(decoding: try encoder.encode(report), as: UTF8.self)
        }
        try setReport()
        let policy = PosturePolicy(requireFileVault: true, requireFirewall: true)
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Needs attention")
        policy.requireFirewall = false
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Compliant")
        report.posture?.fileVault = .unknown
        try setReport()
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Unknown")
        device.observedAt = now.addingTimeInterval(-91)
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "Stale observation")
        device.lastSeen = now.addingTimeInterval(-91)
        XCTAssertEqual(Pages.postureCompliance(device, policy: policy, now: now).0, "No recent contact")
    }
    func testDashboardEscapesDeviceSuppliedName() {
        let device = Device(name: "<script>alert('x')</script>", platformVersion: "<img src=x>", tokenHash: "hash")
        device.id = UUID()
        let html = Pages.dashboard(devices: [device], enrollments: [], csrf: "csrf").body.string ?? ""
        XCTAssertFalse(html.contains("<script>"))
        XCTAssertFalse(html.contains("<img src=x>"))
        XCTAssertTrue(html.contains("&lt;script&gt;"))
        let detail = Pages.device(device, csrf: "csrf").body.string ?? ""
        XCTAssertFalse(detail.contains("<img src=x>"))
        XCTAssertTrue(detail.contains("&lt;img src=x&gt;"))
    }
    func testDevicePageShowsSafePostureProbeDiagnostics() {
        let diagnostics = MacPostureProbeDiagnostics(hardwareModel: .timedOut,
                                                      fileVault: .commandFailed,
                                                      firewall: .unrecognized)
        let html = Pages.postureProbeDetails(MacPosture(macOSVersion: "15.4", hardwareModel: "Mac",
                                                         fileVault: .unknown, firewall: .unknown,
                                                         probeDiagnostics: diagnostics)) ?? ""
        XCTAssertTrue(html.contains("Hardware model: timed out (15-second limit)"))
        XCTAssertTrue(html.contains("FileVault: command failed"))
        XCTAssertTrue(html.contains("Firewall: unrecognized output"))
        let limited = MacPostureProbeDiagnostics(hardwareModel: .reported, fileVault: .outputTooLarge, firewall: .reported)
        let limitedHTML = Pages.postureProbeDetails(MacPosture(macOSVersion: "15.4", hardwareModel: "Mac",
                                                                fileVault: .unknown, firewall: .enabled,
                                                                probeDiagnostics: limited)) ?? ""
        XCTAssertTrue(limitedHTML.contains("FileVault: output exceeded 1 KiB limit"))
        XCTAssertFalse(html.contains("reported"))
        XCTAssertFalse(html.contains("status unavailable"))
        XCTAssertNil(Pages.postureProbeDetails(MacPosture(macOSVersion: "15.4", hardwareModel: "Mac",
                                                          fileVault: .enabled, firewall: .enabled)))
    }
    func testRecentContactDoesNotMakeOldObservationCompliant() {
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.lastSeen = Date()
        device.observedAt = Date().addingTimeInterval(-3600)
        device.latestReport = #"{"protocolVersion":1,"observation":{"compliant":true,"reasons":[]},"repaired":false,"events":[]}"#
        XCTAssertEqual(Pages.state(device).0, "Stale observation")
        device.observedAt = Date()
        XCTAssertEqual(Pages.state(device).0, "Compliant")
        device.revokedAt = Date()
        XCTAssertEqual(Pages.state(device).0, "Revoked")
    }
    func testCSRFComparisonDoesNotAcceptMissingOrDifferentValue() {
        XCTAssertTrue(constantEqual("approved-token", "approved-token"))
        XCTAssertFalse(constantEqual("approved-token", ""))
        XCTAssertFalse(constantEqual("approved-token", "approved-tokem"))
    }
    func testEnrollmentPageEscapesLabel() {
        let html = Pages.enrollment(token: "secret", label: "<svg onload=alert(1)>", expires: Date(),
                                    origin: "http://127.0.0.1:8080", csrf: "csrf").body.string ?? ""
        XCTAssertFalse(html.contains("<svg onload"))
        XCTAssertTrue(html.contains("&lt;svg onload"))
    }
    func testDeletionPageExplainsScopeAndEscapesDeviceName() {
        let device = Device(name: "<Mac>", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID()
        let active = Pages.device(device, csrf: "csrf").body.string ?? ""
        XCTAssertFalse(active.contains("Delete device record"))
        device.revokedAt = Date()
        let revoked = Pages.device(device, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(revoked.contains("Delete device record"))
        let confirmation = Pages.confirmDeviceDeletion(device, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(confirmation.contains("&lt;Mac&gt;"))
        XCTAssertFalse(confirmation.contains("<Mac>"))
        XCTAssertTrue(confirmation.contains("backups"))
        XCTAssertTrue(confirmation.contains("local credential"))
        XCTAssertTrue(confirmation.contains("name=\"csrf\""))
        XCTAssertTrue(confirmation.contains("name=\"confirmation\" value=\"delete\""))
    }
    func testDeviceRenameFormEscapesCurrentNameAndTargetsEnrolledDevice() {
        let device = Device(name: "<Mac> & Team", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID()
        let change = DeviceNameChange(sequence: 1, previousName: "<old>", currentName: "<Mac> & Team",
                                      changedAt: Date(timeIntervalSince1970: 1_000), administratorEmail: "<admin@example.test>")
        let html = Pages.device(device, csrf: "csrf-token", nameChanges: [change]).body.string ?? ""
        XCTAssertTrue(html.contains("action=\"/devices/\(device.id!.uuidString)/name\""))
        XCTAssertTrue(html.contains("name=\"csrf\" value=\"csrf-token\""))
        XCTAssertTrue(html.contains("value=\"&lt;Mac&gt; &amp; Team\""))
        XCTAssertFalse(html.contains("value=\"<Mac> & Team\""))
        XCTAssertTrue(html.contains("without changing the Mac’s enrollment or credential"))
        XCTAssertTrue(html.contains("&lt;old&gt; → &lt;Mac&gt; &amp; Team"))
        XCTAssertTrue(html.contains("&lt;admin@example.test&gt;"))
        XCTAssertFalse(html.contains("<admin@example.test>"))
    }
}
