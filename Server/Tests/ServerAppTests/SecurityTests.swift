import XCTest
import Vapor
@testable import ServerApp

final class SecurityTests: XCTestCase {
    func testDashboardEscapesDeviceSuppliedName() {
        let device = Device(name: "<script>alert('x')</script>", platformVersion: "<img src=x>", tokenHash: "hash")
        device.id = UUID()
        let html = Pages.dashboard(devices: [device], enrollments: [], csrf: "csrf").body.string ?? ""
        XCTAssertFalse(html.contains("<script>"))
        XCTAssertFalse(html.contains("<img src=x>"))
        XCTAssertTrue(html.contains("&lt;script&gt;"))
        XCTAssertTrue(html.contains("&lt;img src=x&gt;"))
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
}
