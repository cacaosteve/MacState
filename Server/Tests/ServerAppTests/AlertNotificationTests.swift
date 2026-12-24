import XCTest
@testable import ServerApp

final class AlertNotificationTests: XCTestCase {
    func testWebhookSignatureUsesTimestampAndExactBody() throws {
        let configuration = try AlertWebhookConfiguration.validated(url: "https://alerts.example.test/hook", secret: String(repeating: "a", count: 32))
        let signature = configuration.signature(timestamp: "1700000000", body: Data("{\"ok\":true}".utf8))
        XCTAssertEqual(signature, "3a17aee5950b6621af7c4d1d2e4238238ec3210c9d4f105806c9d89b38ef1804")
        XCTAssertNotEqual(signature, configuration.signature(timestamp: "1700000001", body: Data("{\"ok\":true}".utf8)))
        XCTAssertNotEqual(signature, configuration.signature(timestamp: "1700000000", body: Data("{\"ok\":false}".utf8)))
    }

    func testWebhookConfigurationRequiresHTTPSAndStrongSecret() throws {
        let secret = String(repeating: "s", count: 32)
        XCTAssertNoThrow(try AlertWebhookConfiguration.validated(url: "https://alerts.example.test/path", secret: secret))
        XCTAssertThrowsError(try AlertWebhookConfiguration.validated(url: "http://alerts.example.test/path", secret: secret))
        XCTAssertNoThrow(try AlertWebhookConfiguration.validated(url: "http://127.0.0.1:1234/hook", secret: secret, allowLoopbackHTTP: true))
        XCTAssertThrowsError(try AlertWebhookConfiguration.validated(url: "http://127.0.0.1:1234/hook", secret: secret, allowLoopbackHTTP: false))
        XCTAssertThrowsError(try AlertWebhookConfiguration.validated(url: "https://user:pass@alerts.example.test/path", secret: secret))
        XCTAssertThrowsError(try AlertWebhookConfiguration.validated(url: "https://alerts.example.test/path", secret: "short"))
        XCTAssertThrowsError(try AlertWebhookConfiguration.validated(url: "https://alerts.example.test/path#fragment", secret: secret))
    }

    func testDeliveryFailuresStoreOnlySafeTransportCategories() {
        XCTAssertEqual(AlertDeliveryResult.httpFailure(503).storedError, "http_status_503")
        XCTAssertEqual(AlertDeliveryResult.transportFailure.storedError, "transport_failure")
        XCTAssertEqual(AlertDeliveryResult.payloadEncodingFailure.storedError, "payload_encoding_failure")
        XCTAssertNil(AlertDeliveryResult.delivered.storedError)
        XCTAssertEqual(AlertDeliveryFailure.message(for: "http_status_503"), "Receiver returned HTTP 503")
        XCTAssertEqual(AlertDeliveryFailure.message(for: "transport_failure"), "Could not connect or complete TLS")
        XCTAssertEqual(AlertDeliveryFailure.message(for: "https://private.example.test/?secret=hidden"), "Delivery failed")
    }

    func testWorkerFailureStagesAreStableAndDoNotContainRuntimeErrorText() {
        XCTAssertEqual(AlertWebhookWorkerStage.allCases.map(\.rawValue), [
            "load_policy", "compute_summary", "capture_changes", "claim_delivery", "persist_delivery"
        ])
        let privateError = "postgres://user:password@host/private?token=secret"
        XCTAssertFalse(AlertWebhookWorkerStage.allCases.contains { $0.rawValue.contains(privateError) })
    }

    func testAlertNotificationHistoryShowsResolutionAndRetryWithoutDeviceDetails() {
        let event = AlertNotificationHistoryEntry(eventID: UUID(uuidString: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")!,
            affectedCount: 0, createdAt: Date(timeIntervalSince1970: 1_000), attemptCount: 2,
            deliveredAt: nil, lastAttemptFailed: true, lastAttemptError: "http_status_503", isTest: false)
        let html = Pages.alertNotificationHistory([event]).body.string ?? ""
        XCTAssertTrue(html.contains("No alerts remain"))
        XCTAssertTrue(html.contains("Retrying: Receiver returned HTTP 503"))
        XCTAssertTrue(html.contains("2 attempt(s)"))
        XCTAssertTrue(html.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
        XCTAssertFalse(html.contains("MacBook"))
    }

    func testAlertNotificationHistoryLabelsTestEventsWithoutAlertCount() {
        let event = AlertNotificationHistoryEntry(eventID: UUID(uuidString: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")!,
            affectedCount: 7, createdAt: Date(timeIntervalSince1970: 1_000), attemptCount: 0,
            deliveredAt: nil, lastAttemptFailed: false, lastAttemptError: nil, isTest: true)
        let html = Pages.alertNotificationHistory([event]).body.string ?? ""
        XCTAssertTrue(html.contains("Webhook test event"))
        XCTAssertFalse(html.contains("7 affected device(s)"))
        XCTAssertTrue(html.contains("Queued"))
    }
}
