import XCTest
import Foundation
@testable import MacStateCore

final class FleetConnectionStatusTests: XCTestCase {
    private let checked = Date(timeIntervalSince1970: 1_700_000_000)

    private func status(_ interval: Int?, message: String = "Connected") -> FleetConnectionStatus {
        FleetConnectionStatus(serverURL: "https://example.com", deviceID: UUID(), message: message,
                              lastCheckIn: checked, pending: false, checkInSeconds: interval)
    }

    func testSummaryAllowsAcknowledgedIntervalAndMarksMissingCheckIns() {
        for interval in [5, 30, 300] {
            let timeout = max(90, interval * 3)
            let connection = status(interval)
            XCTAssertEqual(connection.summary(now: checked.addingTimeInterval(Double(timeout))), "Connected")
            XCTAssertEqual(connection.summary(now: checked.addingTimeInterval(Double(timeout + 1))), "Waiting to reconnect")
        }
        XCTAssertEqual(status(300).summary(now: checked.addingTimeInterval(330)), "Connected")
    }

    func testLegacyAndInvalidIntervalsUseConservativeDefault() throws {
        let json = """
        {"serverURL":"https://example.com","deviceID":"C155E6B1-D35F-4077-82DE-1D745ACB2F80","message":"Connected","lastCheckIn":"2023-11-14T22:13:20Z","pending":false}
        """
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        let legacy = try decoder.decode(FleetConnectionStatus.self, from: Data(json.utf8))
        for connection in [legacy, status(4), status(301)] {
            XCTAssertEqual(connection.summary(now: checked.addingTimeInterval(90)), "Connected")
            XCTAssertEqual(connection.summary(now: checked.addingTimeInterval(91)), "Waiting to reconnect")
        }
        XCTAssertEqual(status(300, message: "Sync paused").summary(now: checked.addingTimeInterval(1000)), "Sync paused")
    }

    func testConnectedRequiresARecentNonFutureContact() {
        let missing = FleetConnectionStatus(serverURL: "https://example.com", deviceID: UUID(), message: "Connected",
                                            lastCheckIn: nil, pending: false, checkInSeconds: 30)
        XCTAssertEqual(missing.summary(now: checked), "Waiting for first check-in")
        XCTAssertNotNil(missing.guidance(now: checked))
        XCTAssertEqual(status(30).summary(now: checked.addingTimeInterval(-5)), "Connected")
        XCTAssertEqual(status(30).summary(now: checked.addingTimeInterval(-6)), "Check Mac date and time")
        XCTAssertNotNil(status(30).guidance(now: checked.addingTimeInterval(-6)))
        XCTAssertNotNil(status(30).guidance(now: checked.addingTimeInterval(91)))
        XCTAssertNil(status(30).guidance(now: checked))
    }

    func testRejectedCredentialExplainsSafeRecovery() {
        let guidance = status(30, message: "Credential rejected or revoked; enroll again").guidance(now: checked)
        XCTAssertTrue(guidance?.contains("disconnect first") == true)
        XCTAssertTrue(guidance?.contains("queued snapshot") == true)
        XCTAssertNotNil(status(30, message: "Sync paused").guidance(now: checked))
    }

    func testScheduledRetryShowsBackoffAndClockCorrection() throws {
        let json = """
        {"serverURL":"https://example.com","deviceID":"C155E6B1-D35F-4077-82DE-1D745ACB2F80","message":"Connection failed","lastCheckIn":"2023-11-14T22:13:20Z","pending":true,"consecutiveFailures":3,"retryAfter":"2023-11-14T22:13:25Z"}
        """
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        let connection = try decoder.decode(FleetConnectionStatus.self, from: Data(json.utf8))
        XCTAssertEqual(connection.scheduledRetry(now: checked), .init(failures: 3, notBefore: checked.addingTimeInterval(5)))
        XCTAssertEqual(connection.scheduledRetry(now: checked.addingTimeInterval(5)), .init(failures: 3, notBefore: nil))
        XCTAssertEqual(connection.scheduledRetry(now: checked.addingTimeInterval(-296)), .init(failures: 3, notBefore: nil))
        XCTAssertEqual(connection.scheduledRetry(now: checked.addingTimeInterval(-295)), .init(failures: 3, notBefore: checked.addingTimeInterval(5)))
        XCTAssertTrue(connection.pending)
    }

    func testScheduledRetryIgnoresMissingAndInvalidCounts() {
        var connection = status(30)
        XCTAssertNil(connection.scheduledRetry(now: checked))
        for invalid in [0, -1, 9] {
            connection.consecutiveFailures = invalid
            XCTAssertNil(connection.scheduledRetry(now: checked))
        }
        connection.consecutiveFailures = 1
        XCTAssertEqual(connection.scheduledRetry(now: checked), .init(failures: 1, notBefore: nil))
    }
}
