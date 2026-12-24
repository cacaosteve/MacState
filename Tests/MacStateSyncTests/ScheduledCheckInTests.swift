import Foundation
import XCTest
@testable import macstatesync

final class ScheduledCheckInTests: XCTestCase {
    func testAcknowledgedIntervalIsAnInclusiveMinimum() {
        let start = Date(timeIntervalSince1970: 1000)
        for interval in [5, 30, 300] {
            XCTAssertFalse(ScheduledCheckIn.isDue(now: start.addingTimeInterval(Double(interval) - 0.001),
                lastCheckIn: start, interval: interval, pending: false))
            XCTAssertTrue(ScheduledCheckIn.isDue(now: start.addingTimeInterval(Double(interval)),
                lastCheckIn: start, interval: interval, pending: false))
        }
    }
    func testPendingMissingInvalidAndFutureClockRemainRetryable() {
        let now = Date(timeIntervalSince1970: 1000)
        XCTAssertTrue(ScheduledCheckIn.isDue(now: now, lastCheckIn: now, interval: 300, pending: true))
        XCTAssertTrue(ScheduledCheckIn.isDue(now: now, lastCheckIn: nil, interval: 30, pending: false))
        XCTAssertTrue(ScheduledCheckIn.isDue(now: now, lastCheckIn: now, interval: nil, pending: false))
        XCTAssertTrue(ScheduledCheckIn.isDue(now: now, lastCheckIn: now, interval: 301, pending: false))
        XCTAssertTrue(ScheduledCheckIn.isDue(now: now, lastCheckIn: now.addingTimeInterval(1), interval: 300, pending: false))
        XCTAssertFalse(ScheduledCheckIn.isDue(now: now, lastCheckIn: now, interval: 30, pending: true,
                                               retryAfter: now.addingTimeInterval(2)))
        XCTAssertTrue(ScheduledCheckIn.isDue(now: now.addingTimeInterval(2), lastCheckIn: now, interval: 30, pending: true,
                                              retryAfter: now.addingTimeInterval(2)))
        XCTAssertTrue(ScheduledCheckIn.isDue(now: now, lastCheckIn: now, interval: 30, pending: true,
                                              retryAfter: now.addingTimeInterval(301)))
    }
}
