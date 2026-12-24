import XCTest
@testable import MacStateService

final class OperationTimingTests: XCTestCase {
    func testSlowQueueAndSlowWorkAreReportedSeparately() {
        let waiting = OperationTiming(queueNanoseconds: 2_300_000_000, workNanoseconds: 80_000_000)
        XCTAssertTrue(waiting.isSlow)
        XCTAssertEqual(waiting.queueMilliseconds, 2_300)
        XCTAssertEqual(waiting.workMilliseconds, 80)
        let working = OperationTiming(queueNanoseconds: 10_000_000, workNanoseconds: 2_100_000_000)
        XCTAssertTrue(working.isSlow)
        XCTAssertEqual(working.queueMilliseconds, 10)
        XCTAssertEqual(working.workMilliseconds, 2_100)
    }

    func testOnlyOperationsAtOrAboveThresholdAreReported() {
        let fast = OperationTiming(queueNanoseconds: 1_999_999_999, workNanoseconds: 1_999_999_999)
        XCTAssertFalse(fast.isSlow)
        XCTAssertTrue(OperationTiming(queueNanoseconds: 2_000_000_000, workNanoseconds: 0).isSlow)
        XCTAssertTrue(OperationTiming(queueNanoseconds: 0, workNanoseconds: 2_000_000_000).isSlow)
    }
}
