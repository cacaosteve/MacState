import XCTest
@testable import MacStateCore

final class StatusSummaryTests: XCTestCase {
    func testRendersCompactPolicyAndActivitySummary() {
        let metadata = FileMetadata(kind: "regular", uid: 0, gid: 0, mode: "0600", size: 35,
                                    linkCount: 1, inode: 42, modifiedSeconds: 1, modifiedNanoseconds: 2)
        let event = Event(id: UUID(), time: Date(timeIntervalSince1970: 0), trigger: "timer",
                          outcome: "repaired", details: ["permissions"],
                          before: Observation(compliant: false, reasons: ["permissions"]),
                          after: Observation(compliant: true, reasons: [], metadata: metadata),
                          failure: nil, afterInspectionError: nil)
        let report = Report(observation: Observation(compliant: true, reasons: [], metadata: metadata),
                            events: [event])

        let rendered = StatusSummary.render(report)
        XCTAssertTrue(rendered.contains("Policy: compliant"))
        XCTAssertTrue(rendered.contains("Managed file: mode 0600, owner 0:0, 35 bytes, inode 42"))
        XCTAssertTrue(rendered.contains("Recent activity: 1 retained, 1 repairs, 0 failures"))
        XCTAssertTrue(rendered.contains("Latest event: repaired (timer)"))
        XCTAssertFalse(rendered.contains("modifiedNanoseconds"))
    }

    func testReportsMissingObservationAndReplacementFailureStage() {
        let failure = OperationFailure(stage: .replace, message: "rename failed", replacementCommitted: false)
        let event = Event(id: nil, time: Date(timeIntervalSince1970: 0), trigger: "manual",
                          outcome: "error", details: [], before: nil, after: nil,
                          failure: failure, afterInspectionError: nil)
        let rendered = StatusSummary.render(Report(error: "inspection unavailable", events: [event]))

        XCTAssertTrue(rendered.contains("Service error: inspection unavailable"))
        XCTAssertTrue(rendered.contains("Policy: unavailable"))
        XCTAssertTrue(rendered.contains("Recent activity: 1 retained, 0 repairs, 1 failures"))
        XCTAssertTrue(rendered.contains("Failure stage: replace; replacement committed: false"))
    }
}
