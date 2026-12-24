import XCTest
import MacStateProtocol
@testable import macstatesync

final class SnapshotBuilderTests: XCTestCase {
    func testTimestampIsCapturedBeforeEitherObservation() async throws {
        let start = Date(timeIntervalSince1970: 10_000)
        var clock = start
        var steps = [String]()
        let report = try JSONDecoder().decode(FleetReport.self, from: Data(#"{"protocolVersion":1,"observation":{"compliant":true,"reasons":[]},"repaired":false,"events":[]}"#.utf8))
        let batch = await SnapshotBuilder.build(now: { steps.append("clock"); return clock }, snapshot: {
            steps.append("file"); clock = start.addingTimeInterval(20); return report
        }, posture: {
            steps.append("posture"); clock = start.addingTimeInterval(35)
            return MacPosture(macOSVersion: "15.4", hardwareModel: "Mac", fileVault: .enabled, firewall: .enabled)
        })
        XCTAssertEqual(steps, ["clock", "file", "posture"])
        XCTAssertEqual(batch.observedAt, start)
        XCTAssertEqual(clock, start.addingTimeInterval(35))
        XCTAssertEqual(batch.report.agentVersion, AgentVersion.current)
        XCTAssertEqual(batch.report.observation?.compliant, true)
        XCTAssertEqual(batch.report.posture?.fileVault, .enabled)
    }

    func testFailedFileInspectionStillUsesCollectionStartAndReportsPosture() async {
        enum Failure: Error { case unavailable }
        let start = Date(timeIntervalSince1970: 20_000)
        var steps = [String]()
        let batch = await SnapshotBuilder.build(now: { steps.append("clock"); return start }, snapshot: {
            steps.append("file"); throw Failure.unavailable
        }, posture: {
            steps.append("posture")
            return MacPosture(macOSVersion: "15.4", hardwareModel: "Mac", fileVault: .unknown, firewall: .enabled)
        })
        XCTAssertEqual(steps, ["clock", "file", "posture"])
        XCTAssertEqual(batch.observedAt, start)
        XCTAssertEqual(batch.report.error, "Local policy service is unavailable")
        XCTAssertEqual(batch.report.agentVersion, AgentVersion.current)
        XCTAssertEqual(batch.report.posture?.firewall, .enabled)
    }

    func testAgentVersionValidationIsBoundedAndRejectsUntrustedText() {
        XCTAssertEqual(AgentVersion.validated(AgentVersion.current), AgentVersion.current)
        XCTAssertEqual(AgentVersion.validated("1.2.3-rc.1+build.4"), "1.2.3-rc.1+build.4")
        XCTAssertNil(AgentVersion.validated(nil))
        XCTAssertNil(AgentVersion.validated("1.2"))
        XCTAssertNil(AgentVersion.validated("1.2.3<script>"))
        XCTAssertNil(AgentVersion.validated(String(repeating: "1", count: 49)))
    }

    func testNewEventIDSurvivesAgentBatchEncoding() async throws {
        let id = UUID()
        let json = """
        {"protocolVersion":1,"observation":{"compliant":true,"reasons":[]},"repaired":false,
         "events":[{"id":"\(id.uuidString)","time":"2020-01-01T00:00:00Z","trigger":"timer","outcome":"repaired","details":[]}]}
        """
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        let report = try decoder.decode(FleetReport.self, from: Data(json.utf8))
        let batch = await SnapshotBuilder.build(snapshot: { report }, posture: {
            MacPosture(macOSVersion: "15.4", hardwareModel: "Mac", fileVault: .enabled, firewall: .enabled)
        })
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        XCTAssertEqual(try decoder.decode(DeviceCheckIn.self, from: encoder.encode(batch)).report.events.first?.id, id)
    }
}
