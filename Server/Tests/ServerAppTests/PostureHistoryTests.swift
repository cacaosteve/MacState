import XCTest
import MacStateProtocol
@testable import ServerApp

final class PostureHistoryTests: XCTestCase {
    func testFutureObservationIsLimitedToServerReceiptTime() {
        let received = Date(timeIntervalSince1970: 1_000)
        XCTAssertEqual(ObservationTime.effective(received.addingTimeInterval(240), received: received), received)
        XCTAssertEqual(ObservationTime.effective(received.addingTimeInterval(-240), received: received),
                       received.addingTimeInterval(-240))
        XCTAssertEqual(ObservationTime.effective(received, received: received), received)
        XCTAssertNil(ObservationTime.clockAheadSeconds(received.addingTimeInterval(60), received: received))
        XCTAssertEqual(ObservationTime.clockAheadSeconds(received.addingTimeInterval(60.1), received: received), 60)
        XCTAssertNil(ObservationTime.clockAheadSeconds(received.addingTimeInterval(-60), received: received))
        XCTAssertEqual(ObservationTime.clockAheadSeconds(received.addingTimeInterval(1_000_000_000_000), received: received), 604_800)
    }

    func testObservationOrderingAndLegacyFutureRecovery() {
        let received = Date(timeIntervalSince1970: 1_000)
        let previous = received.addingTimeInterval(-30)
        XCTAssertFalse(ObservationTime.shouldReplace(previous: previous, candidate: previous.addingTimeInterval(-1), received: received))
        XCTAssertTrue(ObservationTime.shouldReplace(previous: previous, candidate: previous, received: received))
        XCTAssertTrue(ObservationTime.shouldReplace(previous: previous, candidate: received, received: received))
        XCTAssertTrue(ObservationTime.shouldReplace(previous: nil, candidate: previous, received: received))
        XCTAssertTrue(ObservationTime.shouldReplace(previous: received.addingTimeInterval(120), candidate: previous, received: received))
    }

    private func posture(_ version: String, fileVault: PostureState = .enabled,
                         firewall: PostureState = .enabled) -> MacPosture {
        MacPosture(macOSVersion: version, hardwareModel: "MacBookPro18,3",
                   fileVault: fileVault, firewall: firewall)
    }

    func testOnlyChangedFieldsAppendInObservationOrder() {
        let first = Date(timeIntervalSince1970: 1_000)
        let second = Date(timeIntervalSince1970: 2_000)
        let initial = posture("15.4")
        let changed = posture("15.5", fileVault: .disabled)
        let firstChanges = PostureHistory.appending([], from: nil, to: initial, observedAt: first)
        XCTAssertTrue(firstChanges.isEmpty)

        let changes = PostureHistory.appending(firstChanges, from: initial, to: changed, observedAt: second)
        XCTAssertEqual(changes, [
            PostureChange(observedAt: second, field: "macOS version", previous: "15.4", current: "15.5"),
            PostureChange(observedAt: second, field: "FileVault", previous: "enabled", current: "disabled")
        ])

        let unchanged = PostureHistory.appending(changes, from: changed, to: changed, observedAt: second.addingTimeInterval(1))
        XCTAssertEqual(unchanged, changes)
    }

    func testHistoryKeepsNewestHundredChanges() {
        var history = [PostureChange]()
        var previous = posture("1")
        for index in 2...102 {
            let current = posture(String(index))
            history = PostureHistory.appending(history, from: previous, to: current,
                                               observedAt: Date(timeIntervalSince1970: Double(index)))
            previous = current
        }
        XCTAssertEqual(history.count, 100)
        XCTAssertEqual(history.first?.current, "3")
        XCTAssertEqual(history.last?.current, "102")
    }

    func testSamePostureRetryAddsNoChange() {
        let current = posture("15.5", fileVault: .disabled)
        let history = [PostureChange(observedAt: Date(timeIntervalSince1970: 10), field: "Firewall",
                                     previous: "disabled", current: "enabled")]
        XCTAssertEqual(PostureHistory.appending(history, from: current, to: current,
                                                observedAt: Date(timeIntervalSince1970: 20)), history)
    }

    func testAgentVersionChangesAppendToHistoryOnlyAfterAPreviousReport() {
        let observed = Date(timeIntervalSince1970: 30)
        let initial = PostureHistory.appending([], from: nil, to: nil,
            currentAgentVersion: "0.1.0", hasPreviousReport: false, observedAt: observed)
        XCTAssertTrue(initial.isEmpty)

        let upgraded = PostureHistory.appending(initial, from: nil, to: nil,
            previousAgentVersion: "0.1.0", currentAgentVersion: "0.2.0", hasPreviousReport: true,
            observedAt: observed.addingTimeInterval(10))
        XCTAssertEqual(upgraded, [PostureChange(observedAt: observed.addingTimeInterval(10),
            field: "MacState agent version", previous: "0.1.0", current: "0.2.0")])

        let unsupported = PostureHistory.appending(upgraded, from: nil, to: nil,
            previousAgentVersion: "0.2.0", currentAgentVersion: "0.2.0-rc.1", hasPreviousReport: true,
            observedAt: observed.addingTimeInterval(20))
        XCTAssertEqual(unsupported.last, PostureChange(observedAt: observed.addingTimeInterval(20),
            field: "MacState agent version", previous: "0.2.0", current: "0.2.0-rc.1"))
    }
}
