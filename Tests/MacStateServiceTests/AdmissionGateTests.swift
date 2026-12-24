import XCTest
@testable import MacStateService

final class AdmissionGateTests: XCTestCase {
    func testRejectsAboveCapacityAndReusesReleasedPermit() {
        let gate = AdmissionGate(capacity: 2)

        XCTAssertTrue(gate.acquire())
        XCTAssertTrue(gate.acquire())
        XCTAssertFalse(gate.acquire())

        gate.release()
        XCTAssertTrue(gate.acquire())
        XCTAssertFalse(gate.acquire())

        gate.release()
        gate.release()
        XCTAssertTrue(gate.acquire())
        gate.release()
    }

    func testConcurrentCallersCannotExceedCapacity() {
        let capacity = 16
        let gate = AdmissionGate(capacity: capacity)
        let acceptedLock = NSLock()
        var accepted = 0

        DispatchQueue.concurrentPerform(iterations: 256) { _ in
            if gate.acquire() {
                acceptedLock.lock()
                accepted += 1
                acceptedLock.unlock()
            }
        }

        XCTAssertEqual(accepted, capacity)
        for _ in 0..<accepted { gate.release() }
        XCTAssertTrue(gate.acquire())
        gate.release()
    }
}
