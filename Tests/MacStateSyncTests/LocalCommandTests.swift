import Foundation
import Darwin
import XCTest
@testable import macstatesync

final class LocalCommandTests: XCTestCase {
    func testSnapshotRunnerAcceptsDriftExitAndRejectsOtherFailures() {
        let arguments = ["-c", "printf report; exit 2"]
        XCTAssertEqual(LocalCommand.runData("/bin/sh", arguments: arguments, timeout: 5,
                                            maxOutput: 64, acceptedExitCodes: [0, 2]), Data("report".utf8))
        XCTAssertNil(LocalCommand.runData("/bin/sh", arguments: arguments, timeout: 5,
                                          maxOutput: 64, acceptedExitCodes: [0]))
        XCTAssertNil(LocalCommand.runData("/bin/sh", arguments: ["-c", "printf report; exit 1"], timeout: 5,
                                          maxOutput: 64, acceptedExitCodes: [0, 2]))
        XCTAssertNil(LocalCommand.runData("/bin/sh", arguments: ["-c", "kill -TERM $$"], timeout: 5,
                                          maxOutput: 64, acceptedExitCodes: [0, 2]))
    }

    func testSnapshotRunnerBoundsOutputAndTimeout() {
        let exact = LocalCommand.runData("/bin/sh", arguments: ["-c", "printf '%01024d' 0"], timeout: 5,
                                         maxOutput: 1024, acceptedExitCodes: [0, 2])
        XCTAssertEqual(exact?.count, 1024)
        XCTAssertNil(LocalCommand.runData("/bin/sh", arguments: ["-c", "printf '%01025d' 0"], timeout: 5,
                                          maxOutput: 1024, acceptedExitCodes: [0, 2]))
        let start = ProcessInfo.processInfo.systemUptime
        XCTAssertNil(LocalCommand.runData("/bin/sleep", arguments: ["10"], timeout: 0.2,
                                          maxOutput: 512_000, acceptedExitCodes: [0, 2]))
        XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 5)
    }

    func testDetailedRunnerDistinguishesCommandFailureTimeoutAndOutputLimit() {
        XCTAssertEqual(LocalCommand.runDetailed("/usr/bin/false", arguments: [], timeout: 5,
                                                  maxOutput: 32, acceptedExitCodes: [0]),
                       .failure(.commandFailed))
        XCTAssertEqual(LocalCommand.runDetailed("/bin/sleep", arguments: ["10"], timeout: 0.2,
                                                  maxOutput: 32, acceptedExitCodes: [0]),
                       .failure(.timedOut))
        XCTAssertEqual(LocalCommand.runDetailed("/bin/sh", arguments: ["-c", "printf '%01025d' 0"], timeout: 5,
                                                  maxOutput: 1024, acceptedExitCodes: [0]),
                       .failure(.outputTooLarge))
    }
    func testSuccessfulCommandReturnsTrimmedOutputInFixedLocale() {
        XCTAssertEqual(LocalCommand.run("/usr/bin/printenv", arguments: ["LC_ALL"], timeout: 5), "C")
    }

    func testNonzeroExitAndOversizedOutputReturnNoValue() {
        XCTAssertNil(LocalCommand.run("/usr/bin/false", arguments: [], timeout: 5))
        XCTAssertNil(LocalCommand.run("/usr/bin/yes", arguments: [], timeout: 5))
    }

    func testExactOutputLimitIsAccepted() {
        let output = LocalCommand.run("/bin/sh", arguments: ["-c", "printf '%01024d' 0"], timeout: 5)
        XCTAssertEqual(output?.utf8.count, 1024)
    }

    func testStalledCommandTimesOut() {
        let start = ProcessInfo.processInfo.systemUptime
        XCTAssertNil(LocalCommand.run("/bin/sleep", arguments: ["10"], timeout: 0.2))
        XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 5)
    }

    func testMissingExecutableReturnsNoValue() {
        XCTAssertNil(LocalCommand.run("/not/a/real/executable", arguments: [], timeout: 1))
    }

    func testCommandDoesNotInheritUnrelatedDescriptors() {
        let descriptor = open("/dev/null", O_RDONLY)
        XCTAssertGreaterThanOrEqual(descriptor, 3)
        guard descriptor >= 3 else { return }
        defer { close(descriptor) }
        XCTAssertEqual(fcntl(descriptor, F_SETFD, 0), 0)
        let output = LocalCommand.run("/bin/sh", arguments: ["-c", "if test -e /dev/fd/\(descriptor); then echo inherited; else echo closed; fi"], timeout: 5)
        XCTAssertEqual(output, "closed")
    }
}
