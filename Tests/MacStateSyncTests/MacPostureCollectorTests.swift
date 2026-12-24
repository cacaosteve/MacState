import Foundation
import XCTest
import MacStateProtocol
@testable import macstatesync

final class MacPostureCollectorTests: XCTestCase {
    private actor ProbeGate {
        let allStarted: XCTestExpectation
        private var started: [String] = []
        private var waiting: [CheckedContinuation<Void, Never>] = []
        private var released = false
        init(_ allStarted: XCTestExpectation) { self.allStarted = allStarted }
        func run(_ executable: String, _ arguments: [String], _ timeout: TimeInterval) async -> MacPostureCollector.ProbeResult {
            started.append(executable)
            if started.count == 3 { allStarted.fulfill() }
            if !released { await withCheckedContinuation { waiting.append($0) } }
            switch executable {
            case "/usr/sbin/sysctl": return .output("MacBookPro18,2")
            case "/usr/bin/fdesetup": return .output("FileVault is On.")
            default: return .output("Firewall is disabled.")
            }
        }
        func release() { released = true; waiting.forEach { $0.resume() }; waiting.removeAll() }
    }

    func testChecksStartTogetherBeforeAnyCompletes() async {
        let started = expectation(description: "All three probes start")
        let gate = ProbeGate(started)
        let task = Task { await MacPostureCollector.collect { await gate.run($0, $1, $2) } }
        await fulfillment(of: [started], timeout: 2)
        await gate.release()
        let posture = await task.value
        XCTAssertEqual(posture.hardwareModel, "MacBookPro18,2")
        XCTAssertEqual(posture.fileVault, .enabled)
        XCTAssertEqual(posture.firewall, .disabled)
        XCTAssertEqual(posture.probeDiagnostics, MacPostureProbeDiagnostics(
            hardwareModel: .reported, fileVault: .reported, firewall: .reported))
    }

    func testSlowChecksHaveEnoughTimeAndFailuresRemainUnknown() async {
        let posture = await MacPostureCollector.collect { path, _, timeout in
            // Simulate queries that need ten seconds without a wall-clock delay.
            guard timeout >= 10 else { return .timedOut }
            switch path {
            case "/usr/sbin/sysctl": return .output("MacBookPro18,2")
            case "/usr/bin/fdesetup": return .output("FileVault is On.")
            default: return .timedOut
            }
        }
        XCTAssertEqual(posture.hardwareModel, "MacBookPro18,2")
        XCTAssertEqual(posture.fileVault, .enabled)
        XCTAssertEqual(posture.firewall, .unknown)
        XCTAssertEqual(posture.probeDiagnostics?.firewall, .timedOut)
    }

    func testOutputLimitFailureIsReportedSeparately() async {
        let posture = await MacPostureCollector.collect { path, _, _ in
            switch path {
            case "/usr/sbin/sysctl": return .output("MacBookPro18,2")
            case "/usr/bin/fdesetup": return .outputTooLarge
            default: return .output("Firewall is enabled.")
            }
        }
        XCTAssertEqual(posture.fileVault, .unknown)
        XCTAssertEqual(posture.probeDiagnostics?.fileVault, .outputTooLarge)
    }

    func testFileVaultAndFirewallStatesMapKnownAndUnknownProbeOutput() async {
        let cases: [(fileVaultOutput: String?, firewallOutput: String?, fileVault: PostureState, firewall: PostureState)] = [
            ("FileVault is On.", "Firewall is enabled. (State = 1)", .enabled, .enabled),
            ("FileVault is Off.", "Firewall is disabled. (State = 0)", .disabled, .disabled),
            ("Encryption in progress: 42% complete", "unexpected firewall output", .inProgress, .unknown),
            ("Decryption in progress: 42% complete", nil, .inProgress, .unknown),
            ("status unavailable", "status unavailable", .unknown, .unknown),
            (nil, nil, .unknown, .unknown)
        ]

        for testCase in cases {
            let posture = await MacPostureCollector.collect { path, _, _ in
                switch path {
                case "/usr/bin/fdesetup": return testCase.fileVaultOutput.map(MacPostureCollector.ProbeResult.output) ?? .commandFailed
                case "/usr/libexec/ApplicationFirewall/socketfilterfw": return testCase.firewallOutput.map(MacPostureCollector.ProbeResult.output) ?? .commandFailed
                default: return .output("MacBookPro18,2")
                }
            }
            XCTAssertEqual(posture.fileVault, testCase.fileVault, "FileVault output: \(String(describing: testCase.fileVaultOutput))")
            XCTAssertEqual(posture.firewall, testCase.firewall, "Firewall output: \(String(describing: testCase.firewallOutput))")
        }
    }

    func testProbeDiagnosticsDistinguishUnavailableFromUnrecognizedWithoutKeepingOutput() async {
        let oversizedModel = String(repeating: "sensitive", count: 8)
        let posture = await MacPostureCollector.collect { path, _, _ in
            switch path {
            case "/usr/sbin/sysctl": return .output(oversizedModel)
            case "/usr/bin/fdesetup": return .output("status unavailable")
            default: return .commandFailed
            }
        }
        XCTAssertEqual(posture.hardwareModel, "Unknown")
        XCTAssertEqual(posture.fileVault, .unknown)
        XCTAssertEqual(posture.firewall, .unknown)
        XCTAssertEqual(posture.probeDiagnostics, MacPostureProbeDiagnostics(
            hardwareModel: .unrecognized, fileVault: .unrecognized, firewall: .commandFailed))
        let encoded = try! JSONEncoder().encode(posture)
        let payload = String(decoding: encoded, as: UTF8.self)
        XCTAssertFalse(payload.contains(oversizedModel), "Unexpected command output must not be uploaded")
        XCTAssertFalse(payload.contains("status unavailable"), "Unrecognized command output must not be uploaded")
    }

    func testOversizedHardwareModelIsReportedAsUnrecognized() async {
        let posture = await MacPostureCollector.collect { path, _, _ in
            path == "/usr/sbin/sysctl" ? .output(String(repeating: "x", count: 65)) :
                (path == "/usr/bin/fdesetup" ? .output("FileVault is On.") : .output("Firewall is enabled."))
        }
        XCTAssertEqual(posture.hardwareModel, "Unknown")
        XCTAssertEqual(posture.probeDiagnostics?.hardwareModel, .unrecognized)
    }

    func testHardwareModelWithNonIdentifierCharactersIsNotReported() async {
        let unexpected = "MacBookPro18,2<script>"
        let posture = await MacPostureCollector.collect { path, _, _ in
            path == "/usr/sbin/sysctl" ? .output(unexpected) :
                (path == "/usr/bin/fdesetup" ? .output("FileVault is On.") : .output("Firewall is enabled."))
        }
        XCTAssertEqual(posture.hardwareModel, "Unknown")
        XCTAssertEqual(posture.probeDiagnostics?.hardwareModel, .unrecognized)
        let encoded = try! JSONEncoder().encode(posture)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains(unexpected))
    }

    func testOlderPostureReportsDecodeWithoutProbeDiagnostics() throws {
        let older = #"{"macOSVersion":"15.4","hardwareModel":"MacBookPro18,2","fileVault":"enabled","firewall":"disabled"}"#
        let posture = try JSONDecoder().decode(MacPosture.self, from: Data(older.utf8))
        XCTAssertNil(posture.probeDiagnostics)
    }
}
