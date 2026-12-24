import Foundation
import XCTest
@testable import ServerApp

final class PolicyHistoryTests: XCTestCase {
    func testHistoryPageShowsBeforeAndAfterAndEscapesValues() {
        let before = PolicyValues(fileVault: false, firewall: true, minimum: nil, freshness: 90)
        let after = PolicyValues(fileVault: true, firewall: false, minimum: "<bad>", minimumAgentVersion: "0.2.0", freshness: 300)
        let id = UUID()
        let event = PolicyChange(sequence: 42, changedAt: Date(timeIntervalSince1970: 0), administratorID: id, before: before, after: after, restoresSequence: 7)
        let page = Pages.policyHistory([event], csrf: "token").body.string ?? ""
        XCTAssertTrue(page.contains("1970-01-01T00:00:00Z"))
        XCTAssertTrue(page.contains(id.uuidString))
        XCTAssertTrue(page.contains("name=\"sequence\" value=\"42\""))
        XCTAssertTrue(page.contains("Restored entry #7"))
        XCTAssertTrue(page.contains("Before: FileVault optional · Firewall required · Minimum macOS none · Minimum agent none · Freshness 90 seconds"))
        XCTAssertTrue(page.contains("After: FileVault required · Firewall optional · Minimum macOS &lt;bad&gt; · Minimum agent 0.2.0 · Freshness 300 seconds"))
        XCTAssertFalse(page.contains("<bad>"))
        XCTAssertTrue(page.contains("before this history was introduced"))
    }
    func testDashboardLinksToRequirementHistory() {
        let page = Pages.dashboard(devices: [], enrollments: [], csrf: "token").body.string ?? ""
        XCTAssertTrue(page.contains("href=\"/policy-history\""))
    }

    func testOlderPolicyGroupHistorySnapshotsDecodeWithoutAgentMinimum() throws {
        let id = UUID()
        let legacy = "{\"id\":\"\(id.uuidString)\",\"name\":\"Legacy\",\"fileVault\":false,\"firewall\":true,\"minimumMacOSVersion\":\"15.4\",\"freshnessSeconds\":90}"
        let snapshot = try JSONDecoder().decode(PolicyGroupSnapshot.self, from: Data(legacy.utf8))
        XCTAssertEqual(snapshot.name, "Legacy")
        XCTAssertNil(snapshot.minimumAgentVersion)
    }
}
