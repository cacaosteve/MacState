import Foundation
import XCTest
@testable import ServerApp

final class PolicyHistoryTests: XCTestCase {
    func testHistoryPageShowsBeforeAndAfterAndEscapesValues() {
        let before = PolicyValues(fileVault: false, firewall: true, minimum: nil, freshness: 90)
        let after = PolicyValues(fileVault: true, firewall: false, minimum: "<bad>", freshness: 300)
        let id = UUID()
        let event = PolicyChange(sequence: 42, changedAt: Date(timeIntervalSince1970: 0), administratorID: id, before: before, after: after, restoresSequence: 7)
        let page = Pages.policyHistory([event], csrf: "token").body.string ?? ""
        XCTAssertTrue(page.contains("1970-01-01T00:00:00Z"))
        XCTAssertTrue(page.contains(id.uuidString))
        XCTAssertTrue(page.contains("name=\"sequence\" value=\"42\""))
        XCTAssertTrue(page.contains("Restored entry #7"))
        XCTAssertTrue(page.contains("Before: FileVault optional · Firewall required · Minimum macOS none · Freshness 90 seconds"))
        XCTAssertTrue(page.contains("After: FileVault required · Firewall optional · Minimum macOS &lt;bad&gt; · Freshness 300 seconds"))
        XCTAssertFalse(page.contains("<bad>"))
        XCTAssertTrue(page.contains("before this history was introduced"))
    }
    func testDashboardLinksToRequirementHistory() {
        let page = Pages.dashboard(devices: [], enrollments: [], csrf: "token").body.string ?? ""
        XCTAssertTrue(page.contains("href=\"/policy-history\""))
    }
}
