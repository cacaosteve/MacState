import XCTest
import Foundation
@testable import ServerApp

final class CheckInTimelineTests: XCTestCase {
    func testEmptyTimelineExplainsMissingReceipts() {
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID()
        let html = Pages.device(device, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("No check-in receipts available."))
        XCTAssertTrue(html.contains("server receipt time in UTC"))
        XCTAssertTrue(html.contains("Retries of the same batch are not separate check-ins"))
        XCTAssertTrue(html.contains("offline snapshot may have been observed earlier"))
    }

    func testTimelineDisplaysProvidedReceiptTimesInUTC() throws {
        let device = Device(name: "Mac", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID()
        let html = Pages.device(device, csrf: "csrf", checkIns: [Date(timeIntervalSince1970: 2), Date(timeIntervalSince1970: 1)]).body.string ?? ""
        let section = try XCTUnwrap(html.components(separatedBy: "<!-- checkins:start -->").dropFirst().first?.components(separatedBy: "<!-- checkins:end -->").first)
        let later = try XCTUnwrap(section.range(of: "1970-01-01T00:00:02.000Z"))
        let earlier = try XCTUnwrap(section.range(of: "1970-01-01T00:00:01.000Z"))
        XCTAssertLessThan(later.lowerBound, earlier.lowerBound)
        XCTAssertFalse(section.contains("No check-in receipts available."))
    }
}
