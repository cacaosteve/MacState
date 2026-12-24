import Foundation
import XCTest
import MacStateProtocol
@testable import ServerApp

final class RepairHistoryTests: XCTestCase {
    func testHistoryPageEscapesContentAndShowsOmittedDetails() throws {
        let device = Device(name: "<Mac>", platformVersion: "macOS", tokenHash: "hash")
        device.id = UUID()
        let json = #"{"time":"2020-01-01T00:00:00Z","trigger":"<timer>","outcome":"repaired","details":["<changed>"]}"#
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        let event = try decoder.decode(FleetEvent.self, from: Data(json.utf8))
        XCTAssertNil(event.id) // Old daemons remain decodable.
        let stored = StoredRepair(eventTime: event.time, receivedAt: Date(timeIntervalSince1970: 1_600_000_000),
                                  outcome: "repaired", event: event, imported: true)
        let omitted = StoredRepair(eventTime: event.time, receivedAt: stored.receivedAt, outcome: "error", event: nil, imported: false)
        let html = Pages.repairHistory(device, entries: [stored, omitted], total: 51,
                                       pageNumber: 1, pageCount: 2, csrf: "csrf").body.string ?? ""
        XCTAssertTrue(html.contains("&lt;Mac&gt;")); XCTAssertFalse(html.contains("<Mac>"))
        XCTAssertTrue(html.contains("&lt;timer&gt;")); XCTAssertTrue(html.contains("&lt;changed&gt;"))
        XCTAssertTrue(html.contains("Imported at upgrade"))
        XCTAssertTrue(html.contains("Details were unavailable or exceeded the storage limit"))
        XCTAssertTrue(html.contains("Page 1 of 2")); XCTAssertTrue(html.contains("?page=2"))
    }
}
