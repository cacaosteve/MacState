import Foundation
import Darwin
import XCTest
@testable import MacStateCore

final class FleetSystemSyncTests: XCTestCase {
    func testRequiresTrustedMarkerForThisOperatorAndDirectory() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let state = root.appendingPathComponent("fleet")
        func read() -> FleetSystemSync.State {
            FleetSystemSync.read(base: root, stateDirectory: state, operatorUID: getuid(), trustedOwner: getuid())
        }
        XCTAssertEqual(read(), .absent)
        let file = root.appendingPathComponent("fleet-system.json")
        let marker: [String: Any] = ["version": 1, "label": FleetSystemSync.label,
                                     "operatorUID": getuid(), "stateDirectory": state.path]
        try JSONSerialization.data(withJSONObject: marker).write(to: file)
        XCTAssertEqual(chmod(file.path, 0o644), 0)
        XCTAssertEqual(read(), .configured)
        XCTAssertEqual(FleetSystemSync.read(base: root, stateDirectory: state, operatorUID: getuid(), trustedOwner: getuid() &+ 1), .unavailable)
        XCTAssertEqual(FleetSystemSync.read(base: root, stateDirectory: state, operatorUID: getuid() &+ 1, trustedOwner: getuid()), .unavailable)
        XCTAssertEqual(FleetSystemSync.read(base: root, stateDirectory: root.appendingPathComponent("other"), operatorUID: getuid(), trustedOwner: getuid()), .unavailable)
        XCTAssertEqual(chmod(file.path, 0o666), 0)
        XCTAssertEqual(read(), .unavailable)
        XCTAssertEqual(chmod(file.path, 0o644), 0)
        let other = root.appendingPathComponent("other.json")
        try FileManager.default.moveItem(at: file, to: other)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: other)
        XCTAssertEqual(read(), .unavailable)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.linkItem(at: other, to: file)
        XCTAssertEqual(read(), .unavailable)
    }
}
