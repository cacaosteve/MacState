import XCTest
import Foundation
import Darwin
@testable import MacStateCore

final class FleetLaunchAgentStoreTests: XCTestCase {
    func testInstallReplaceAndRemoveRegistration() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = FleetLaunchAgentStore(directory: root.appendingPathComponent("LaunchAgents"))
        let first = try store.install(label: "dev.macstate.sync.502", data: Data("first".utf8))
        XCTAssertEqual(try Data(contentsOf: first), Data("first".utf8))
        var info = stat()
        XCTAssertEqual(lstat(first.path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
        let second = try store.install(label: "dev.macstate.sync.502", data: Data("second".utf8))
        XCTAssertEqual(first, second)
        XCTAssertEqual(try Data(contentsOf: second), Data("second".utf8))
        try store.remove(label: "dev.macstate.sync.502")
        try store.remove(label: "dev.macstate.sync.502")
        XCTAssertFalse(FileManager.default.fileExists(atPath: first.path))
    }

    func testRejectsLinksAndUnsafeLabelsWithoutChangingTarget() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let store = FleetLaunchAgentStore(directory: root)
        let target = root.appendingPathComponent("target")
        try Data("safe".utf8).write(to: target)
        let registration = root.appendingPathComponent("dev.macstate.sync.plist")
        XCTAssertThrowsError(try store.install(label: "../escape", data: Data()))
        try FileManager.default.createSymbolicLink(at: registration, withDestinationURL: target)
        XCTAssertThrowsError(try store.install(label: "dev.macstate.sync", data: Data("bad".utf8)))
        XCTAssertThrowsError(try store.remove(label: "dev.macstate.sync"))
        try FileManager.default.removeItem(at: registration)
        try FileManager.default.linkItem(at: target, to: registration)
        XCTAssertThrowsError(try store.install(label: "dev.macstate.sync", data: Data("bad".utf8)))
        XCTAssertThrowsError(try store.remove(label: "dev.macstate.sync"))
        XCTAssertEqual(try Data(contentsOf: target), Data("safe".utf8))
    }

    func testRejectsWritableOrSymlinkedDirectory() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let actual = root.appendingPathComponent("actual")
        try FileManager.default.createDirectory(at: actual, withIntermediateDirectories: false)
        XCTAssertEqual(chmod(actual.path, 0o777), 0)
        XCTAssertThrowsError(try FleetLaunchAgentStore(directory: actual).install(label: "dev.macstate.sync", data: Data()))
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: actual)
        XCTAssertThrowsError(try FleetLaunchAgentStore(directory: link).install(label: "dev.macstate.sync", data: Data()))
    }
}
