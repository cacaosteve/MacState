import XCTest
import Foundation
import Darwin
@testable import MacStateCore

final class FleetStatusReaderTests: XCTestCase {
    private let status = Data("""
        {"serverURL":"https://example.com","deviceID":"C155E6B1-D35F-4077-82DE-1D745ACB2F80","message":"Connected","lastCheckIn":"2023-11-14T22:13:20Z","pending":false}
        """.utf8)

    func testPendingEnrollmentIsShownEvenWhenCredentialWasPartiallyWritten() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let pending = directory.appendingPathComponent("enrollment.json")
        try Data("private".utf8).write(to: pending); XCTAssertEqual(chmod(pending.path, 0o600), 0)
        guard case .enrollmentPending = FleetStatusReader.read(directory: directory) else { return XCTFail("Pending enrollment must be visible") }
        let credential = directory.appendingPathComponent("credential.json")
        try Data("credential".utf8).write(to: credential); XCTAssertEqual(chmod(credential.path, 0o600), 0)
        guard case .enrollmentPending = FleetStatusReader.read(directory: directory) else { return XCTFail("Partially saved credential must remain resumable") }
        XCTAssertEqual(chmod(pending.path, 0o644), 0)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Unsafe pending enrollment must be rejected") }
    }

    func testMissingAndDamagedStateAreNotConfused() throws {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: parent) }
        let directory = parent.appendingPathComponent("fleet")
        guard case .notEnrolled = FleetStatusReader.read(directory: directory) else { return XCTFail("Missing directory should be unenrolled") }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        guard case .notEnrolled = FleetStatusReader.read(directory: directory) else { return XCTFail("Empty directory should be unenrolled") }
        let credential = directory.appendingPathComponent("credential.json")
        try Data("credential contents are never read".utf8).write(to: credential)
        XCTAssertEqual(chmod(credential.path, 0o600), 0)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Missing status must not look unenrolled") }
        let file = directory.appendingPathComponent("status.json")
        try Data("invalid".utf8).write(to: file)
        XCTAssertEqual(chmod(file.path, 0o600), 0)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Malformed status must not look unenrolled") }
        try status.write(to: file)
        guard case .connected(let decoded) = FleetStatusReader.read(directory: directory) else { return XCTFail("Valid state should load") }
        XCTAssertEqual(decoded.message, "Connected")
        try FileManager.default.removeItem(at: credential)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Orphaned status must not look connected") }
    }

    func testRejectsUnsafePermissionsAndSymlinks() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let credential = directory.appendingPathComponent("credential.json")
        let file = directory.appendingPathComponent("status.json")
        try Data("secret".utf8).write(to: credential); XCTAssertEqual(chmod(credential.path, 0o600), 0)
        try status.write(to: file); XCTAssertEqual(chmod(file.path, 0o644), 0)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Public status must be rejected") }
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: credential)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Symlink must be rejected") }
        try FileManager.default.removeItem(at: file)
        try status.write(to: file); XCTAssertEqual(chmod(file.path, 0o600), 0)
        let acl = Process(); acl.executableURL = URL(fileURLWithPath: "/bin/chmod")
        acl.arguments = ["+a", "everyone allow read", file.path]
        try acl.run(); acl.waitUntilExit(); XCTAssertEqual(acl.terminationStatus, 0)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Status ACL must be rejected") }
        let clearACL = Process(); clearACL.executableURL = URL(fileURLWithPath: "/bin/chmod")
        clearACL.arguments = ["-N", file.path]
        try clearACL.run(); clearACL.waitUntilExit(); XCTAssertEqual(clearACL.terminationStatus, 0)
        XCTAssertEqual(chmod(directory.path, 0o755), 0)
        guard case .unavailable = FleetStatusReader.read(directory: directory) else { return XCTFail("Public directory must be rejected") }
    }
}
