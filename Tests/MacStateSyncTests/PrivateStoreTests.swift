import XCTest
import Foundation
import Darwin
@testable import macstatesync

final class PrivateStoreTests: XCTestCase {
    private func chmodACL(_ path: URL, arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/chmod")
        process.arguments = arguments + [path.path]
        let errors = Pipe(); process.standardError = errors
        try process.run(); process.waitUntilExit()
        let message = String(data: errors.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertEqual(process.terminationStatus, 0, message)
    }

    func testRejectsACLOnDirectoryBeforeAndAfterOpening() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try PrivateStore(path: root.path)
        try store.write("credential.json", data: Data("secret".utf8))
        try chmodACL(root, arguments: ["+a", "everyone allow list"])
        XCTAssertThrowsError(try PrivateStore(path: root.path))
        XCTAssertThrowsError(try store.read("credential.json"))
        XCTAssertThrowsError(try store.write("pending.json", data: Data("report".utf8)))
        XCTAssertThrowsError(try store.remove("credential.json"))
        try chmodACL(root, arguments: ["-N"])
        XCTAssertEqual(try store.read("credential.json"), Data("secret".utf8))
        XCTAssertNil(try store.read("pending.json"))
    }

    func testRejectsACLOnCredentialAndLock() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try PrivateStore(path: root.path)
        try store.write("credential.json", data: Data("secret".utf8))
        let credential = root.appendingPathComponent("credential.json")
        try chmodACL(credential, arguments: ["+a", "everyone allow read"])
        XCTAssertThrowsError(try store.read("credential.json"))
        try chmodACL(credential, arguments: ["-N"])
        XCTAssertEqual(try store.read("credential.json"), Data("secret".utf8))
        let lock = root.appendingPathComponent(".lock")
        try chmodACL(lock, arguments: ["+a", "everyone allow read"])
        XCTAssertThrowsError(try PrivateStore(path: root.path))
    }

    func testReadRejectsHardLinksAndSymlinksWhileAtomicWriteLeavesTargetsUntouched() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try PrivateStore(path: root.path)
        let credential = root.appendingPathComponent("credential.json")
        let hardLink = root.appendingPathComponent("hard-link.json")
        try store.write("credential.json", data: Data("original".utf8))
        try FileManager.default.linkItem(at: credential, to: hardLink)

        XCTAssertThrowsError(try store.read("credential.json"), "A file with multiple links must not be trusted")
        try store.write("credential.json", data: Data("replacement".utf8))
        XCTAssertEqual(try store.read("credential.json"), Data("replacement".utf8))
        XCTAssertEqual(try Data(contentsOf: hardLink), Data("original".utf8),
                       "Rename replacement must not write through the old hard link")

        let victim = root.appendingPathComponent("victim.json")
        try Data("victim".utf8).write(to: victim)
        try FileManager.default.removeItem(at: credential)
        try FileManager.default.createSymbolicLink(at: credential, withDestinationURL: victim)
        XCTAssertThrowsError(try store.read("credential.json"), "A symlink must not be followed")
        try store.write("credential.json", data: Data("safe replacement".utf8))
        XCTAssertEqual(try store.read("credential.json"), Data("safe replacement".utf8))
        XCTAssertEqual(try Data(contentsOf: victim), Data("victim".utf8),
                       "Rename replacement must not write through the symlink")
    }

    func testStoreRefusesSymlinkedOrHardLinkedLockFile() throws {
        for useHardLink in [false, true] {
            let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
            defer { try? FileManager.default.removeItem(at: root) }
            let target = root.appendingPathComponent("lock-target")
            try Data("lock".utf8).write(to: target)
            let lock = root.appendingPathComponent(".lock")
            if useHardLink {
                try FileManager.default.linkItem(at: target, to: lock)
            } else {
                try FileManager.default.createSymbolicLink(at: lock, withDestinationURL: target)
            }
            XCTAssertThrowsError(try PrivateStore(path: root.path),
                                 useHardLink ? "A hard-linked lock must be refused" : "A symlinked lock must be refused")
        }
    }
}
