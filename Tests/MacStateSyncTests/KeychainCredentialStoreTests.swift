import Foundation
import Security
import XCTest
@testable import macstatesync

final class KeychainCredentialStoreTests: XCTestCase {
    func testKeychainCredentialRoundTripsAndCanBeRemoved() throws {
        let store = KeychainCredentialStore(account: "/MacStateTests/\(UUID().uuidString)")
        defer { try? store.remove() }

        XCTAssertNil(try store.read())
        try store.write("first-token")
        XCTAssertEqual(try store.read(), "first-token")
        try store.write("replacement-token")
        XCTAssertEqual(try store.read(), "replacement-token")
        try store.remove()
        XCTAssertNil(try store.read())
    }

    func testCredentialItemsAreScopedToTheirStateDirectory() throws {
        let first = KeychainCredentialStore(account: "/MacStateTests/first-\(UUID().uuidString)")
        let second = KeychainCredentialStore(account: "/MacStateTests/second-\(UUID().uuidString)")
        defer { try? first.remove(); try? second.remove() }

        try first.write("first-device-token")
        try second.write("second-device-token")
        XCTAssertEqual(try first.read(), "first-device-token")
        XCTAssertEqual(try second.read(), "second-device-token")
    }

    func testNewKeychainItemsUseAfterFirstUnlockDeviceOnlyAccessibility() {
        let attributes = KeychainCredentialStore.itemAttributes(data: Data("token".utf8))
        XCTAssertEqual(attributes[kSecAttrAccessible as String] as? String,
                       KeychainCredentialStore.accessibility as String)
        XCTAssertNotNil(attributes[kSecValueData as String])
    }

    func testLegacyFileCredentialMigratesTokenIntoKeychain() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let files = try PrivateStore(path: root.path)
        defer { try? KeychainCredentialStore(account: files.keychainAccount).remove() }
        let old = Credential(serverURL: "https://fleet.example.test", deviceID: UUID(),
                             deviceToken: "legacy-device-token", cliPath: "/tmp/macstate", configPath: nil)
        try files.write("credential.json", data: encode(old))

        let migrated = try loadCredential(files)
        XCTAssertEqual(migrated.deviceToken, old.deviceToken)
        XCTAssertEqual(migrated.deviceID, old.deviceID)
        XCTAssertEqual(try KeychainCredentialStore(account: files.keychainAccount).read(), old.deviceToken)
        let saved = try XCTUnwrap(files.read("credential.json"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: saved) as? [String: Any])
        XCTAssertNil(json["deviceToken"], "The at-rest credential metadata must not retain the bearer token")
        XCTAssertEqual(json["deviceID"] as? String, old.deviceID.uuidString)
    }
}
