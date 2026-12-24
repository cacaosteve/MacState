import Foundation
import Security

// The signed sync helper is the only process that reads the device credential.
// Its launchd invocations use the same bundle identifier, so they share this
// per-user Keychain item without placing the bearer token in the app's state files.
struct KeychainCredentialStore {
    private static let service = "dev.macstate.fleet-sync.credential.v1"
    static let accessibility = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    private let account: String

    init(account: String) { self.account = account }

    func read() throws -> String? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data,
              let token = String(data: data, encoding: .utf8), !token.isEmpty else {
            throw SyncError("Could not read the device credential from the login Keychain")
        }
        return token
    }

    func write(_ token: String) throws {
        guard !token.isEmpty, let data = token.data(using: .utf8) else {
            throw SyncError("Device credential is invalid")
        }
        let attributes = Self.itemAttributes(data: data)
        let status = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var item = baseQuery
            attributes.forEach { item[$0.key] = $0.value }
            let addStatus = SecItemAdd(item as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw SyncError("Could not save the device credential to the login Keychain")
            }
        } else if status != errSecSuccess {
            throw SyncError("Could not update the device credential in the login Keychain")
        }
    }

    func remove() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SyncError("Could not remove the device credential from the login Keychain")
        }
    }

    private var baseQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: Self.service,
         kSecAttrAccount as String: account]
    }

    static func itemAttributes(data: Data) -> [String: Any] {
        [kSecValueData as String: data,
         // The sync helper must keep reporting while the screen is locked or
         // the user session is logged out. This remains local to this Mac.
         kSecAttrAccessible as String: accessibility]
    }
}
