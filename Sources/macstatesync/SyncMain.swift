import Foundation
import Darwin
import Security
import OSLog
import MacStateProtocol

private let scheduledLog = Logger(subsystem: "dev.macstate.fleet-sync", category: "reporting")

struct SyncError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}
struct LocalEnrollment: Codable {
    var serverURL: String
    var token: String
    var name: String
    var cliPath: String
    var configPath: String?
}
struct PendingEnrollment: Codable {
    var serverURL: String
    var cliPath: String
    var configPath: String?
    var request: EnrollmentRequest
}
struct Credential: Codable {
    var serverURL: String
    var deviceID: UUID
    var deviceToken: String
    var cliPath: String
    var configPath: String?
}
private struct StoredCredential: Codable {
    var serverURL: String
    var deviceID: UUID
    var deviceToken: String?
    var cliPath: String
    var configPath: String?

    init(_ credential: Credential, includeToken: Bool) {
        serverURL = credential.serverURL
        deviceID = credential.deviceID
        deviceToken = includeToken ? credential.deviceToken : nil
        cliPath = credential.cliPath
        configPath = credential.configPath
    }
}
struct LocalTransport: Codable { var cliPath: String; var configPath: String? }
struct SyncStatus: Codable {
    var serverURL: String
    var deviceID: UUID
    var message: String
    var lastCheckIn: Date?
    var pending: Bool
    var checkInSeconds: Int? = nil
    var consecutiveFailures: Int? = nil
    var retryAfter: Date? = nil
}
// Credentials must not follow redirects; remote origins require HTTPS.
func origin(_ text: String) throws -> URL {
    guard let url = URL(string: text), let host = url.host,
          url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
          url.path.isEmpty || url.path == "/",
          url.scheme == "https" || (url.scheme == "http" && ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host))
    else { throw SyncError("Use an HTTPS server URL, or HTTP on localhost for development") }
    return url
}
func call<T: Decodable>(_ server: String, path: String, body: Data = Data(), token: String? = nil,
                        method: String = "POST") async throws -> T {
    let base = try origin(server)
    var request = URLRequest(url: base.appendingPathComponent(path))
    request.httpMethod = method; request.timeoutInterval = 15
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    if let token { request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization") }
    if method != "GET" { request.httpBody = body }
    let data = try await BoundedResponse().load(request)
    return try decode(T.self, data)
}
func encode<T: Encodable>(_ value: T) throws -> Data {
    let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
    encoder.outputFormatting = [.sortedKeys]
    return try encoder.encode(value)
}
func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
    let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
    return try decoder.decode(type, from: data)
}
func makeDeviceToken() throws -> String {
    var bytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
        throw SyncError("Could not generate a device credential")
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
}
func loadCredential(_ store: PrivateStore) throws -> Credential {
    guard let bytes = try store.read("credential.json") else { throw SyncError("This agent has not been enrolled") }
    let saved = try decode(StoredCredential.self, bytes)
    let keychain = KeychainCredentialStore(account: store.keychainAccount)
    let token: String
    if let legacyToken = saved.deviceToken {
        // Migrate the previous owner-only file format. Keep the old file intact
        // unless Keychain storage succeeds; then atomically replace it with metadata.
        try keychain.write(legacyToken)
        let metadata = Credential(serverURL: saved.serverURL, deviceID: saved.deviceID,
                                  deviceToken: legacyToken, cliPath: saved.cliPath,
                                  configPath: saved.configPath)
        try store.write("credential.json", data: encode(StoredCredential(metadata, includeToken: false)))
        token = legacyToken
    } else {
        guard let storedToken = try keychain.read() else {
            throw SyncError("Saved device credential is missing from the login Keychain")
        }
        token = storedToken
    }
    return Credential(serverURL: saved.serverURL, deviceID: saved.deviceID, deviceToken: token,
                      cliPath: saved.cliPath, configPath: saved.configPath)
}

func saveCredential(_ credential: Credential, to store: PrivateStore) throws {
    try KeychainCredentialStore(account: store.keychainAccount).write(credential.deviceToken)
    try store.write("credential.json", data: encode(StoredCredential(credential, includeToken: false)))
}

func resumeEnrollment(_ store: PrivateStore) async throws -> SyncStatus {
    guard let saved = try store.read("enrollment.json") else { throw SyncError("No enrollment is waiting to be resumed") }
    let pending = try decode(PendingEnrollment.self, saved)
    _ = try origin(pending.serverURL)
    guard let token = pending.request.deviceToken, token.utf8.count == 64,
          token.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
          pending.cliPath.hasPrefix("/"), pending.configPath == nil || pending.configPath!.hasPrefix("/") else {
        throw SyncError("Saved enrollment is invalid")
    }
    let credential: Credential
    if try store.read("credential.json") != nil {
        credential = try loadCredential(store)
        guard credential.serverURL == pending.serverURL, credential.deviceToken == token,
              credential.cliPath == pending.cliPath, credential.configPath == pending.configPath else {
            throw SyncError("Saved enrollment conflicts with the existing credential")
        }
    } else {
        guard try store.read("status.json") == nil, try store.read("pending.json") == nil else {
            throw SyncError("Existing fleet state found; disconnect before enrolling again")
        }
        // Do not send a one-time token to an older server that cannot replay
        // a committed response. The saved request remains available to retry.
        let capabilities: ServerCapabilities = try await call(pending.serverURL, path: "api/v1/capabilities", method: "GET")
        guard capabilities.retryableEnrollment else { throw SyncError("Server must support retryable enrollment") }
        let response: EnrollmentResponse = try await call(pending.serverURL, path: "api/v1/enroll", body: encode(pending.request))
        guard response.policy == .baseline, response.deviceToken == token else { throw SyncError("Unsupported enrollment response") }
        credential = Credential(serverURL: pending.serverURL, deviceID: response.deviceID,
            deviceToken: token, cliPath: pending.cliPath, configPath: pending.configPath)
        try saveCredential(credential, to: store)
    }
    let status: SyncStatus
    if let existing = try store.read("status.json") {
        status = try decode(SyncStatus.self, existing)
        guard status.serverURL == credential.serverURL, status.deviceID == credential.deviceID else {
            throw SyncError("Saved enrollment conflicts with the existing status")
        }
    } else {
        status = SyncStatus(serverURL: credential.serverURL, deviceID: credential.deviceID,
                            message: "Enrolled; waiting for first check-in", lastCheckIn: nil,
                            pending: try store.read("pending.json") != nil)
        try store.write("status.json", data: encode(status))
    }
    try store.remove("enrollment.json")
    return status
}
func snapshot(_ credential: Credential) throws -> FleetReport {
    let arguments = (credential.configPath.map { ["--lab-config", $0] } ?? []) + ["status"]
    // A valid report of drift exits 2. All other helper failures, oversized
    // output, and timeouts become an explicit unavailable observation.
    guard let bytes = LocalCommand.runData(credential.cliPath, arguments: arguments, timeout: 20,
                                           maxOutput: 512_000, acceptedExitCodes: [0, 2]),
          !bytes.isEmpty else { throw SyncError("Local policy service is unavailable") }
    return try decode(FleetReport.self, bytes)
}
func checkIn(_ store: PrivateStore) async throws -> Int {
    let credential = try loadCredential(store)
    let pending: Data
    if let saved = try store.read("pending.json") { pending = saved }
    else {
        let batch = await SnapshotBuilder.build(snapshot: { try snapshot(credential) },
                                                posture: { await MacPostureCollector.collect() })
        pending = try encode(batch)
        try store.write("pending.json", data: pending)
    }
    let batch = try decode(DeviceCheckIn.self, pending)
    let ack: CheckInResponse = try await call(credential.serverURL, path: "api/v1/check-ins", body: pending,
                                             token: credential.deviceToken)
    guard ack.batchID == batch.batchID, ack.policy == .baseline, (5...300).contains(ack.checkInSeconds) else {
        throw SyncError("Server returned an unsupported policy or acknowledgment")
    }
    try store.remove("pending.json")
    try store.write("status.json", data: encode(SyncStatus(serverURL: credential.serverURL, deviceID: credential.deviceID,
        message: "Connected", lastCheckIn: Date(), pending: false, checkInSeconds: ack.checkInSeconds)))
    return ack.checkInSeconds
}
@main struct SyncMain {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        let supported = ["enroll", "resume-enrollment", "run", "once", "scheduled", "forget", "rebind", "pause"]
        guard (args.count == 3 || (args.count == 5 && args[0] == "scheduled" && args[3] == "--expected-uid")),
              supported.contains(args[0]), args[1] == "--directory" else {
            FileHandle.standardError.write(Data("usage: macstatesync enroll|resume-enrollment|run|once|scheduled|forget|rebind|pause --directory PATH [--expected-uid UID for scheduled]\n".utf8)); exit(1)
        }
        if args.count == 5 {
            guard let expected = UInt32(args[4]), expected != 0, expected == getuid(), geteuid() == getuid() else {
                FileHandle.standardError.write(Data("macstatesync: System reporting account does not match the configured operator\n".utf8)); exit(1)
            }
        }
        do {
            let store = try PrivateStore(path: args[2])
            guard flock(store.lock, LOCK_EX | LOCK_NB) == 0 else { throw SyncError("Sync is busy; try again shortly") }
            if args[0] == "forget" {
                try KeychainCredentialStore(account: store.keychainAccount).remove()
                for name in ["credential.json", "pending.json", "status.json", "enrollment.json"] { try store.remove(name) }
                return
            }
            // One writer owns pending/status state. Never let a manual check-in
            // race a background sync process or enrollment replace its identity.
            if args[0] == "pause" {
                if let data = try store.read("status.json") {
                    var status = try decode(SyncStatus.self, data)
                    status.message = "Sync paused"
                    try store.write("status.json", data: encode(status))
                }
                return
            }
            if ["run", "once", "rebind"].contains(args[0]), try store.read("enrollment.json") != nil {
                throw SyncError("Resume or discard the pending enrollment first")
            }
            if args[0] == "rebind" {
                let input = try decode(LocalTransport.self, FileHandle.standardInput.readData(ofLength: 16_385))
                guard input.cliPath.hasPrefix("/"), input.configPath == nil || input.configPath!.hasPrefix("/") else {
                    throw SyncError("Local helper paths must be absolute")
                }
                var credential = try loadCredential(store)
                credential.cliPath = input.cliPath; credential.configPath = input.configPath
                try saveCredential(credential, to: store)
                return
            }
            if args[0] == "enroll" {
                // Never consume a new token or discard a queued batch when
                // an existing or partially damaged enrollment needs review.
                for name in ["credential.json", "pending.json", "status.json", "enrollment.json"] {
                    if try store.read(name) != nil {
                        throw SyncError("Existing fleet state found; disconnect before enrolling again")
                    }
                }
                let bytes = FileHandle.standardInput.readData(ofLength: 16_385)
                guard bytes.count <= 16_384 else { throw SyncError("Enrollment input is too large") }
                let input = try decode(LocalEnrollment.self, bytes)
                _ = try origin(input.serverURL)
                guard input.cliPath.hasPrefix("/"), input.configPath == nil || input.configPath!.hasPrefix("/") else {
                    throw SyncError("Local helper paths must be absolute")
                }
                let enrollment = EnrollmentRequest(token: input.token.trimmingCharacters(in: .whitespacesAndNewlines),
                    name: input.name, platformVersion: ProcessInfo.processInfo.operatingSystemVersionString,
                    deviceToken: try makeDeviceToken())
                let pending = PendingEnrollment(serverURL: input.serverURL, cliPath: input.cliPath,
                                                configPath: input.configPath, request: enrollment)
                try store.write("enrollment.json", data: encode(pending))
                let status = try await resumeEnrollment(store)
                FileHandle.standardOutput.write(try encode(status)); return
            }
            if args[0] == "resume-enrollment" {
                let status = try await resumeEnrollment(store)
                FileHandle.standardOutput.write(try encode(status)); return
            }
            if args[0] == "scheduled" {
                // A pending enrollment is completed by the app; do not race it.
                if try store.read("enrollment.json") != nil || store.read("credential.json") == nil { return }
                let pending = try store.read("pending.json") != nil
                let status = try store.read("status.json").map { try decode(SyncStatus.self, $0) }
                if !ScheduledCheckIn.isDue(now: Date(), lastCheckIn: status?.lastCheckIn,
                                           interval: status?.checkInSeconds, pending: pending,
                                           retryAfter: status?.retryAfter) { return }
            }
            let loop = SyncLoop(checkIn: { try await checkIn(store) }, onFailure: { error in
                do {
                    let credential = try loadCredential(store)
                    let prior = try store.read("status.json").map { try decode(SyncStatus.self, $0) }
                    let failures = args[0] == "scheduled" ? min(max(prior?.consecutiveFailures ?? 0, 0), 7) + 1 : nil
                    let retryAfter = failures.map { Date().addingTimeInterval(Double(1 << $0)) }
                    try store.write("status.json", data: encode(SyncStatus(serverURL: credential.serverURL,
                        deviceID: credential.deviceID, message: String(describing: error),
                        lastCheckIn: prior?.lastCheckIn, pending: try store.read("pending.json") != nil,
                        checkInSeconds: prior?.checkInSeconds, consecutiveFailures: failures, retryAfter: retryAfter)))
                } catch {
                    if args[0] == "scheduled" {
                        scheduledLog.error("Could not record scheduled reporting failure; inspect the private sync state and permissions.")
                    }
                }
            })
            try await loop.run(once: args[0] == "once" || args[0] == "scheduled")
        } catch {
            if args[0] == "scheduled" {
                scheduledLog.error("Scheduled reporting failed; check the private sync state and connection.")
            }
            FileHandle.standardError.write(Data("macstatesync: \(error)\n".utf8)); exit(1)
        }
    }
}
