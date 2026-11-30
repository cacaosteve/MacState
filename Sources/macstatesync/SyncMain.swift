import Foundation
import Darwin
import MacStateProtocol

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
struct Credential: Codable {
    var serverURL: String
    var deviceID: UUID
    var deviceToken: String
    var cliPath: String
    var configPath: String?
}
struct LocalTransport: Codable { var cliPath: String; var configPath: String? }
struct SyncStatus: Codable {
    var serverURL: String
    var deviceID: UUID
    var message: String
    var lastCheckIn: Date?
    var pending: Bool
}
// The server cannot redirect credentials to another host. HTTP is allowed only
// for explicit loopback development addresses; other origins require HTTPS.
final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
func origin(_ text: String) throws -> URL {
    guard let url = URL(string: text), let host = url.host,
          url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
          url.path.isEmpty || url.path == "/",
          url.scheme == "https" || (url.scheme == "http" && ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host))
    else { throw SyncError("Use an HTTPS server URL, or HTTP on localhost for development") }
    return url
}
func call<T: Decodable>(_ server: String, path: String, body: Data, token: String? = nil) async throws -> T {
    let base = try origin(server)
    var request = URLRequest(url: base.appendingPathComponent(path))
    request.httpMethod = "POST"; request.timeoutInterval = 15
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    if let token { request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization") }
    request.httpBody = body
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = 15; configuration.timeoutIntervalForResource = 20
    let session = URLSession(configuration: configuration, delegate: NoRedirect(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    let (data, response) = try await session.data(for: request)
    guard let response = response as? HTTPURLResponse, (200..<300).contains(response.statusCode) else {
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        throw SyncError(status == 401 ? "Credential rejected or revoked; enroll again" : "Server request failed (HTTP \(status))")
    }
    guard data.count <= 512_000 else { throw SyncError("Server response is too large") }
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
func snapshot(_ credential: Credential) throws -> FleetReport {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: credential.cliPath)
    process.arguments = (credential.configPath.map { ["--lab-config", $0] } ?? []) + ["status"]
    let output = Pipe(); process.standardOutput = output; process.standardError = FileHandle.nullDevice
    try process.run()
    let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
    DispatchQueue.global().asyncAfter(deadline: .now() + 20, execute: timeout)
    defer { timeout.cancel() }
    let bytes = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard !bytes.isEmpty else { throw SyncError("Local policy service is unavailable") }
    return try decode(FleetReport.self, bytes)
}
func checkIn(_ store: PrivateStore) async throws -> Int {
    guard let data = try store.read("credential.json") else { throw SyncError("This agent has not been enrolled") }
    let credential = try decode(Credential.self, data)
    let pending: Data
    if let saved = try store.read("pending.json") { pending = saved }
    else {
        let report: FleetReport
        do { report = try snapshot(credential) }
        catch { report = FleetReport(error: "Local policy service is unavailable") }
        pending = try encode(DeviceCheckIn(report: report))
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
        message: "Connected", lastCheckIn: Date(), pending: false)))
    return ack.checkInSeconds
}
@main struct SyncMain {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args.count == 3, ["enroll", "run", "once", "forget", "rebind", "pause"].contains(args[0]), args[1] == "--directory" else {
            FileHandle.standardError.write(Data("usage: macstatesync enroll|run|once|forget|rebind|pause --directory PATH\n".utf8)); exit(1)
        }
        do {
            let store = try PrivateStore(path: args[2])
            guard flock(store.lock, LOCK_EX | LOCK_NB) == 0 else { throw SyncError("Sync is already running; pause it before enrolling again") }
            if args[0] == "forget" {
                for name in ["credential.json", "pending.json", "status.json"] { try store.remove(name) }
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
            if args[0] == "rebind" {
                let input = try decode(LocalTransport.self, FileHandle.standardInput.readData(ofLength: 16_385))
                guard input.cliPath.hasPrefix("/"), input.configPath == nil || input.configPath!.hasPrefix("/") else {
                    throw SyncError("Local helper paths must be absolute")
                }
                guard let data = try store.read("credential.json") else { throw SyncError("Not enrolled") }
                var credential = try decode(Credential.self, data)
                credential.cliPath = input.cliPath; credential.configPath = input.configPath
                try store.write("credential.json", data: encode(credential))
                return
            }
            if args[0] == "enroll" {
                let bytes = FileHandle.standardInput.readData(ofLength: 16_385)
                guard bytes.count <= 16_384 else { throw SyncError("Enrollment input is too large") }
                let input = try decode(LocalEnrollment.self, bytes)
                _ = try origin(input.serverURL)
                guard input.cliPath.hasPrefix("/"), input.configPath == nil || input.configPath!.hasPrefix("/") else {
                    throw SyncError("Local helper paths must be absolute")
                }
                let enrollment = EnrollmentRequest(token: input.token.trimmingCharacters(in: .whitespacesAndNewlines),
                    name: input.name, platformVersion: ProcessInfo.processInfo.operatingSystemVersionString)
                let response: EnrollmentResponse = try await call(input.serverURL, path: "api/v1/enroll", body: encode(enrollment))
                guard response.policy == .baseline, response.deviceToken.count == 64 else { throw SyncError("Unsupported enrollment response") }
                let credential = Credential(serverURL: input.serverURL, deviceID: response.deviceID,
                    deviceToken: response.deviceToken, cliPath: input.cliPath, configPath: input.configPath)
                try store.write("credential.json", data: encode(credential))
                try store.remove("pending.json")
                let status = SyncStatus(serverURL: input.serverURL, deviceID: response.deviceID,
                    message: "Enrolled; waiting for first check-in", lastCheckIn: nil, pending: false)
                try store.write("status.json", data: encode(status))
                FileHandle.standardOutput.write(try encode(status)); return
            }
            let loop = SyncLoop(checkIn: { try await checkIn(store) }, onFailure: { error in
                if let data = try? store.read("credential.json"), let credential = try? decode(Credential.self, data) {
                    let prior = (try? store.read("status.json")).flatMap { try? decode(SyncStatus.self, $0) }
                    try? store.write("status.json", data: encode(SyncStatus(serverURL: credential.serverURL,
                        deviceID: credential.deviceID, message: String(describing: error),
                        lastCheckIn: prior?.lastCheckIn, pending: (try? store.read("pending.json")) != nil)))
                }
            })
            try await loop.run(once: args[0] == "once")
        } catch {
            FileHandle.standardError.write(Data("macstatesync: \(error)\n".utf8)); exit(1)
        }
    }
}
