import Foundation
import Darwin
import MacStateCore

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("macstate: \(message)\n".utf8)); exit(1)
}
var args = Array(CommandLine.arguments.dropFirst())
var configPath = Contract.configPath
var lab = false
var summary = false
if args.first == "--lab-config" {
    guard args.count >= 3 else { fail("usage: macstate [--lab-config PATH] [--summary] status|reconcile") }
    lab = true; configPath = args[1]; args.removeFirst(2)
}
if args.contains("--summary") {
    summary = true
    args.removeAll { $0 == "--summary" }
}
guard args.count == 1, ["status", "reconcile"].contains(args[0]), !summary || args[0] == "status" else {
    fail("usage: macstate [--lab-config PATH] [--summary] status|reconcile (summary is for status)")
}
do {
    let config = try JSONDecoder().decode(Configuration.self,
                                         from: Data(contentsOf: URL(fileURLWithPath: configPath)))
    try config.validate()
    let connection = NSXPCConnection(machServiceName: config.serviceName,
                                     options: lab ? [] : .privileged)
    connection.remoteObjectInterface = NSXPCInterface(with: MacStateXPC.self)
    connection.setCodeSigningRequirement(config.serverRequirement)
    connection.resume()
    defer { connection.invalidate() }
    let semaphore = DispatchSemaphore(value: 0)
    // Replies and errors can race. Protect the one-shot result.
    let lock = NSLock()
    var result: Result<Data, Error>?
    func finish(_ value: Result<Data, Error>) {
        lock.lock(); defer { lock.unlock() }
        guard result == nil else { return }
        result = value; semaphore.signal()
    }
    let proxy = connection.remoteObjectProxyWithErrorHandler { finish(.failure($0)) }
    guard let remote = proxy as? MacStateXPC else { fail("XPC proxy unavailable") }
    let reply: (Data) -> Void = { finish(.success($0)) }
    if args[0] == "status" { remote.status(Contract.version, withReply: reply) }
    else { remote.reconcile(Contract.version, withReply: reply) }
    guard semaphore.wait(timeout: .now() + 10) == .success else { fail("XPC timed out after 10 seconds") }
    lock.lock(); let completed = result!; lock.unlock()
    let data = try completed.get()
    let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
    let report = try decoder.decode(Report.self, from: data)
    if summary {
        FileHandle.standardOutput.write(Data((StatusSummary.render(report) + "\n").utf8))
    } else {
        FileHandle.standardOutput.write(data + Data([10]))
    }
    if report.error != nil { exit(1) }
    if report.observation?.compliant != true { exit(2) }
} catch { fail(String(describing: error)) }
