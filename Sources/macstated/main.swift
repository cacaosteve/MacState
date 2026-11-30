import Foundation
import Darwin
import MacStateCore
import MacStateService

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("macstated: \(message)\n".utf8)); exit(1)
}
let args = Array(CommandLine.arguments.dropFirst())
guard args.count == 2, args[0] == "--config" else {
    fail("usage: macstated --config /absolute/config.json")
}
do {
    // Configuration is an administrator-controlled install artifact, never an XPC input.
    let configuration = try JSONDecoder().decode(Configuration.self,
                                                  from: Data(contentsOf: URL(fileURLWithPath: args[1])))
    let service = try Service(configuration: configuration)
    let listener = NSXPCListener(machServiceName: configuration.serviceName)
    listener.delegate = service
    service.start()
    listener.resume()
    withExtendedLifetime((service, listener)) { dispatchMain() }
} catch { fail(String(describing: error)) }
