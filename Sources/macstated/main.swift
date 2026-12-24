import Foundation
import Darwin
import MacStateCore
import MacStateService
import OSLog

let startupLogger = Logger(subsystem: "dev.macstate", category: "service-startup")

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("macstated: \(message)\n".utf8)); exit(1)
}
let args = Array(CommandLine.arguments.dropFirst())
guard args.count == 2, args[0] == "--config" else {
    fail("usage: macstated --config /absolute/config.json")
}
do {
    // Configuration is an administrator-controlled install artifact, never an XPC input.
    startupLogger.notice("Loading service configuration")
    let configuration = try JSONDecoder().decode(Configuration.self,
                                                  from: Data(contentsOf: URL(fileURLWithPath: args[1])))
    startupLogger.notice("Initializing policy service")
    let service = try Service(configuration: configuration)
    startupLogger.notice("Creating Mach service listener")
    let listener = NSXPCListener(machServiceName: configuration.serviceName)
    listener.delegate = service
    service.start()
    listener.resume()
    startupLogger.notice("Mach service listener resumed")
    withExtendedLifetime((service, listener)) { dispatchMain() }
} catch {
    startupLogger.error("Service startup failed: \(String(describing: error), privacy: .private)")
    fail(String(describing: error))
}
