import Foundation
import MacStateCore
import OSLog

public final class Service: NSObject, NSXPCListenerDelegate, MacStateXPC {
    private let configuration: Configuration
    private let queue = DispatchQueue(label: "dev.macstate.reconciliation")
    private let reconciler: Reconciler
    private var timer: DispatchSourceTimer?
    private let logger = Logger(subsystem: "dev.macstate", category: "reconciliation")

    public init(configuration: Configuration) throws {
        try configuration.validate()
        self.configuration = configuration
        self.reconciler = Reconciler(store: try FileStore(path: configuration.stateDirectory))
    }
    public func start() {
        queue.async { self.run(trigger: "startup") }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(configuration.intervalSeconds),
                       repeating: .seconds(configuration.intervalSeconds), leeway: .seconds(1))
        timer.setEventHandler { [weak self] in self?.run(trigger: "timer") }
        self.timer = timer
        timer.resume()
    }
    private func run(trigger: String) {
        log(reconciler.reconcile(trigger: trigger))
    }
    private func log(_ report: Report) {
        if let error = report.error { logger.error("Reconciliation failed: \(error, privacy: .public)") }
        else if report.repaired { logger.notice("Policy drift repaired") }
    }
    public func listener(_ listener: NSXPCListener,
                         shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard Access.allows(uid: connection.effectiveUserIdentifier,
                            configuredUID: configuration.allowedUID) else {
            logger.notice("Rejected XPC caller with UID \(connection.effectiveUserIdentifier)")
            return false
        }
        // The OS validates the actual message peer. Do not derive identity from
        // a supplied PID, executable path, bundle ID, or a claimed UID.
        connection.setCodeSigningRequirement(configuration.clientRequirement)
        connection.exportedInterface = NSXPCInterface(with: MacStateXPC.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }
    public func status(_ version: Int, withReply reply: @escaping (Data) -> Void) {
        queue.async { reply(self.reconciler.status(version: version).encoded()) }
    }
    public func reconcile(_ version: Int, withReply reply: @escaping (Data) -> Void) {
        queue.async {
            let result = self.reconciler.reconcile(version: version, trigger: "manual")
            self.log(result)
            reply(result.encoded())
        }
    }
}
