import Foundation
import MacStateCore
import OSLog

struct OperationTiming {
    let queueMilliseconds: UInt64
    let workMilliseconds: UInt64
    init(queueNanoseconds: UInt64, workNanoseconds: UInt64) {
        queueMilliseconds = queueNanoseconds / 1_000_000
        workMilliseconds = workNanoseconds / 1_000_000
    }
    var isSlow: Bool { queueMilliseconds >= 2_000 || workMilliseconds >= 2_000 }
}

public final class Service: NSObject, NSXPCListenerDelegate, MacStateXPC {
    private static let maximumOutstandingRequests = 64
    private static let maximumAcceptedConnections = 128
    private let configuration: Configuration
    private let queue = DispatchQueue(label: "dev.macstate.reconciliation")
    private let requestAdmission: AdmissionGate
    private let connectionAdmission: AdmissionGate
    private let reconciler: Reconciler
    private var timer: DispatchSourceTimer?
    private let logger = Logger(subsystem: "dev.macstate", category: "reconciliation")

    public init(configuration: Configuration) throws {
        try configuration.validate()
        self.configuration = configuration
        self.requestAdmission = AdmissionGate(capacity: Self.maximumOutstandingRequests)
        self.connectionAdmission = AdmissionGate(capacity: Self.maximumAcceptedConnections)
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
        let started = DispatchTime.now().uptimeNanoseconds
        log(reconciler.reconcile(trigger: trigger))
        logSlow(operation: trigger, queueNanoseconds: 0,
                workNanoseconds: DispatchTime.now().uptimeNanoseconds - started)
    }
    private func log(_ report: Report) {
        if let error = report.error { logger.error("Reconciliation failed: \(error, privacy: .public)") }
        else if report.repaired { logger.notice("Policy drift repaired") }
    }
    // Only slow operations are logged, and no paths, file contents, or caller
    // data are included. Queue and work times distinguish a backed-up serial
    // queue from a slow inspection/repair once the operation has completed.
    private func logSlow(operation: String, queueNanoseconds: UInt64, workNanoseconds: UInt64) {
        let timing = OperationTiming(queueNanoseconds: queueNanoseconds, workNanoseconds: workNanoseconds)
        guard timing.isSlow else { return }
        let queueMS = timing.queueMilliseconds, workMS = timing.workMilliseconds
        logger.notice("Slow \(operation, privacy: .public): queue=\(queueMS, privacy: .public)ms work=\(workMS, privacy: .public)ms")
    }
    public func listener(_ listener: NSXPCListener,
                         shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard Access.allows(uid: connection.effectiveUserIdentifier,
                            configuredUID: configuration.allowedUID) else {
            logger.notice("Rejected XPC caller with UID \(connection.effectiveUserIdentifier)")
            return false
        }
        guard connectionAdmission.acquire() else {
            logger.debug("Rejected XPC transport: accepted connection limit reached")
            return false
        }
        connection.invalidationHandler = { [connectionAdmission] in connectionAdmission.release() }
        // The OS validates the actual message peer. Do not derive identity from
        // a supplied PID, executable path, bundle ID, or a claimed UID.
        connection.setCodeSigningRequirement(configuration.clientRequirement)
        connection.exportedInterface = NSXPCInterface(with: MacStateXPC.self)
        connection.exportedObject = self
        logger.debug("Accepted XPC transport for UID \(connection.effectiveUserIdentifier, privacy: .public); message peer signature validation is enabled")
        connection.resume()
        return true
    }
    public func status(_ version: Int, withReply reply: @escaping (Data) -> Void) {
        logger.debug("Received XPC status request")
        enqueue(operation: "status", reply: reply) { self.reconciler.status(version: version) }
    }
    public func reconcile(_ version: Int, withReply reply: @escaping (Data) -> Void) {
        logger.debug("Received XPC reconcile request")
        enqueue(operation: "reconcile", reply: reply) {
            let result = self.reconciler.reconcile(version: version, trigger: "manual")
            self.log(result)
            return result
        }
    }

    private func enqueue(operation: String, reply: @escaping (Data) -> Void,
                         work: @escaping () -> Report) {
        guard requestAdmission.acquire() else {
            logger.debug("Rejected XPC \(operation, privacy: .public): outstanding request limit reached")
            reply(Report(error: "Service is busy; retry shortly.").encoded())
            return
        }
        let queued = DispatchTime.now().uptimeNanoseconds
        queue.async {
            defer { self.requestAdmission.release() }
            let started = DispatchTime.now().uptimeNanoseconds
            let report = work()
            let data = report.encoded()
            self.logSlow(operation: operation, queueNanoseconds: started - queued,
                         workNanoseconds: DispatchTime.now().uptimeNanoseconds - started)
            reply(data)
        }
    }
}
