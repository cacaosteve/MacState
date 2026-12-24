import Darwin
import Foundation

final class ActivityService: NSObject, NSXPCListenerDelegate, ActivityXPC {
    private let identity: MonitorIdentity
    private let monitor = EndpointMonitor()

    init(identity: MonitorIdentity) { self.identity = identity }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard MonitorIdentity.allows(uid: connection.effectiveUserIdentifier,
                                     operatorUID: MonitorIdentity.installedOperator()) else { return false }
        connection.setCodeSigningRequirement(identity.hostRequirement)
        connection.exportedInterface = NSXPCInterface(with: ActivityXPC.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func snapshot(retry: Bool, withReply reply: @escaping (Data) -> Void) {
        guard let peer = NSXPCConnection.current(),
              MonitorIdentity.allows(uid: peer.effectiveUserIdentifier,
                                     operatorUID: MonitorIdentity.installedOperator()) else {
            reply(Data())
            return
        }
        reply((try? JSONEncoder().encode(monitor.snapshot(retry: retry))) ?? Data())
    }
}

guard let identity = MonitorIdentity(),
      Bundle.main.bundleIdentifier == MonitorIdentity.extensionID,
      Bundle.main.object(forInfoDictionaryKey: "NSEndpointSecurityMachServiceName") as? String == identity.serviceName
else { exit(EX_CONFIG) }

let service = ActivityService(identity: identity)
let listener = NSXPCListener(machServiceName: identity.serviceName)
listener.delegate = service
listener.resume()
withExtendedLifetime((service, listener)) { dispatchMain() }
