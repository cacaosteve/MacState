import Foundation
import Combine
import Darwin
import SystemExtensions

// All system-extension callbacks are requested on the main queue. macOS
// activation and a successful ES subscription are separate states.
@MainActor
final class EndpointModel: NSObject, ObservableObject {
    enum Phase {
        case checking, off, changing, needsApproval, needsRestart, enabled, failed
    }
    @Published private(set) var phase: Phase = .checking
    @Published private(set) var snapshot: MonitorSnapshot?
    @Published private(set) var error: String?
    @Published private(set) var busy = false

    private var request: OSSystemExtensionRequest?
    private var enabling: Bool?
    private var connection: NSXPCConnection?
    private let identity = MonitorIdentity()

    func refresh() {
        guard request == nil else { return }
        phase = .checking
        submit(.propertiesRequest(forExtensionWithIdentifier: MonitorIdentity.extensionID, queue: .main))
    }

    func setEnabled(_ enable: Bool) {
        guard request == nil else { return }
        guard Bundle.main.bundleURL.path.hasPrefix("/Applications/") else {
            error = "Copy the signed MacState Endpoint Security app to /Applications and open that copy."
            return
        }
        if enable && !checkOperator() { return }
        let id = MonitorIdentity.extensionID
        phase = .changing
        submit(enable ? .activationRequest(forExtensionWithIdentifier: id, queue: .main)
                      : .deactivationRequest(forExtensionWithIdentifier: id, queue: .main),
               enabling: enable)
    }

    private func submit(_ next: OSSystemExtensionRequest, enabling: Bool? = nil) {
        cancelConnection()
        snapshot = nil
        error = nil
        self.enabling = enabling
        request = next
        busy = true
        next.delegate = self
        OSSystemExtensionManager.shared.submitRequest(next)
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        guard self.request === request, enabling == nil else { return }
        self.request = nil
        busy = false
        if properties.contains(where: { $0.isEnabled && !$0.isUninstalling }) {
            phase = .enabled
            poll()
        } else if properties.contains(where: { $0.isAwaitingUserApproval }) {
            phase = .needsApproval
        } else if properties.contains(where: { $0.isUninstalling }) {
            phase = .needsRestart
        } else {
            phase = .off
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        guard self.request === request else { return }
        phase = .needsApproval
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        guard self.request === request, enabling == true,
              replacement.bundleIdentifier == MonitorIdentity.extensionID,
              replacement.bundleVersion.compare(existing.bundleVersion, options: .numeric) == .orderedDescending
        else { return .cancel }
        return .replace
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard self.request === request, let enabling else { return }
        self.request = nil
        busy = false
        if result == .willCompleteAfterReboot {
            phase = .needsRestart
        } else {
            phase = enabling ? .enabled : .off
            if enabling { poll() }
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        guard self.request === request else { return }
        self.request = nil
        busy = false
        phase = .failed
        let systemError = error as NSError
        self.error = "\(systemError.localizedDescription) (\(systemError.domain) \(systemError.code))"
    }

    private func checkOperator() -> Bool {
        guard let uid = MonitorIdentity.installedOperator() else {
            error = "Install the MacState LaunchDaemon first. Its root-owned configuration identifies the operator."
            return false
        }
        guard MonitorIdentity.allows(uid: geteuid(), operatorUID: uid) else {
            error = "Only the configured MacState operator can read file activity."
            return false
        }
        return true
    }

    func poll(retry: Bool = false) {
        guard phase == .enabled else { return }
        if retry { cancelConnection() }
        guard connection == nil else { return }
        guard let identity else {
            snapshot = nil
            error = "The signed app is missing its team identifier."
            return
        }
        guard checkOperator() else { snapshot = nil; return }

        let peer = NSXPCConnection(machServiceName: identity.serviceName, options: .privileged)
        connection = peer
        peer.setCodeSigningRequirement(identity.extensionRequirement)
        peer.remoteObjectInterface = NSXPCInterface(with: ActivityXPC.self)
        peer.resume()
        let proxy = peer.remoteObjectProxyWithErrorHandler { [weak self, weak peer] _ in
            DispatchQueue.main.async {
                self?.finish(peer, problem: "Couldn’t reach the signed extension. Check its approval and signing, then refresh.")
            }
        }
        guard let service = proxy as? ActivityXPC else {
            finish(peer, problem: "The extension does not support this version of MacState.")
            return
        }
        service.snapshot(retry: retry) { [weak self, weak peer] data in
            DispatchQueue.main.async { self?.finish(peer, data: data) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self, weak peer] in
            self?.finish(peer, problem: "No response from the extension. Check System Settings and refresh.")
        }
    }

    private func cancelConnection() {
        connection?.invalidate()
        connection = nil
    }

    private func finish(_ peer: NSXPCConnection?, data: Data? = nil, problem: String? = nil) {
        // A late reply or timeout from a previous poll must not revive stale data.
        guard let peer, connection === peer else { return }
        cancelConnection()
        guard let data, data.count <= 1_048_576,
              let value = try? JSONDecoder().decode(MonitorSnapshot.self, from: data),
              value.events.count <= MonitorSnapshot.capacity else {
            snapshot = nil
            error = problem ?? "Couldn’t read the extension’s reply. Check the installed operator and app version."
            return
        }
        if error != nil { error = nil }
        if value != snapshot { snapshot = value }
    }
}

// SystemExtensions calls this delegate on the queue supplied to each request.
// On Swift 6 also enforce that main-actor contract at the callback boundary.
#if compiler(>=6.0)
extension EndpointModel: @preconcurrency OSSystemExtensionRequestDelegate {}
#else
extension EndpointModel: OSSystemExtensionRequestDelegate {}
#endif
