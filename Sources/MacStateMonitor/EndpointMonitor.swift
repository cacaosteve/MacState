import EndpointSecurity
import Foundation

// Keep the ES API behind a small boundary so filter failures and TCC retry can
// be exercised without an entitlement or a running system extension.
protocol MonitorClient: AnyObject {
    func connect(_ deliver: @escaping (FileActivity) -> Void) -> es_new_client_result_t
    func clearTargets() -> Bool
    func select(_ path: String) -> Bool
    func invertTargets() -> Bool
    func subscribe(_ types: [es_event_type_t]) -> Bool
    func disconnect()
}

final class SystemMonitorClient: MonitorClient {
    private var handle: OpaquePointer?

    func connect(_ deliver: @escaping (FileActivity) -> Void) -> es_new_client_result_t {
        es_new_client(&handle) { _, message in
            if let activity = EndpointEvents.decode(message) { deliver(activity) }
        }
    }

    func clearTargets() -> Bool {
        guard let handle else { return false }
        return es_unmute_all_target_paths(handle) == ES_RETURN_SUCCESS
    }

    func select(_ path: String) -> Bool {
        guard let handle else { return false }
        return es_mute_path(handle, path, ES_MUTE_PATH_TYPE_TARGET_LITERAL) == ES_RETURN_SUCCESS
    }

    func invertTargets() -> Bool {
        guard let handle else { return false }
        return es_invert_muting(handle, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS
    }

    func subscribe(_ types: [es_event_type_t]) -> Bool {
        guard let handle else { return false }
        return es_subscribe(handle, types, UInt32(types.count)) == ES_RETURN_SUCCESS
    }

    func disconnect() {
        guard let handle else { return }
        self.handle = nil
        es_delete_client(handle)
    }

    deinit { disconnect() }
}

final class EndpointMonitor {
    private let client: MonitorClient
    private let history = ActivityHistory()
    private let lock = NSLock()
    private var state: MonitorState = .connectionFailed

    init(client: MonitorClient = SystemMonitorClient()) {
        self.client = client
        state = start()
    }

    func snapshot(retry: Bool = false) -> MonitorSnapshot {
        lock.lock()
        defer { lock.unlock() }
        if retry && state != .monitoring { state = start() }
        return MonitorSnapshot(state: state, events: history.recent(),
                               historyPersistent: history.isPersistent)
    }

    private func start() -> MonitorState {
        // The callback only acquires the history lock, never the lifecycle lock.
        switch client.connect(history.append) {
        case ES_NEW_CLIENT_RESULT_SUCCESS: break
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: return .needsFullDiskAccess
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: return .notEntitled
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED: return .notPrivileged
        case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS: return .tooManyClients
        default: return .connectionFailed
        }

        // Invert *target* muting only. With inversion any matching rename endpoint
        // delivers the event. Never subscribe with a partial or missing filter.
        guard client.clearTargets(), EndpointEvents.paths.allSatisfy(client.select),
              client.invertTargets() else {
            client.disconnect()
            return .filterFailed
        }
        guard client.subscribe(EndpointEvents.types) else {
            client.disconnect()
            return .subscriptionFailed
        }
        return .monitoring
    }
}
