import EndpointSecurity
import XCTest
@testable import MacStateMonitor

private final class StubClient: MonitorClient {
    var result = ES_NEW_CLIENT_RESULT_SUCCESS
    var failAt: String?
    var calls: [String] = []
    var subscribed: [es_event_type_t] = []
    func connect(_ deliver: @escaping (FileActivity) -> Void) -> es_new_client_result_t {
        calls.append("connect")
        return result
    }
    func step(_ name: String) -> Bool {
        calls.append(name)
        return name != failAt
    }
    func clearTargets() -> Bool { step("clear") }
    func select(_ path: String) -> Bool { step(path) }
    func invertTargets() -> Bool { step("invert") }
    func subscribe(_ types: [es_event_type_t]) -> Bool {
        subscribed = types
        return step("subscribe")
    }
    func disconnect() { calls.append("disconnect") }
}

final class MonitorTests: XCTestCase {
    func testFailedFilterOrSubscriptionAlwaysClosesClientWithoutFallingBack() {
        let calls = ["connect", "clear", MonitorIdentity.target,
                     "/System/Volumes/Data" + MonitorIdentity.target, "invert", "subscribe"]
        for step in 1..<calls.count {
            let client = StubClient()
            client.failAt = calls[step]
            let monitor = EndpointMonitor(client: client)
            XCTAssertEqual(monitor.snapshot().state, calls[step] == "subscribe" ? .subscriptionFailed : .filterFailed)
            XCTAssertEqual(client.calls, Array(calls[...step]) + ["disconnect"])
        }
    }

    func testFullDiskAccessWaitsForExplicitRetryAndNeverDuplicatesSubscription() {
        let client = StubClient()
        client.result = ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED
        let monitor = EndpointMonitor(client: client)
        XCTAssertEqual(monitor.snapshot().state, .needsFullDiskAccess)
        client.result = ES_NEW_CLIENT_RESULT_SUCCESS
        XCTAssertEqual(monitor.snapshot().state, .needsFullDiskAccess)
        XCTAssertEqual(client.calls, ["connect"])
        XCTAssertEqual(monitor.snapshot(retry: true).state, .monitoring)
        XCTAssertEqual(monitor.snapshot(retry: true).state, .monitoring)
        XCTAssertEqual(client.calls, ["connect", "connect", "clear", MonitorIdentity.target,
                                      "/System/Volumes/Data" + MonitorIdentity.target, "invert", "subscribe"])
        XCTAssertEqual(client.subscribed, [ES_EVENT_TYPE_NOTIFY_SETMODE, ES_EVENT_TYPE_NOTIFY_SETOWNER,
                                          ES_EVENT_TYPE_NOTIFY_WRITE, ES_EVENT_TYPE_NOTIFY_TRUNCATE,
                                          ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_RENAME,
                                          ES_EVENT_TYPE_NOTIFY_UNLINK])
    }

    func testEntitlementAndPrivilegeErrorsAreDistinctFromFullDiskAccess() {
        for (result, expected) in [(ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED, MonitorState.notEntitled),
                                   (ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED, .notPrivileged),
                                   (ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS, .tooManyClients),
                                   (ES_NEW_CLIENT_RESULT_ERR_INTERNAL, .connectionFailed)] {
            let client = StubClient()
            client.result = result
            let monitor = EndpointMonitor(client: client)
            XCTAssertEqual(monitor.snapshot().state, expected)
            XCTAssertEqual(client.calls, ["connect"])
        }
    }

    func testReaderRequiresInstalledOperatorAndPinnedIdentities() throws {
        XCTAssertFalse(MonitorIdentity.allows(uid: 502, operatorUID: nil))
        XCTAssertFalse(MonitorIdentity.allows(uid: 501, operatorUID: 502))
        XCTAssertTrue(MonitorIdentity.allows(uid: 502, operatorUID: 502))
        let identity = try XCTUnwrap(MonitorIdentity(team: "ABCD123456"))
        XCTAssertEqual(identity.serviceName, "ABCD123456.com.nexatrode.macstate.events")
        XCTAssertEqual(identity.hostRequirement,
                       #"anchor apple generic and certificate leaf[subject.OU] = "ABCD123456" and identifier "com.nexatrode.macstate""#)
        XCTAssertEqual(identity.extensionRequirement, identity.hostRequirement.dropLast() + ".endpoint\"")
        XCTAssertNil(MonitorIdentity(team: nil))
        XCTAssertNil(MonitorIdentity(team: "invalid\""))
    }
}
