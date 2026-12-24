import Darwin
import Foundation
import Security
import XCTest
@testable import MacStateMonitor

// Exercise the same Objective-C protocol over a private local endpoint without
// registering a system service or granting the test process ES access.
private final class SnapshotPeer: NSObject, NSXPCListenerDelegate, ActivityXPC {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: ActivityXPC.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func snapshot(retry: Bool, withReply reply: @escaping (Data) -> Void) {
        guard let connection = NSXPCConnection.current(),
              MonitorIdentity.allows(uid: connection.effectiveUserIdentifier, operatorUID: geteuid()) else {
            reply(Data())
            return
        }
        let result = MonitorSnapshot(state: retry ? .monitoring : .needsFullDiskAccess,
                                     events: [], historyPersistent: true)
        reply((try? JSONEncoder().encode(result)) ?? Data())
    }
}

final class ActivityXPCTests: XCTestCase {
    func testBothPeerRequirementsCompileWithSecurityFramework() throws {
        let identity = try XCTUnwrap(MonitorIdentity(team: "ABCD123456"))
        for expression in [identity.hostRequirement, identity.extensionRequirement] {
            var result: SecRequirement?
            XCTAssertEqual(SecRequirementCreateWithString(expression as CFString, [], &result), errSecSuccess)
            XCTAssertNotNil(result)
        }
    }

    func testRealXPCTransportsSnapshotAndExplicitRetry() throws {
        let peer = SnapshotPeer()
        let listener = NSXPCListener.anonymous()
        listener.delegate = peer
        listener.resume()
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: ActivityXPC.self)
        connection.resume()
        defer {
            connection.invalidate()
            listener.invalidate()
            withExtendedLifetime(peer) {}
        }
        for retry in [false, true] {
            let received = expectation(description: "Snapshot reply")
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                XCTFail("XPC failed \(error)")
                received.fulfill()
            }
            let service = try XCTUnwrap(proxy as? ActivityXPC)
            service.snapshot(retry: retry) { data in
                let snapshot = try? JSONDecoder().decode(MonitorSnapshot.self, from: data)
                XCTAssertEqual(snapshot?.state, retry ? .monitoring : .needsFullDiskAccess)
                received.fulfill()
            }
            wait(for: [received], timeout: 5)
        }
    }
}
