import Darwin
import Foundation
import XCTest
@testable import macstatesync

final class BoundedResponseTests: XCTestCase {
    private actor Gate {
        let reached: XCTestExpectation
        private var continuation: CheckedContinuation<Void, Never>?
        init(_ reached: XCTestExpectation) { self.reached = reached }
        func wait() async {
            await withCheckedContinuation { continuation in
                self.continuation = continuation
                reached.fulfill()
            }
        }
        func release() { continuation?.resume(); continuation = nil }
    }

    func testCancellationBeforeRequestRegistrationIsRemembered() async throws {
        let reached = expectation(description: "Task reached the gate")
        let gate = Gate(reached)
        let request = URLRequest(url: try XCTUnwrap(URL(string: "http://127.0.0.1:1/")))
        let loader = BoundedResponse()
        let operation = Task {
            await gate.wait()
            return try await loader.load(request)
        }
        await fulfillment(of: [reached], timeout: 5)
        operation.cancel()
        await gate.release()
        do {
            _ = try await operation.value
            XCTFail("An already cancelled request should not start")
        } catch is CancellationError {
            // Cancellation was retained even though no URLSession task existed.
        } catch {
            XCTFail("Unexpected cancellation result: \(error)")
        }
        do {
            _ = try await loader.load(request)
            XCTFail("A completed request object must not be reused")
        } catch let error as SyncError {
            XCTAssertEqual(error.description, "Request object cannot be reused")
        }
    }

    func testCancellationClosesAnInFlightRequest() async throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(listener, 0)
        guard listener >= 0 else { return }
        defer { shutdown(listener, SHUT_RDWR); close(listener) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(listen(listener, 1), 0)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listener, $0, &length) }
        }
        XCTAssertEqual(named, 0)
        let received = expectation(description: "Server received request")
        let disconnected = expectation(description: "Cancellation closed the connection")
        DispatchQueue.global().async {
            let client = accept(listener, nil, nil)
            guard client >= 0 else { return }
            defer { close(client) }
            var buffer = [UInt8](repeating: 0, count: 4096)
            if read(client, &buffer, buffer.count) > 0 { received.fulfill() }
            while read(client, &buffer, buffer.count) > 0 {}
            disconnected.fulfill()
        }
        let url = try XCTUnwrap(URL(string: "http://127.0.0.1:\(UInt16(bigEndian: address.sin_port))/"))
        let operation = Task { try await BoundedResponse().load(URLRequest(url: url)) }
        await fulfillment(of: [received], timeout: 5)
        operation.cancel()
        do {
            _ = try await operation.value
            XCTFail("Cancellation should stop the request")
        } catch is CancellationError {
            // Cancellation is not a check-in failure.
        } catch {
            XCTFail("Unexpected cancellation result: \(error)")
        }
        await fulfillment(of: [disconnected], timeout: 5)
    }
}
