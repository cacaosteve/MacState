import Foundation

/// Thread-safe count of resources admitted by the listener and request path.
/// The caller owns the permit until the connection is invalidated or a reply
/// has been formed, respectively.
final class AdmissionGate: @unchecked Sendable {
    private let lock = NSLock()
    private let capacity: Int
    private var outstanding = 0

    init(capacity: Int) {
        precondition(capacity > 0)
        self.capacity = capacity
    }

    func acquire() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard outstanding < capacity else { return false }
        outstanding += 1
        return true
    }

    func release() {
        lock.lock()
        defer { lock.unlock() }
        precondition(outstanding > 0, "Released an XPC request permit that was not acquired")
        outstanding -= 1
    }
}
