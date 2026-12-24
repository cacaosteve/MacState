import Foundation

// Dependencies are injected in unit tests; the executable uses the real check-in,
// jitter, and Task.sleep. No command-line or server option can replace the sleeper.
struct SyncLoop {
    let checkIn: () async throws -> Int
    let onFailure: (Error) -> Void
    let jitter: () -> Double
    let sleep: (UInt64) async throws -> Void

    init(checkIn: @escaping () async throws -> Int,
         onFailure: @escaping (Error) -> Void,
         jitter: @escaping () -> Double = { Double.random(in: 0.9...1.1) },
         sleep: @escaping (UInt64) async throws -> Void = { try await Task.sleep(nanoseconds: $0) }) {
        self.checkIn = checkIn; self.onFailure = onFailure
        self.jitter = jitter; self.sleep = sleep
    }

    func run(once: Bool = false) async throws {
        var failures = 0
        while true {
            try Task.checkCancellation()
            let delay: Int
            do {
                let acknowledged = try await checkIn()
                try Task.checkCancellation()
                delay = acknowledged
                failures = 0
            } catch {
                // URLSession may surface a cancelled task as URLError.cancelled.
                // A shutdown is not a failed check-in and must not overwrite status.
                if Task.isCancelled || error is CancellationError { throw CancellationError() }
                onFailure(error)
                if once { throw error }
                failures = min(failures + 1, 8)
                delay = min(300, 1 << failures)
            }
            if once { return }
            // checkIn returns only an already validated acknowledgment interval.
            // Sleeping stays outside the request-error handler: cancellation or a
            // sleeper failure must exit, not masquerade as a network failure.
            try await sleep(UInt64(Double(delay) * jitter() * 1_000_000_000))
        }
    }
}
