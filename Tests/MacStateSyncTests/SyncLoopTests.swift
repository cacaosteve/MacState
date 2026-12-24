import XCTest
@testable import macstatesync

final class SyncLoopTests: XCTestCase {
    private enum TestError: Error { case finished, offline, unexpectedCheckIn }

    private actor CheckInGate {
        let entered: XCTestExpectation
        private var continuation: CheckedContinuation<Void, Never>?
        init(entered: XCTestExpectation) { self.entered = entered }
        func wait() async {
            await withCheckedContinuation { continuation in
                self.continuation = continuation
                entered.fulfill()
            }
        }
        func release() { continuation?.resume(); continuation = nil }
    }

    func testCancellationDuringCheckInDoesNotReportFailureOrSleep() async {
        let entered = expectation(description: "Check-in is in flight")
        let gate = CheckInGate(entered: entered)
        var checks = 0, failures = 0, sleeps = 0
        let loop = SyncLoop(checkIn: {
            checks += 1
            await gate.wait()
            // URLSession can report cancellation as URLError rather than CancellationError.
            throw URLError(.cancelled)
        }, onFailure: { _ in failures += 1 }, jitter: { 1 }, sleep: { _ in
            sleeps += 1
            throw TestError.finished
        })
        let task = Task { try await loop.run() }
        await fulfillment(of: [entered], timeout: 2)
        task.cancel()
        await gate.release()
        do { try await task.value; XCTFail("Cancelled loop should stop") }
        catch is CancellationError { }
        catch { XCTFail("Expected cancellation, got \(error)") }
        XCTAssertEqual(checks, 1)
        XCTAssertEqual(failures, 0)
        XCTAssertEqual(sleeps, 0)
    }

    func testCancellationDuringSuccessfulCheckInDoesNotScheduleAnother() async {
        let entered = expectation(description: "Check-in is in flight")
        let gate = CheckInGate(entered: entered)
        var checks = 0, failures = 0, sleeps = 0
        let loop = SyncLoop(checkIn: { checks += 1; await gate.wait(); return 30 },
                            onFailure: { _ in failures += 1 }, jitter: { 1 },
                            sleep: { _ in sleeps += 1; throw TestError.finished })
        let task = Task { try await loop.run() }
        await fulfillment(of: [entered], timeout: 2)
        task.cancel(); await gate.release()
        do { try await task.value; XCTFail("Cancelled loop should stop") }
        catch is CancellationError { }
        catch { XCTFail("Expected cancellation, got \(error)") }
        XCTAssertEqual(checks, 1); XCTAssertEqual(failures, 0); XCTAssertEqual(sleeps, 0)
    }

    func testCancellationBeforeLoopStartsDoesNotCheckIn() async {
        let entered = expectation(description: "Loop start is gated")
        let gate = CheckInGate(entered: entered)
        var checks = 0, failures = 0
        let loop = SyncLoop(checkIn: { checks += 1; return 30 }, onFailure: { _ in failures += 1 })
        let task = Task { await gate.wait(); try await loop.run() }
        await fulfillment(of: [entered], timeout: 2)
        task.cancel(); await gate.release()
        do { try await task.value; XCTFail("Cancelled loop should stop") }
        catch is CancellationError { }
        catch { XCTFail("Expected cancellation, got \(error)") }
        XCTAssertEqual(checks, 0); XCTAssertEqual(failures, 0)
    }

    private actor CancellationSleeper {
        struct DeliveryReceipt: Sendable {
            let deliveries: Int
            let guardedReturns: Int
            let resumptions: Int
        }

        let entered: XCTestExpectation
        let beforeRegistration: XCTestExpectation?
        let cancellationObserved: XCTestExpectation?
        private var registrationGate: CheckedContinuation<Void, Never>?
        private var continuation: CheckedContinuation<Void, Error>?
        private var cancelled = false
        private var cancellationRequests = 0
        private var cancellationDeliveries = 0
        private var ignoredCancellationDeliveries = 0
        private var continuationResumptions = 0
        private var checkIns = 0
        private var sleeps: [UInt64] = []
        private var trace: [String] = []

        init(entered: XCTestExpectation,
             beforeRegistration: XCTestExpectation? = nil,
             cancellationObserved: XCTestExpectation? = nil) {
            self.entered = entered
            self.beforeRegistration = beforeRegistration
            self.cancellationObserved = cancellationObserved
        }

        func checkIn() -> Int {
            checkIns += 1
            trace.append("checkIn:\(checkIns)")
            return 5
        }

        func sleep(_ nanoseconds: UInt64) async throws {
            sleeps.append(nanoseconds)
            trace.append("sleep.enter")
            try await withTaskCancellationHandler(operation: {
                if let beforeRegistration {
                    // Hold registration while leaving the cancellation handler active.
                    // This gate deliberately does not react to task cancellation.
                    await withCheckedContinuation { waiting in
                        registrationGate = waiting
                        trace.append("registration.blocked")
                        beforeRegistration.fulfill()
                    }
                }
                try await withCheckedThrowingContinuation { (waiting: CheckedContinuation<Void, Error>) in
                    // Remember cancellation even if its handler reaches this actor
                    // before the continuation has been installed.
                    if cancelled {
                        trace.append("registration.cancelled")
                        continuationResumptions += 1
                        waiting.resume(throwing: CancellationError())
                    }
                    else { continuation = waiting }
                    entered.fulfill()
                }
            }, onCancel: {
                // Cancellation handlers are synchronous; hop back to the actor
                // to serialize cancellation with continuation registration.
                Task { await self.cancel() }
            })
        }

        private func cancel() {
            cancellationDeliveries += 1
            guard !cancelled else {
                ignoredCancellationDeliveries += 1
                return
            }
            cancelled = true
            trace.append("sleep.cancel")
            let waiting = continuation
            continuation = nil
            if let waiting {
                continuationResumptions += 1
                waiting.resume(throwing: CancellationError())
            }
            cancellationObserved?.fulfill()
        }

        func deliverCancellationRepeatedly(count: Int) {
            // Exercise the same actor-isolated method used by onCancel directly,
            // bypassing Swift's coalescing of repeated task.cancel() requests.
            for _ in 0..<count { cancel() }
        }

        func deliverCancellationWithReceipt() -> DeliveryReceipt {
            // Delivery and its receipt share one actor turn with no suspension.
            cancel()
            return DeliveryReceipt(deliveries: cancellationDeliveries,
                                   guardedReturns: ignoredCancellationDeliveries,
                                   resumptions: continuationResumptions)
        }

        func cancelRepeatedly(_ task: Task<Void, Never>, count: Int) {
            // No suspension here: the actor keeps the sleeper's continuation
            // installed throughout all requests. The handler's actor hop can
            // only process them after this method returns.
            for _ in 0..<count {
                cancellationRequests += 1
                task.cancel()
            }
            trace.append("cancellation.requests:\(cancellationRequests)")
        }

        func releaseRegistration() {
            trace.append("registration.release")
            let waiting = registrationGate
            registrationGate = nil
            waiting?.resume()
        }

        func snapshot() -> (checkIns: Int, sleeps: [UInt64], suspended: Bool,
                            registrationBlocked: Bool, cancelled: Bool,
                            cancellationRequests: Int, cancellationDeliveries: Int,
                            ignoredCancellationDeliveries: Int,
                            continuationResumptions: Int, trace: [String]) {
            (checkIns, sleeps, continuation != nil, registrationGate != nil, cancelled,
             cancellationRequests, cancellationDeliveries, ignoredCancellationDeliveries,
             continuationResumptions, trace)
        }
    }

    func testRegistrationRacingConcurrentCancellationResumesExactlyOnce() async {
        let blocked = expectation(description: "Sleeper ready to race registration")
        let entered = expectation(description: "Throwing continuation registered")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Registration/cancellation race must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        await fulfillment(of: [blocked], timeout: 2)
        let before = await sleeper.snapshot()
        XCTAssertTrue(before.registrationBlocked)
        XCTAssertFalse(before.suspended)
        XCTAssertFalse(before.cancelled)
        XCTAssertEqual(before.continuationResumptions, 0)

        let receipts = await withTaskGroup(of: CancellationSleeper.DeliveryReceipt?.self) { group in
            // Gate release competes with all three deliveries. Releasing the
            // gate only makes registration runnable; it does not force it to
            // precede or follow the actor's cancellation calls.
            group.addTask {
                await sleeper.releaseRegistration()
                return nil
            }
            for _ in 0..<3 {
                group.addTask { await sleeper.deliverCancellationWithReceipt() }
            }
            var receipts: [CancellationSleeper.DeliveryReceipt] = []
            for await receipt in group {
                if let receipt { receipts.append(receipt) }
            }
            return receipts.sorted { $0.deliveries < $1.deliveries }
        }
        XCTAssertEqual(receipts.map(\.deliveries), [1, 2, 3])
        XCTAssertEqual(receipts.map(\.guardedReturns), [0, 1, 2])
        // A receipt may precede late registration (zero) or follow resumption
        // (one). Neither a particular winner nor both orderings are required.
        let resumptions = receipts.map(\.resumptions)
        XCTAssertTrue(resumptions.allSatisfy { $0 == 0 || $0 == 1 })
        XCTAssertEqual(resumptions, resumptions.sorted())

        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.cancellationDeliveries, 3)
        XCTAssertEqual(stopped.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(stopped.continuationResumptions, 1)
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, [5_000_000_000])
        XCTAssertTrue(stopped.cancelled)
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertEqual(stopped.trace.filter { $0 == "sleep.cancel" }.count, 1)
        XCTAssertEqual(stopped.trace.filter { $0 == "registration.release" }.count, 1)
        XCTAssertEqual(failures, 0)
    }

    func testConcurrentCancellationBeforeAndAfterLateResumptionGuardsEveryDuplicate() async {
        let blocked = expectation(description: "Sleeper held before continuation registration")
        let entered = expectation(description: "Late continuation receives remembered cancellation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Two-phase concurrent cancellation must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        func deliverConcurrentBatch() async -> [CancellationSleeper.DeliveryReceipt] {
            await withTaskGroup(of: CancellationSleeper.DeliveryReceipt.self) { group in
                for _ in 0..<3 {
                    group.addTask { await sleeper.deliverCancellationWithReceipt() }
                }
                var receipts: [CancellationSleeper.DeliveryReceipt] = []
                for await receipt in group { receipts.append(receipt) }
                return receipts.sorted { $0.deliveries < $1.deliveries }
            }
        }

        await fulfillment(of: [blocked], timeout: 2)
        let before = await sleeper.snapshot()
        XCTAssertTrue(before.registrationBlocked)
        XCTAssertFalse(before.suspended)
        XCTAssertFalse(before.cancelled)
        XCTAssertEqual(before.cancellationDeliveries, 0)
        XCTAssertEqual(before.ignoredCancellationDeliveries, 0)
        XCTAssertEqual(before.continuationResumptions, 0)

        let earlyReceipts = await deliverConcurrentBatch()
        XCTAssertEqual(earlyReceipts.map(\.deliveries), [1, 2, 3])
        XCTAssertEqual(earlyReceipts.map(\.guardedReturns), [0, 1, 2])
        XCTAssertEqual(earlyReceipts.map(\.resumptions), [0, 0, 0])
        let remembered = await sleeper.snapshot()
        XCTAssertTrue(remembered.registrationBlocked)
        XCTAssertFalse(remembered.suspended)
        XCTAssertTrue(remembered.cancelled)
        XCTAssertEqual(remembered.continuationResumptions, 0)
        XCTAssertEqual(remembered.checkIns, 1)
        XCTAssertEqual(remembered.sleeps, [5_000_000_000])
        XCTAssertEqual(failures, 0)

        // Both batches use the same sleeper and cancellation state. Open the
        // gate only after the first batch has completed, then await loop exit.
        await sleeper.releaseRegistration()
        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let resumed = await sleeper.snapshot()
        XCTAssertEqual(resumed.cancellationDeliveries, 3)
        XCTAssertEqual(resumed.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(resumed.continuationResumptions, 1)
        XCTAssertEqual(resumed.checkIns, 1)
        XCTAssertEqual(resumed.sleeps, [5_000_000_000])
        XCTAssertFalse(resumed.suspended)
        XCTAssertFalse(resumed.registrationBlocked)
        XCTAssertEqual(resumed.trace, ["checkIn:1", "sleep.enter", "registration.blocked",
                                       "sleep.cancel", "registration.release", "registration.cancelled"])
        XCTAssertEqual(failures, 0)

        let lateReceipts = await deliverConcurrentBatch()
        XCTAssertEqual(lateReceipts.map(\.deliveries), [4, 5, 6])
        XCTAssertEqual(lateReceipts.map(\.guardedReturns), [3, 4, 5])
        XCTAssertEqual(lateReceipts.map(\.resumptions), [1, 1, 1])
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.cancellationDeliveries, 6)
        XCTAssertEqual(stopped.ignoredCancellationDeliveries, 5)
        XCTAssertEqual(stopped.continuationResumptions, 1)
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, resumed.sleeps)
        XCTAssertEqual(stopped.trace, resumed.trace)
        XCTAssertTrue(stopped.cancelled)
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertEqual(failures, 0)
    }

    func testConcurrentCancellationBeforeRegistrationGuardsDuplicatesAndResumesLateContinuationOnce() async {
        let blocked = expectation(description: "Sleeper held before continuation registration")
        let entered = expectation(description: "Late continuation receives remembered cancellation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Concurrent early cancellation must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        await fulfillment(of: [blocked], timeout: 2)
        let before = await sleeper.snapshot()
        XCTAssertTrue(before.registrationBlocked)
        XCTAssertFalse(before.suspended)
        XCTAssertFalse(before.cancelled)
        XCTAssertEqual(before.cancellationDeliveries, 0)
        XCTAssertEqual(before.ignoredCancellationDeliveries, 0)
        XCTAssertEqual(before.continuationResumptions, 0)

        // Registration stays gated until all concurrent deliveries finish.
        let receipts = await withTaskGroup(of: CancellationSleeper.DeliveryReceipt.self) { group in
            for _ in 0..<3 {
                group.addTask { await sleeper.deliverCancellationWithReceipt() }
            }
            var receipts: [CancellationSleeper.DeliveryReceipt] = []
            for await receipt in group { receipts.append(receipt) }
            return receipts.sorted { $0.deliveries < $1.deliveries }
        }
        XCTAssertEqual(receipts.map(\.deliveries), [1, 2, 3])
        XCTAssertEqual(receipts.map(\.guardedReturns), [0, 1, 2])
        XCTAssertEqual(receipts.map(\.resumptions), [0, 0, 0])
        let remembered = await sleeper.snapshot()
        XCTAssertTrue(remembered.registrationBlocked)
        XCTAssertFalse(remembered.suspended)
        XCTAssertTrue(remembered.cancelled)
        XCTAssertEqual(remembered.cancellationDeliveries, 3)
        XCTAssertEqual(remembered.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(remembered.continuationResumptions, 0)
        XCTAssertEqual(remembered.checkIns, 1)
        XCTAssertEqual(remembered.sleeps, [5_000_000_000])
        XCTAssertEqual(remembered.trace, ["checkIn:1", "sleep.enter",
                                          "registration.blocked", "sleep.cancel"])
        XCTAssertEqual(failures, 0)

        await sleeper.releaseRegistration()
        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.cancellationDeliveries, 3)
        XCTAssertEqual(stopped.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(stopped.continuationResumptions, 1)
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, [5_000_000_000])
        XCTAssertTrue(stopped.cancelled)
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertEqual(stopped.trace, ["checkIn:1", "sleep.enter", "registration.blocked",
                                       "sleep.cancel", "registration.release", "registration.cancelled"])
        XCTAssertEqual(failures, 0)
    }

    func testConcurrentCancellationDeliveriesAfterLateResumptionAreSerializedAndGuarded() async {
        let blocked = expectation(description: "Sleeper held before continuation registration")
        let entered = expectation(description: "Late continuation receives cancellation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Concurrent duplicates must not become check-in failures")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        await fulfillment(of: [blocked], timeout: 2)
        await sleeper.deliverCancellationRepeatedly(count: 3)
        let remembered = await sleeper.snapshot()
        XCTAssertTrue(remembered.registrationBlocked)
        XCTAssertFalse(remembered.suspended)
        XCTAssertEqual(remembered.cancellationDeliveries, 3)
        XCTAssertEqual(remembered.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(remembered.continuationResumptions, 0)

        await sleeper.releaseRegistration()
        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let resumed = await sleeper.snapshot()
        XCTAssertEqual(resumed.cancellationDeliveries, 3)
        XCTAssertEqual(resumed.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(resumed.continuationResumptions, 1)
        XCTAssertEqual(resumed.checkIns, 1)
        XCTAssertEqual(resumed.sleeps, [5_000_000_000])
        XCTAssertEqual(failures, 0)

        let receipts = await withTaskGroup(of: CancellationSleeper.DeliveryReceipt.self) { group in
            // Launch all three child tasks before awaiting any result. Actor
            // delivery order is deliberately unspecified.
            for _ in 0..<3 {
                group.addTask { await sleeper.deliverCancellationWithReceipt() }
            }
            var receipts: [CancellationSleeper.DeliveryReceipt] = []
            for await receipt in group { receipts.append(receipt) }
            return receipts.sorted { $0.deliveries < $1.deliveries }
        }
        // Receipts are captured inside each delivery's actor turn, so these
        // distinct intermediate states prove every call hit the guard.
        XCTAssertEqual(receipts.map(\.deliveries), [4, 5, 6])
        XCTAssertEqual(receipts.map(\.guardedReturns), [3, 4, 5])
        XCTAssertEqual(receipts.map(\.resumptions), [1, 1, 1])
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.cancellationDeliveries, 6)
        XCTAssertEqual(stopped.ignoredCancellationDeliveries, 5)
        XCTAssertEqual(stopped.continuationResumptions, 1)
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, resumed.sleeps)
        XCTAssertEqual(stopped.trace, resumed.trace)
        XCTAssertTrue(stopped.cancelled)
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertEqual(failures, 0)
    }

    func testThreeCancellationDeliveriesAfterLateResumptionEachHitGuard() async {
        let blocked = expectation(description: "Sleeper held before continuation registration")
        let entered = expectation(description: "Late continuation receives cancellation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Post-resumption duplicates must not become check-in failures")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        await fulfillment(of: [blocked], timeout: 2)
        await sleeper.deliverCancellationRepeatedly(count: 3)
        let remembered = await sleeper.snapshot()
        XCTAssertTrue(remembered.registrationBlocked)
        XCTAssertFalse(remembered.suspended)
        XCTAssertEqual(remembered.cancellationDeliveries, 3)
        XCTAssertEqual(remembered.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(remembered.continuationResumptions, 0)

        await sleeper.releaseRegistration()
        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let resumed = await sleeper.snapshot()
        XCTAssertEqual(resumed.cancellationDeliveries, 3)
        XCTAssertEqual(resumed.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(resumed.continuationResumptions, 1)
        XCTAssertEqual(resumed.checkIns, 1)
        XCTAssertEqual(resumed.sleeps, [5_000_000_000])
        XCTAssertEqual(resumed.trace, ["checkIn:1", "sleep.enter", "registration.blocked",
                                       "sleep.cancel", "registration.release", "registration.cancelled"])
        XCTAssertEqual(failures, 0)

        // These are three explicit deliveries, not polling. Inspect each one
        // after the late continuation has resumed and the loop has exited.
        for additionalDelivery in 1...3 {
            await sleeper.deliverCancellationRepeatedly(count: 1)
            let duplicate = await sleeper.snapshot()
            XCTAssertEqual(duplicate.cancellationDeliveries, 3 + additionalDelivery)
            XCTAssertEqual(duplicate.ignoredCancellationDeliveries, 2 + additionalDelivery)
            XCTAssertEqual(duplicate.continuationResumptions, 1)
            XCTAssertEqual(duplicate.checkIns, resumed.checkIns)
            XCTAssertEqual(duplicate.sleeps, resumed.sleeps)
            XCTAssertEqual(duplicate.trace, resumed.trace)
            XCTAssertTrue(duplicate.cancelled)
            XCTAssertFalse(duplicate.suspended)
            XCTAssertFalse(duplicate.registrationBlocked)
            XCTAssertEqual(duplicate.cancellationRequests, 0)
            XCTAssertFalse(task.isCancelled)
            XCTAssertEqual(failures, 0)
        }
    }

    func testCancellationDeliveryAfterLateContinuationResumesIsStillGuarded() async {
        let blocked = expectation(description: "Sleeper held before continuation registration")
        let entered = expectation(description: "Late continuation receives cancellation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Late duplicate cancellation must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        // Event barriers establish the before/after relationship without timers.
        await fulfillment(of: [blocked], timeout: 2)
        await sleeper.deliverCancellationRepeatedly(count: 3)
        let remembered = await sleeper.snapshot()
        XCTAssertTrue(remembered.registrationBlocked)
        XCTAssertFalse(remembered.suspended)
        XCTAssertTrue(remembered.cancelled)
        XCTAssertEqual(remembered.cancellationDeliveries, 3)
        XCTAssertEqual(remembered.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(remembered.continuationResumptions, 0)

        await sleeper.releaseRegistration()
        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let resumed = await sleeper.snapshot()
        XCTAssertEqual(resumed.cancellationDeliveries, 3)
        XCTAssertEqual(resumed.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(resumed.continuationResumptions, 1)
        XCTAssertEqual(resumed.checkIns, 1)
        XCTAssertEqual(resumed.sleeps, [5_000_000_000])
        XCTAssertFalse(resumed.suspended)
        XCTAssertFalse(resumed.registrationBlocked)
        XCTAssertEqual(resumed.trace, ["checkIn:1", "sleep.enter", "registration.blocked",
                                       "sleep.cancel", "registration.release", "registration.cancelled"])
        XCTAssertEqual(failures, 0)

        // Deliver again only after the late continuation has resumed and run()
        // has exited. Count the guard branch, not just an absent continuation.
        await sleeper.deliverCancellationRepeatedly(count: 1)
        let duplicate = await sleeper.snapshot()
        XCTAssertEqual(duplicate.cancellationDeliveries, 4)
        XCTAssertEqual(duplicate.ignoredCancellationDeliveries, 3)
        XCTAssertEqual(duplicate.continuationResumptions, 1)
        XCTAssertEqual(duplicate.checkIns, resumed.checkIns)
        XCTAssertEqual(duplicate.sleeps, resumed.sleeps)
        XCTAssertEqual(duplicate.trace, resumed.trace)
        XCTAssertTrue(duplicate.cancelled)
        XCTAssertFalse(duplicate.suspended)
        XCTAssertFalse(duplicate.registrationBlocked)
        XCTAssertEqual(duplicate.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertEqual(failures, 0)
    }

    func testRepeatedCancellationDeliveryBeforeRegistrationResumesLateContinuationOnce() async {
        let blocked = expectation(description: "Sleeper held before throwing continuation registration")
        let entered = expectation(description: "Late continuation receives remembered cancellation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Repeated early delivery must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        // Event barriers establish order; timeouts only guard against deadlocks.
        await fulfillment(of: [blocked], timeout: 2)
        let before = await sleeper.snapshot()
        XCTAssertTrue(before.registrationBlocked)
        XCTAssertFalse(before.suspended)
        XCTAssertFalse(before.cancelled)
        XCTAssertEqual(before.cancellationDeliveries, 0)
        XCTAssertEqual(before.ignoredCancellationDeliveries, 0)
        XCTAssertEqual(before.continuationResumptions, 0)

        // Bypass task.cancel() coalescing and deliver all three before allowing
        // the throwing continuation to exist.
        await sleeper.deliverCancellationRepeatedly(count: 3)
        let remembered = await sleeper.snapshot()
        XCTAssertTrue(remembered.registrationBlocked)
        XCTAssertFalse(remembered.suspended)
        XCTAssertTrue(remembered.cancelled)
        XCTAssertEqual(remembered.cancellationDeliveries, 3)
        XCTAssertEqual(remembered.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(remembered.continuationResumptions, 0)
        XCTAssertEqual(remembered.checkIns, 1)
        XCTAssertEqual(remembered.sleeps, [5_000_000_000])
        XCTAssertEqual(remembered.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertEqual(remembered.trace, ["checkIn:1", "sleep.enter",
                                          "registration.blocked", "sleep.cancel"])

        await sleeper.releaseRegistration()
        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.cancellationDeliveries, 3)
        XCTAssertEqual(stopped.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(stopped.continuationResumptions, 1)
        XCTAssertEqual(stopped.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertTrue(stopped.cancelled)
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, [5_000_000_000])
        XCTAssertEqual(stopped.trace, ["checkIn:1", "sleep.enter", "registration.blocked",
                                       "sleep.cancel", "registration.release", "registration.cancelled"])
        XCTAssertEqual(failures, 0)
    }

    func testRepeatedCancellationHandlerDeliveryIsGuardedWithoutTaskCancellation() async {
        let entered = expectation(description: "Sleeper installed its throwing continuation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Repeated handler delivery must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        await fulfillment(of: [entered], timeout: 2)
        let blocked = await sleeper.snapshot()
        XCTAssertTrue(blocked.suspended)
        XCTAssertEqual(blocked.cancellationDeliveries, 0)
        XCTAssertEqual(blocked.ignoredCancellationDeliveries, 0)
        XCTAssertEqual(blocked.continuationResumptions, 0)

        // All three deliveries reach the actual handler body in one actor turn.
        // No task.cancel() call is involved, so Swift cannot coalesce them.
        await sleeper.deliverCancellationRepeatedly(count: 3)
        await fulfillment(of: [finished], timeout: 2)
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.cancellationDeliveries, 3)
        XCTAssertEqual(stopped.ignoredCancellationDeliveries, 2)
        XCTAssertEqual(stopped.continuationResumptions, 1)
        XCTAssertEqual(stopped.cancellationRequests, 0)
        XCTAssertFalse(task.isCancelled)
        XCTAssertTrue(stopped.cancelled)
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, [5_000_000_000])
        XCTAssertEqual(stopped.trace, ["checkIn:1", "sleep.enter", "sleep.cancel"])
        XCTAssertEqual(failures, 0)
    }

    func testRepeatedCancellationWhileSleepingResumesOnceWithoutAnotherCheckInOrFailure() async {
        let entered = expectation(description: "Sleeper installed its throwing continuation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Repeated sleep cancellation must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        // Readiness and completion are event barriers, not timed delays.
        await fulfillment(of: [entered], timeout: 2)
        let blocked = await sleeper.snapshot()
        XCTAssertTrue(blocked.suspended)
        XCTAssertEqual(blocked.checkIns, 1)
        XCTAssertEqual(blocked.sleeps, [5_000_000_000])
        XCTAssertEqual(blocked.cancellationRequests, 0)
        XCTAssertEqual(blocked.continuationResumptions, 0)

        // Actor isolation prevents cancellation processing between these three
        // requests, so all three occur while the continuation is still stored.
        await sleeper.cancelRepeatedly(task, count: 3)
        await fulfillment(of: [finished], timeout: 2)
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.cancellationRequests, 3)
        XCTAssertEqual(stopped.continuationResumptions, 1)
        XCTAssertTrue(stopped.cancelled)
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, [5_000_000_000])
        XCTAssertEqual(stopped.trace, ["checkIn:1", "sleep.enter",
                                       "cancellation.requests:3", "sleep.cancel"])
        XCTAssertEqual(failures, 0)
    }

    func testCancellationBeforeSleeperRegistrationStopsWithoutAnotherCheckInOrFailure() async {
        let blocked = expectation(description: "Sleeper held before throwing continuation registration")
        let cancelled = expectation(description: "Cancellation remembered before registration")
        let entered = expectation(description: "Late continuation immediately receives cancellation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered, beforeRegistration: blocked,
                                          cancellationObserved: cancelled)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Early sleep cancellation must not become a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        // All waits are event barriers; their timeouts only detect deadlocks.
        await fulfillment(of: [blocked], timeout: 2)
        let before = await sleeper.snapshot()
        XCTAssertTrue(before.registrationBlocked)
        XCTAssertFalse(before.suspended)
        XCTAssertFalse(before.cancelled)
        XCTAssertEqual(before.checkIns, 1)
        XCTAssertEqual(before.sleeps, [5_000_000_000])

        task.cancel()
        await fulfillment(of: [cancelled], timeout: 2)
        let remembered = await sleeper.snapshot()
        XCTAssertTrue(remembered.cancelled)
        XCTAssertTrue(remembered.registrationBlocked)
        XCTAssertFalse(remembered.suspended)
        XCTAssertEqual(remembered.checkIns, 1)
        XCTAssertEqual(remembered.trace, ["checkIn:1", "sleep.enter",
                                          "registration.blocked", "sleep.cancel"])

        // Only now permit registration. The stored cancellation must resume
        // this new continuation immediately, without another cancellation.
        await sleeper.releaseRegistration()
        await fulfillment(of: [entered, finished], timeout: 2, enforceOrder: true)
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, [5_000_000_000])
        XCTAssertFalse(stopped.suspended)
        XCTAssertFalse(stopped.registrationBlocked)
        XCTAssertEqual(stopped.trace, ["checkIn:1", "sleep.enter", "registration.blocked",
                                       "sleep.cancel", "registration.release", "registration.cancelled"])
        XCTAssertEqual(failures, 0)
    }

    func testCancellationWhileSleepingStopsWithoutAnotherCheckInOrFailure() async {
        let entered = expectation(description: "Cancellation-aware sleeper installed its continuation")
        let finished = expectation(description: "Loop exited with cancellation")
        let sleeper = CancellationSleeper(entered: entered)
        var failures = 0
        let loop = SyncLoop(checkIn: { await sleeper.checkIn() }, onFailure: { _ in
            failures += 1
            XCTFail("Sleep cancellation must not be reported as a check-in failure")
        }, jitter: { 1.0 }, sleep: { try await sleeper.sleep($0) })
        let task = Task {
            defer { finished.fulfill() }
            do {
                try await loop.run()
                XCTFail("Loop must throw cancellation")
            } catch is CancellationError {
                // This must propagate out of the loop's sleeper, not onFailure.
            } catch {
                XCTFail("Unexpected loop error: \(error)")
            }
        }
        defer { task.cancel() }

        // These timeouts only guard against deadlocks. Progress comes from
        // continuation registration and task cancellation, never a timer.
        await fulfillment(of: [entered], timeout: 2)
        let blocked = await sleeper.snapshot()
        XCTAssertEqual(blocked.checkIns, 1)
        XCTAssertEqual(blocked.sleeps, [5_000_000_000])
        XCTAssertTrue(blocked.suspended)
        XCTAssertEqual(blocked.trace, ["checkIn:1", "sleep.enter"])

        task.cancel()
        await fulfillment(of: [finished], timeout: 2)
        let stopped = await sleeper.snapshot()
        XCTAssertEqual(stopped.checkIns, 1)
        XCTAssertEqual(stopped.sleeps, [5_000_000_000])
        XCTAssertFalse(stopped.suspended)
        XCTAssertEqual(stopped.trace, ["checkIn:1", "sleep.enter", "sleep.cancel"])
        XCTAssertEqual(failures, 0)
    }

    private actor GatedSleeper {
        struct Snapshot: Sendable {
            let checkIns: Int
            let sleeps: [UInt64]
            let firstSleepCompleted: Bool
            let hasSuspendedSleeper: Bool
            let advancedBeforeCompletion: Bool
            let trace: [String]
        }
        let entered: XCTestExpectation
        private var continuation: CheckedContinuation<Void, Never>?
        private var released = false
        private var checkIns = 0
        private var sleeps: [UInt64] = []
        private var firstSleepCompleted = false
        private var advancedBeforeCompletion = false
        private var trace: [String] = []

        init(entered: XCTestExpectation) { self.entered = entered }
        func checkIn() -> Int {
            checkIns += 1
            if checkIns > 1 && !firstSleepCompleted { advancedBeforeCompletion = true }
            trace.append("checkIn:\(checkIns)")
            return 5
        }
        func sleep(_ nanoseconds: UInt64) async throws {
            sleeps.append(nanoseconds)
            trace.append("sleep.enter:\(sleeps.count)")
            guard sleeps.count == 1 else { throw TestError.finished }
            await withCheckedContinuation { waiting in
                if released { waiting.resume() }
                else { continuation = waiting }
                // Signal only after installing the gate, never before.
                entered.fulfill()
            }
            firstSleepCompleted = true
            trace.append("sleep.complete:1")
        }
        func release() {
            trace.append("gate.release")
            released = true
            let waiting = continuation
            continuation = nil
            waiting?.resume()
        }
        func snapshot() -> Snapshot {
            Snapshot(checkIns: checkIns, sleeps: sleeps, firstSleepCompleted: firstSleepCompleted,
                     hasSuspendedSleeper: continuation != nil,
                     advancedBeforeCompletion: advancedBeforeCompletion, trace: trace)
        }
    }

    func testRunLoopWaitsForSleeperCompletionBeforeNextCheckIn() async {
        let entered = expectation(description: "First sleeper installed its continuation")
        let finished = expectation(description: "Loop stopped at its second sleeper")
        let gate = GatedSleeper(entered: entered)
        let loop = SyncLoop(checkIn: { await gate.checkIn() },
                            onFailure: { _ in XCTFail("Sleeper termination must not become a check-in failure") },
                            jitter: { 1.0 }, sleep: { try await gate.sleep($0) })
        let task = Task {
            do { try await loop.run(); XCTFail("Second sleeper must stop the loop") }
            catch TestError.finished {} catch { XCTFail("Unexpected loop error: \(error)") }
            finished.fulfill()
        }
        defer { task.cancel() }
        // Timeouts are deadlock guards, not the mechanism for advancing the loop.
        // There is no timed negative expectation, Task.sleep, or yield polling.
        await fulfillment(of: [entered], timeout: 2)
        let blocked = await gate.snapshot()
        XCTAssertEqual(blocked.checkIns, 1)
        XCTAssertEqual(blocked.sleeps, [5_000_000_000])
        XCTAssertTrue(blocked.hasSuspendedSleeper)
        XCTAssertFalse(blocked.firstSleepCompleted)
        XCTAssertFalse(blocked.advancedBeforeCompletion)
        XCTAssertEqual(blocked.trace, ["checkIn:1", "sleep.enter:1"])

        await gate.release()
        await fulfillment(of: [finished], timeout: 2)
        let resumed = await gate.snapshot()
        XCTAssertEqual(resumed.checkIns, 2)
        XCTAssertEqual(resumed.sleeps, [5_000_000_000, 5_000_000_000])
        XCTAssertTrue(resumed.firstSleepCompleted)
        XCTAssertFalse(resumed.hasSuspendedSleeper)
        XCTAssertFalse(resumed.advancedBeforeCompletion)
        XCTAssertEqual(resumed.trace, ["checkIn:1", "sleep.enter:1", "gate.release",
                                      "sleep.complete:1", "checkIn:2", "sleep.enter:2"])
    }

    func testRunLoopSleepsForEachAcknowledgedIntervalBeforeNextCheckIn() async {
        let intervals = [5, 30, 300]
        var calls = 0
        var sleeps: [UInt64] = []
        var trace: [String] = []
        var failures = 0
        let loop = SyncLoop(checkIn: {
            guard calls < intervals.count else { throw TestError.unexpectedCheckIn }
            let interval = intervals[calls]
            calls += 1
            trace.append("ack:\(interval)")
            return interval
        }, onFailure: { _ in failures += 1 }, jitter: {
            trace.append("jitter")
            return 1.0  // Neutralize randomness, not interval selection or conversion.
        }, sleep: { nanoseconds in
            sleeps.append(nanoseconds)
            trace.append("sleep:\(nanoseconds)")
            // Stop the real loop from the fake sleeper after three full cycles.
            if sleeps.count >= intervals.count { throw TestError.finished }
        })
        do {
            try await loop.run()
            XCTFail("Recording sleeper should terminate the test loop")
        } catch TestError.finished {} catch { XCTFail("Unexpected loop error: \(error)") }
        XCTAssertEqual(calls, 3)
        XCTAssertEqual(failures, 0)
        XCTAssertEqual(sleeps, [5_000_000_000, 30_000_000_000, 300_000_000_000])
        XCTAssertEqual(trace, ["ack:5", "jitter", "sleep:5000000000",
                               "ack:30", "jitter", "sleep:30000000000",
                               "ack:300", "jitter", "sleep:300000000000"])
    }

    func testRunLoopAppliesInjectedJitterToAcknowledgedInterval() async {
        let multipliers = [0.9, 1.1]
        var calls = 0
        var sleeps: [UInt64] = []
        let loop = SyncLoop(checkIn: {
            calls += 1
            return 5
        }, onFailure: { _ in XCTFail("Sleeper error must not become a check-in failure") }, jitter: {
            multipliers[min(sleeps.count, multipliers.count - 1)]
        }, sleep: {
            sleeps.append($0)
            if sleeps.count >= multipliers.count { throw TestError.finished }
        })
        do { try await loop.run(); XCTFail("Loop should stop") }
        catch TestError.finished {} catch { XCTFail("Unexpected error: \(error)") }
        XCTAssertEqual(calls, 2)
        XCTAssertEqual(sleeps, [4_500_000_000, 5_500_000_000])
    }

    func testSuccessUsesAcknowledgedIntervalAndResetsFailureBackoff() async {
        let results: [Result<Int, TestError>] = [.failure(.offline), .failure(.offline),
            .success(300), .failure(.offline), .success(5)]
        var calls = 0
        var failures = 0
        var sleeps: [UInt64] = []
        let loop = SyncLoop(checkIn: {
            guard calls < results.count else { throw TestError.unexpectedCheckIn }
            let result = results[calls]; calls += 1
            return try result.get()
        }, onFailure: { _ in failures += 1 }, jitter: { 1.0 }, sleep: {
            sleeps.append($0)
            if sleeps.count >= results.count { throw TestError.finished }
        })
        do { try await loop.run(); XCTFail("Loop should stop") }
        catch TestError.finished {} catch { XCTFail("Unexpected error: \(error)") }
        XCTAssertEqual(calls, 5)
        XCTAssertEqual(failures, 3)
        XCTAssertEqual(sleeps, [2_000_000_000, 4_000_000_000, 300_000_000_000,
                                2_000_000_000, 5_000_000_000])
    }

    func testOnceDoesNotJitterOrSleepAfterSuccess() async throws {
        var calls = 0
        let loop = SyncLoop(checkIn: { calls += 1; return 300 },
                            onFailure: { _ in XCTFail("Successful check-in reported failure") },
                            jitter: { XCTFail("Once must not draw jitter"); return 1.0 },
                            sleep: { _ in XCTFail("Once must not sleep"); throw TestError.finished })
        try await loop.run(once: true)
        XCTAssertEqual(calls, 1)
    }

    func testOnceReportsAndRethrowsFailureWithoutSleeping() async {
        var calls = 0
        var failures = 0
        let loop = SyncLoop(checkIn: { calls += 1; throw TestError.offline },
                            onFailure: { _ in failures += 1 },
                            jitter: { XCTFail("Failed once must not draw jitter"); return 1.0 },
                            sleep: { _ in XCTFail("Failed once must not sleep"); throw TestError.finished })
        do { try await loop.run(once: true); XCTFail("Once must rethrow the check-in error") }
        catch TestError.offline {} catch { XCTFail("Unexpected error: \(error)") }
        XCTAssertEqual(calls, 1)
        XCTAssertEqual(failures, 1)
    }
}
