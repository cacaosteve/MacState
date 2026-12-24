import Foundation

// Service confines this object to one serial queue for startup, timer, and XPC.
public final class Reconciler {
    private let store: any StateStore
    private var events: [Event] = []
    public init(store: any StateStore) { self.store = store }
    public func status(version: Int = Contract.version) -> Report {
        guard version == Contract.version else { return Report(error: "Unsupported protocol version") }
        do { return Report(observation: try store.inspect(), events: events) }
        catch { return Report(error: String(describing: error), events: events) }
    }
    public func reconcile(version: Int = Contract.version, trigger: String) -> Report {
        guard version == Contract.version else { return Report(error: "Unsupported protocol version") }
        var before: Observation?
        var after: Observation?
        var stage = OperationStage.inspection
        var replacementCommitted = false
        do {
            let initial = try store.inspect()
            before = initial
            if !initial.compliant {
                stage = .preflight
                try store.repair()
                replacementCommitted = true
            }
            stage = .verification
            let verified = try store.inspect()
            after = verified
            guard verified.compliant else { throw StateError.message("Post-repair verification failed") }
            record(trigger, initial.compliant ? "unchanged" : "repaired", initial.reasons,
                   before: before, after: after)
            return Report(observation: after, repaired: !initial.compliant, events: events)
        } catch {
            let failure = (error as? OperationFailure).map {
                // An inspection error during verification belongs to verification.
                OperationFailure(stage: stage == .verification ? .verification : $0.stage,
                    message: $0.message, replacementCommitted: replacementCommitted || $0.replacementCommitted,
                    metadata: $0.metadata)
            } ?? OperationFailure(stage: stage, message: String(describing: error),
                                  replacementCommitted: replacementCommitted)
            var afterInspectionError: String?
            // After a repair attempt, collect actual state even when the operation failed.
            // Preserve an already captured noncompliant verification observation.
            if stage != .inspection && after == nil {
                do { after = try store.inspect() }
                catch { afterInspectionError = String(describing: error) }
            }
            record(trigger, "error", [failure.description], before: before, after: after,
                   failure: failure, afterInspectionError: afterInspectionError)
            return Report(observation: after, error: failure.description, events: events)
        }
    }
    private func record(_ trigger: String, _ outcome: String, _ details: [String],
                        before: Observation?, after: Observation?,
                        failure: OperationFailure? = nil, afterInspectionError: String? = nil) {
        events.append(Event(id: UUID(), time: Date(), trigger: trigger, outcome: outcome, details: details,
                            before: before, after: after, failure: failure,
                            afterInspectionError: afterInspectionError))
        if events.count > 100 { events.removeFirst(events.count - 100) }
    }
}
