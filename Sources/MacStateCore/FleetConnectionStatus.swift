import Foundation

struct FleetConnectionStatus: Decodable {
    let serverURL: String
    let deviceID: UUID
    let message: String
    let lastCheckIn: Date?
    let pending: Bool
    // Older agents did not save the server's interval.
    let checkInSeconds: Int?
    // Scheduled reporting persists its backoff across short-lived launches.
    var consecutiveFailures: Int? = nil
    var retryAfter: Date? = nil

    struct ScheduledRetry: Equatable {
        let failures: Int
        // nil means eligible at the next scheduled launch, not an immediate retry.
        let notBefore: Date?
    }

    func scheduledRetry(now: Date = Date()) -> ScheduledRetry? {
        guard let failures = consecutiveFailures, (1...8).contains(failures) else { return nil }
        let delay = retryAfter?.timeIntervalSince(now) ?? 0
        // Match ScheduledCheckIn's response to an expired deadline or clock rollback.
        return ScheduledRetry(failures: failures, notBefore: delay > 0 && delay <= 300 ? retryAfter : nil)
    }

    func summary(now: Date = Date()) -> String {
        guard message == "Connected" else { return message }
        guard let lastCheckIn else { return "Waiting for first check-in" }
        if lastCheckIn.timeIntervalSince(now) > 5 { return "Check Mac date and time" }
        let interval = checkInSeconds.flatMap { (5...300).contains($0) ? $0 : nil } ?? 30
        let staleAfter = max(90, interval * 3)
        return now.timeIntervalSince(lastCheckIn) > Double(staleAfter) ? "Waiting to reconnect" : message
    }

    func guidance(now: Date = Date()) -> String? {
        if message == "Credential rejected or revoked; enroll again" {
            return "The server rejected this device credential. Check its access in the dashboard. To enroll again, disconnect first; this removes any queued snapshot."
        }
        switch summary(now: now) {
        case "Waiting to reconnect": return "No recent successful check-in. Check the server and network, then reconnect if the problem continues. Local enforcement continues offline."
        case "Waiting for first check-in", "Enrolled; waiting for first check-in": return "No successful check-in has been recorded yet. Check the server and network if this persists."
        case "Check Mac date and time": return "The last contact time is in the future. Correct the Mac’s date and time, then check the connection again."
        case "Sync paused": return "Fleet reporting is paused. Start the local demo service to resume reporting."
        default: return nil
        }
    }
}
