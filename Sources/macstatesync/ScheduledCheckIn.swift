import Foundation

// launchd can wake the short-lived system job more often than the server's
// requested interval. Pending work is retried; successful work is not sent early.
enum ScheduledCheckIn {
    static func isDue(now: Date, lastCheckIn: Date?, interval: Int?, pending: Bool, retryAfter: Date? = nil) -> Bool {
        if let retryAfter {
            let remaining = retryAfter.timeIntervalSince(now)
            // Persisted retries use at most 256 seconds. A larger remaining
            // interval indicates a backward clock change; do not stall.
            if remaining > 0 && remaining <= 300 { return false }
        }
        if pending { return true }
        guard let lastCheckIn, let interval, (5...300).contains(interval) else { return true }
        let elapsed = now.timeIntervalSince(lastCheckIn)
        // A backwards clock change must not suppress reporting indefinitely.
        guard elapsed >= 0 else { return true }
        return elapsed >= Double(interval)
    }
}
