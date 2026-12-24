import Fluent
import SQLKit
import Vapor
import Crypto

struct CreateAlertNotificationOutbox: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE alert_notification_cursor (
              id SMALLINT PRIMARY KEY CHECK (id = 1),
              fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
              updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """).run()
        try await sql.raw("""
            CREATE TABLE alert_notification_outbox (
              id BIGSERIAL PRIMARY KEY,
              event_id UUID NOT NULL UNIQUE,
              fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
              affected_count INTEGER NOT NULL CHECK (affected_count >= 0),
              created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
              attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
              next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
              claimed_at TIMESTAMPTZ,
              delivered_at TIMESTAMPTZ,
              last_error TEXT
            )
            """).run()
        try await sql.raw("CREATE INDEX alert_notification_outbox_pending_idx ON alert_notification_outbox (next_attempt_at, id) WHERE delivered_at IS NULL").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE IF EXISTS alert_notification_outbox").run()
        try await sql.raw("DROP TABLE IF EXISTS alert_notification_cursor").run()
    }
}

struct AddAlertNotificationTestEvents: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE alert_notification_outbox ADD COLUMN is_test BOOLEAN NOT NULL DEFAULT false").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE alert_notification_outbox DROP COLUMN is_test").run()
    }
}

struct AlertWebhookConfiguration: Sendable {
    let url: URI
    let secret: String

    static func load() throws -> AlertWebhookConfiguration? {
        let configuredURL = try SecretConfiguration.environment("ALERT_WEBHOOK_URL")
        let rawURL = configuredURL.flatMap { $0.isEmpty ? nil : $0 }
        guard let rawURL else {
            if let directSecret = Environment.get("ALERT_WEBHOOK_SECRET"), !directSecret.isEmpty {
                throw Abort(.internalServerError, reason: "Alert webhook configuration must include an HTTPS URL and a secret of at least 32 bytes")
            }
            return nil
        }
        let configuredSecret = try SecretConfiguration.environment("ALERT_WEBHOOK_SECRET")
        guard let rawSecret = configuredSecret.flatMap({ $0.isEmpty ? nil : $0 }) else {
            throw Abort(.internalServerError, reason: "Alert webhook configuration must include an HTTPS URL and a secret of at least 32 bytes")
        }
        let allowLoopbackHTTP = Environment.get("ALERT_WEBHOOK_ALLOW_LOOPBACK_HTTP") == "1" && Environment.get("VAPOR_ENV") != "production"
        return try validated(url: rawURL, secret: rawSecret, allowLoopbackHTTP: allowLoopbackHTTP)
    }

    static func validated(url rawURL: String, secret rawSecret: String,
                          allowLoopbackHTTP: Bool = false) throws -> AlertWebhookConfiguration {
        let scheme = URL(string: rawURL)?.scheme?.lowercased()
        let host = URL(string: rawURL)?.host?.lowercased()
        let secure = scheme == "https"
        let allowedDevelopmentHTTP = allowLoopbackHTTP && scheme == "http" && ["localhost", "127.0.0.1", "::1"].contains(host ?? "")
        guard (32...4096).contains(rawSecret.utf8.count), !rawSecret.utf8.contains(0),
              let parsed = URL(string: rawURL),
              parsed.host != nil, secure || allowedDevelopmentHTTP,
              parsed.user == nil, parsed.password == nil, parsed.fragment == nil,
              rawURL.utf8.count <= 2048 else {
            throw Abort(.internalServerError, reason: "Alert webhook configuration must include an HTTPS URL and a secret of at least 32 bytes")
        }
        return AlertWebhookConfiguration(url: URI(string: rawURL), secret: rawSecret)
    }

    func signature(timestamp: String, body: Data) -> String {
        let message = Data(timestamp.utf8) + Data(".".utf8) + body
        let code = HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: Data(secret.utf8)))
        return Data(code).map { String(format: "%02x", $0) }.joined()
    }
}

private struct AlertWebhookPayload: Encodable {
    let event: String
    let test: Bool
    let eventID: UUID
    let occurredAt: Date
    let affectedDevices: Int
    let fingerprint: String
    let dashboardURL: String
}

struct PendingAlertDelivery {
    let id: Int64
    let eventID: UUID
    let fingerprint: String
    let affectedCount: Int
    let createdAt: Date
    let attemptCount: Int
    let isTest: Bool
}

struct AlertWebhookStatus: Content {
    let enabled: Bool
    let pending: Int
    let lastDeliveredAt: Date?
    let lastAttemptFailed: Bool
    let lastAttemptError: String?
}

struct AlertNotificationHistoryEntry {
    let eventID: UUID
    let affectedCount: Int
    let createdAt: Date
    let attemptCount: Int
    let deliveredAt: Date?
    let lastAttemptFailed: Bool
    let lastAttemptError: String?
    let isTest: Bool
}

enum AlertDeliveryResult: Equatable {
    case delivered
    case httpFailure(Int)
    case transportFailure
    case payloadEncodingFailure

    var storedError: String? {
        switch self {
        case .delivered: return nil
        case .httpFailure(let status) where (100...599).contains(status): return "http_status_\(status)"
        case .httpFailure, .transportFailure: return "transport_failure"
        case .payloadEncodingFailure: return "payload_encoding_failure"
        }
    }
}

enum AlertWebhookWorkerStage: String, CaseIterable {
    case loadPolicy = "load_policy"
    case computeSummary = "compute_summary"
    case captureChanges = "capture_changes"
    case claimDelivery = "claim_delivery"
    case persistDelivery = "persist_delivery"
}

enum AlertDeliveryFailure {
    static func message(for storedError: String?) -> String {
        guard let storedError else { return "Delivery failed" }
        if storedError == "transport_failure" { return "Could not connect or complete TLS" }
        if storedError == "payload_encoding_failure" { return "Could not encode the event" }
        if storedError == "delivery failed" { return "Delivery failed" } // Legacy outbox rows.
        if storedError.hasPrefix("http_status_"), let status = Int(storedError.dropFirst("http_status_".count)), (100...599).contains(status) {
            return "Receiver returned HTTP \(status)"
        }
        return "Delivery failed"
    }
}

enum AlertNotificationStore {
    static func capture(_ summary: FleetAlertPage, on db: Database) async throws {
        try await db.transaction { transaction in
            guard let sql = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            let lock = try await sql.raw("SELECT pg_try_advisory_xact_lock(hashtextextended('macstate-alert-webhook-capture', 0)) AS locked").first()
            guard try lock?.decode(column: "locked", as: Bool.self) == true else { return }
            _ = try await sql.raw("DELETE FROM alert_notification_outbox WHERE delivered_at < now() - INTERVAL '30 days'").run()
            let current = try await sql.raw("SELECT fingerprint FROM alert_notification_cursor WHERE id = 1 FOR UPDATE").first()
            guard let current else {
                _ = try await sql.raw("INSERT INTO alert_notification_cursor (id, fingerprint) VALUES (1, \(bind: summary.fingerprint))").run()
                return // Establish a baseline; enabling delivery must not send a startup flood.
            }
            let oldFingerprint = try current.decode(column: "fingerprint", as: String.self)
            guard oldFingerprint != summary.fingerprint else { return }
            let eventID = UUID()
            let coalesced = try await sql.raw("""
                UPDATE alert_notification_outbox
                SET event_id = \(bind: eventID), fingerprint = \(bind: summary.fingerprint),
                    affected_count = \(bind: summary.total), created_at = now(), attempt_count = 0,
                    next_attempt_at = now()
                WHERE id = (SELECT id FROM alert_notification_outbox
                            WHERE delivered_at IS NULL AND claimed_at IS NULL AND NOT is_test ORDER BY id DESC LIMIT 1)
                RETURNING id
                """).all()
            if coalesced.isEmpty {
                _ = try await sql.raw("""
                INSERT INTO alert_notification_outbox (event_id, fingerprint, affected_count)
                VALUES (\(bind: eventID), \(bind: summary.fingerprint), \(bind: summary.total))
                """).run()
            }
            _ = try await sql.raw("UPDATE alert_notification_cursor SET fingerprint = \(bind: summary.fingerprint), updated_at = now() WHERE id = 1").run()
        }
    }

    static func queueTest(_ summary: FleetAlertPage, on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        _ = try await sql.raw("""
            INSERT INTO alert_notification_outbox (event_id, fingerprint, affected_count, is_test)
            VALUES (\(bind: UUID()), \(bind: summary.fingerprint), \(bind: summary.total), true)
            """).run()
    }

    static func claim(on db: Database, now: Date = Date()) async throws -> PendingAlertDelivery? {
        try await db.transaction { transaction in
            guard let sql = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            guard let row = try await sql.raw("""
                SELECT id, event_id, fingerprint, affected_count, created_at, attempt_count, is_test
                FROM alert_notification_outbox
                WHERE delivered_at IS NULL AND next_attempt_at <= \(bind: now)
                  AND (claimed_at IS NULL OR claimed_at < \(bind: now.addingTimeInterval(-300)))
                ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED
                """).first() else { return nil }
            let id = try row.decode(column: "id", as: Int64.self)
            let attempts = try row.decode(column: "attempt_count", as: Int.self) + 1
            let delay = min(300, 5 * (1 << min(attempts - 1, 6)))
            _ = try await sql.raw("UPDATE alert_notification_outbox SET claimed_at = \(bind: now), attempt_count = \(bind: attempts), next_attempt_at = \(bind: now.addingTimeInterval(TimeInterval(delay))) WHERE id = \(bind: id)").run()
            return PendingAlertDelivery(id: id,
                eventID: try row.decode(column: "event_id", as: UUID.self),
                fingerprint: try row.decode(column: "fingerprint", as: String.self),
                affectedCount: try row.decode(column: "affected_count", as: Int.self),
                createdAt: try row.decode(column: "created_at", as: Date.self), attemptCount: attempts,
                isTest: try row.decode(column: "is_test", as: Bool.self))
        }
    }

    static func finish(_ delivery: PendingAlertDelivery, result: AlertDeliveryResult, on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        if result == .delivered {
            _ = try await sql.raw("UPDATE alert_notification_outbox SET delivered_at = now(), claimed_at = NULL, last_error = NULL WHERE id = \(bind: delivery.id) AND event_id = \(bind: delivery.eventID) AND delivered_at IS NULL").run()
        } else {
            guard let error = result.storedError else { throw Abort(.internalServerError) }
            _ = try await sql.raw("UPDATE alert_notification_outbox SET claimed_at = NULL, last_error = \(bind: error) WHERE id = \(bind: delivery.id) AND event_id = \(bind: delivery.eventID) AND delivered_at IS NULL").run()
        }
    }

    static func status(on db: Database, enabled: Bool) async throws -> AlertWebhookStatus {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let row = try await sql.raw("""
            SELECT count(*) FILTER (WHERE delivered_at IS NULL) AS pending,
                   max(delivered_at) AS last_delivered,
                   (SELECT last_error FROM alert_notification_outbox
                    WHERE delivered_at IS NULL AND last_error IS NOT NULL ORDER BY id DESC LIMIT 1) AS last_error
            FROM alert_notification_outbox
            """).first()
        let lastError = try row?.decode(column: "last_error", as: String?.self)
        return AlertWebhookStatus(enabled: enabled,
            pending: try row?.decode(column: "pending", as: Int.self) ?? 0,
            lastDeliveredAt: try row?.decode(column: "last_delivered", as: Date?.self),
            lastAttemptFailed: lastError != nil, lastAttemptError: lastError)
    }

    static func recent(on db: Database) async throws -> [AlertNotificationHistoryEntry] {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let rows = try await sql.raw("""
            SELECT event_id, affected_count, created_at, attempt_count, delivered_at, last_error, is_test
            FROM alert_notification_outbox ORDER BY id DESC LIMIT 100
            """).all()
        return try rows.map { row in
            AlertNotificationHistoryEntry(eventID: try row.decode(column: "event_id", as: UUID.self),
                affectedCount: try row.decode(column: "affected_count", as: Int.self),
                createdAt: try row.decode(column: "created_at", as: Date.self),
                attemptCount: try row.decode(column: "attempt_count", as: Int.self),
                deliveredAt: try row.decode(column: "delivered_at", as: Date?.self),
                lastAttemptFailed: try row.decode(column: "last_error", as: String?.self) != nil,
                lastAttemptError: try row.decode(column: "last_error", as: String?.self),
                isTest: try row.decode(column: "is_test", as: Bool.self))
        }
    }
}

final class AlertWebhookWorker: LifecycleHandler, @unchecked Sendable {
    private let configuration: AlertWebhookConfiguration?
    private let dashboardURL: String
    private let pollInterval: Int
    private var task: Task<Void, Never>?

    init(configuration: AlertWebhookConfiguration?, dashboardURL: String, pollInterval: Int = 30) {
        self.configuration = configuration
        self.dashboardURL = dashboardURL
        self.pollInterval = pollInterval
    }

    func didBoot(_ app: Application) throws {
        guard let configuration else { return }
        task = Task {
            while !Task.isCancelled {
                var stage = AlertWebhookWorkerStage.loadPolicy
                do {
                    let policy = try await PosturePolicy.current(on: app.db)
                    stage = .computeSummary
                    let summary = try await fleetAlerts(on: app.db, policy: policy, page: 1)
                    stage = .captureChanges
                    try await AlertNotificationStore.capture(summary, on: app.db)
                    stage = .claimDelivery
                    if let delivery = try await AlertNotificationStore.claim(on: app.db) {
                        let result = await send(delivery, configuration: configuration, client: app.client)
                        stage = .persistDelivery
                        try await AlertNotificationStore.finish(delivery, result: result, on: app.db)
                        if result != .delivered {
                            app.logger.warning("Alert webhook delivery failed; event will retry", metadata: [
                                "event_id": .string(delivery.eventID.uuidString),
                                "attempt": .string(String(delivery.attemptCount)),
                                "failure_category": .string(result.storedError ?? "delivery_failure")
                            ])
                        }
                    }
                } catch {
                    app.logger.error("Alert webhook monitor failed; it will retry", metadata: [
                        "stage": .string(stage.rawValue)
                    ])
                }
                do { try await Task.sleep(for: .seconds(pollInterval)) } catch { break }
            }
        }
    }

    func shutdown(_ app: Application) {
        task?.cancel()
        task = nil
    }

    private func send(_ delivery: PendingAlertDelivery, configuration: AlertWebhookConfiguration, client: Client) async -> AlertDeliveryResult {
        let payload = AlertWebhookPayload(event: delivery.isTest ? "fleet.alerts.test" : "fleet.alerts.changed",
            test: delivery.isTest, eventID: delivery.eventID,
            occurredAt: delivery.createdAt, affectedDevices: delivery.affectedCount,
            fingerprint: delivery.fingerprint, dashboardURL: dashboardURL)
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601; encoder.outputFormatting = [.sortedKeys]
        guard let body = try? encoder.encode(payload) else { return .payloadEncodingFailure }
        let timestamp = String(Int(Date().timeIntervalSince1970))
        do {
            let response = try await client.post(configuration.url) { request in
                request.timeout = .seconds(10)
                request.headers.contentType = .json
                request.headers.add(name: "X-MacState-Event-ID", value: delivery.eventID.uuidString)
                request.headers.add(name: "X-MacState-Timestamp", value: timestamp)
                request.headers.add(name: "X-MacState-Signature", value: "sha256=" + configuration.signature(timestamp: timestamp, body: body))
                request.headers.add(name: "Idempotency-Key", value: delivery.eventID.uuidString)
                request.body = .init(data: body)
            }
            return (200..<300).contains(response.status.code) ? .delivered : .httpFailure(Int(response.status.code))
        } catch { return .transportFailure }
    }
}
