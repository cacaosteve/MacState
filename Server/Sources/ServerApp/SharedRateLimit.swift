import Fluent
import SQLKit
import Vapor

/// Stores only a digest of the rate-limit identity so client IP addresses are
/// not retained in clear text. PostgreSQL serializes concurrent attempts and
/// makes the limit consistent across server processes.
struct CreateSharedRateLimits: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS request_rate_limits (
              identity_hash TEXT PRIMARY KEY CHECK (identity_hash ~ '^[0-9a-f]{64}$'),
              window_started_at TIMESTAMPTZ NOT NULL,
              request_count INTEGER NOT NULL CHECK (request_count BETWEEN 1 AND 31)
            )
            """).run()
        try await sql.raw("CREATE INDEX IF NOT EXISTS request_rate_limits_window_idx ON request_rate_limits (window_started_at)").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE IF EXISTS request_rate_limits").run()
    }
}

enum SharedLoginLimiter {
    static func allow(_ identity: String, limit: Int = 30, on db: Database) async throws -> Bool {
        guard (1...30).contains(limit), let sql = db as? SQLDatabase else {
            throw Abort(.internalServerError)
        }
        let identityHash = digest(identity)
        let rows = try await sql.raw("""
            INSERT INTO request_rate_limits (identity_hash, window_started_at, request_count)
            VALUES (\(bind: identityHash), now(), 1)
            ON CONFLICT (identity_hash) DO UPDATE SET
              window_started_at = CASE
                WHEN request_rate_limits.window_started_at <= now() - interval '60 seconds' THEN now()
                ELSE request_rate_limits.window_started_at
              END,
              request_count = CASE
                WHEN request_rate_limits.window_started_at <= now() - interval '60 seconds' THEN 1
                ELSE LEAST(request_rate_limits.request_count + 1, 31)
              END
            RETURNING request_count <= \(bind: limit) AS allowed
            """).all()
        guard let row = rows.first else { throw Abort(.internalServerError) }
        let allowed = try row.decode(column: "allowed", as: Bool.self)

        // Opportunistically bound abandoned identities. The predicate is
        // cheap and keeps this small shared table from growing forever.
        if UInt8.random(in: 0...63) == 0 {
            try await sql.raw("DELETE FROM request_rate_limits WHERE window_started_at < now() - interval '1 day'").run()
        }
        return allowed
    }
}
