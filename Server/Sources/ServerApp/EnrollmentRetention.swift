import Fluent
import SQLKit
import Vapor

struct IndexExpiredEnrollmentTokens: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE INDEX IF NOT EXISTS enrollment_tokens_expired_unconsumed_idx
            ON enrollment_tokens (expires_at)
            WHERE consumed_at IS NULL
            """).run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP INDEX IF EXISTS enrollment_tokens_expired_unconsumed_idx").run()
    }
}

enum EnrollmentRetention {
    /// Expired unused tokens are no longer valid and can be removed. Consumed
    /// rows stay while enrollment retries may need their device association.
    static func pruneExpired(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DELETE FROM enrollment_tokens WHERE consumed_at IS NULL AND expires_at <= now()").run()
    }

    /// A revoked or deleted device cannot resume enrollment, so its consumed
    /// enrollment hash and label no longer need to be retained.
    static func removeRetryState(deviceID: UUID, on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DELETE FROM enrollment_tokens WHERE device_id = \(bind: deviceID)").run()
    }
}
