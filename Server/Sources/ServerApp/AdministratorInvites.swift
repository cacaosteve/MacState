import Fluent
import SQLKit
import Vapor

final class AdministratorInvite: Model, @unchecked Sendable {
    static let schema = "administrator_invites"
    @ID(key: .id) var id: UUID?
    @Field(key: "email") var email: String
    @Field(key: "role") var role: String
    @Field(key: "token_hash") var tokenHash: String
    @Field(key: "created_by") var createdBy: UUID
    @Field(key: "created_at") var createdAt: Date
    @Field(key: "expires_at") var expiresAt: Date
    @OptionalField(key: "consumed_at") var consumedAt: Date?
    @OptionalField(key: "revoked_at") var revokedAt: Date?
    init() {}
    init(email: String, tokenHash: String, createdBy: UUID, expiresAt: Date, role: String = "administrator") {
        id = UUID(); self.email = email; self.role = role; self.tokenHash = tokenHash; self.createdBy = createdBy
        createdAt = Date(); self.expiresAt = expiresAt
    }
}

struct CreateAdministratorInvites: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("CREATE UNIQUE INDEX IF NOT EXISTS administrators_email_casefold_unique ON administrators (lower(email))").run()
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS administrator_invites (
              id UUID PRIMARY KEY,
              email TEXT NOT NULL,
              role TEXT NOT NULL DEFAULT 'administrator' CHECK (role IN ('administrator', 'viewer')),
              token_hash CHAR(64) NOT NULL UNIQUE,
              created_by UUID NOT NULL REFERENCES administrators(id) ON DELETE RESTRICT,
              created_at TIMESTAMPTZ NOT NULL,
              expires_at TIMESTAMPTZ NOT NULL,
              consumed_at TIMESTAMPTZ,
              revoked_at TIMESTAMPTZ
            )
            """).run()
        try await sql.raw("""
            CREATE UNIQUE INDEX IF NOT EXISTS administrator_invites_active_email_unique
            ON administrator_invites (lower(email)) WHERE consumed_at IS NULL AND revoked_at IS NULL
            """).run()
        try await sql.raw("CREATE INDEX IF NOT EXISTS administrator_invites_created_at_idx ON administrator_invites (created_at DESC)").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE administrator_invites").run()
        try await sql.raw("DROP INDEX IF EXISTS administrators_email_casefold_unique").run()
    }
}

struct AdministratorInviteSummary {
    let id: UUID
    let email: String
    let role: String
    let createdAt: Date
    let expiresAt: Date
    let consumedAt: Date?
    let revokedAt: Date?
    let createdByEmail: String
    var isActive: Bool { consumedAt == nil && revokedAt == nil && expiresAt > Date() }
}

enum AdministratorInvites {
    static let lifetime: TimeInterval = 24 * 60 * 60
    static let retentionDays = 365

    static func prune(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            DELETE FROM administrator_invites
            WHERE created_at < now() - (\(bind: retentionDays) * interval '1 day')
              AND (consumed_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= now())
            """).run()
    }

    static func recent(on db: Database) async throws -> [AdministratorInviteSummary] {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let rows = try await sql.raw("""
            SELECT i.id, i.email, i.role, i.created_at, i.expires_at, i.consumed_at, i.revoked_at, a.email AS created_by_email
            FROM administrator_invites i JOIN administrators a ON a.id = i.created_by
            ORDER BY i.created_at DESC, i.id DESC LIMIT 100
            """).all()
        return try rows.map { row in
            AdministratorInviteSummary(id: try row.decode(column: "id", as: UUID.self),
                email: try row.decode(column: "email", as: String.self),
                role: try row.decode(column: "role", as: String.self),
                createdAt: try row.decode(column: "created_at", as: Date.self),
                expiresAt: try row.decode(column: "expires_at", as: Date.self),
                consumedAt: try row.decode(column: "consumed_at", as: Date?.self),
                revokedAt: try row.decode(column: "revoked_at", as: Date?.self),
                createdByEmail: try row.decode(column: "created_by_email", as: String.self))
        }
    }
}
