import Fluent
import SQLKit
import Vapor

enum AdministratorMFARequirementError: Equatable {
    case noActiveAdministrators
    case administratorsWithoutMFA(Int)
    case pendingAdministratorInvites(Int)
}

final class AdministratorMFAPolicy: Model, @unchecked Sendable {
    static let schema = "administrator_mfa_policy"
    static let singletonID = UUID(uuidString: "00000000-0000-0000-0000-000000000002")!

    @ID(custom: "id", generatedBy: .user) var id: UUID?
    @Field(key: "required") var required: Bool

    init() {}

    init(required: Bool) {
        id = Self.singletonID
        self.required = required
    }

    static func enableError(activeAdministrators: Int, mfaEnabledAdministrators: Int,
                            activeAdministratorInvites: Int) -> AdministratorMFARequirementError? {
        guard activeAdministrators > 0 else { return .noActiveAdministrators }
        guard mfaEnabledAdministrators == activeAdministrators else {
            return .administratorsWithoutMFA(activeAdministrators - mfaEnabledAdministrators)
        }
        guard activeAdministratorInvites == 0 else {
            return .pendingAdministratorInvites(activeAdministratorInvites)
        }
        return nil
    }

    static func current(on db: Database, lock: Bool = false) async throws -> AdministratorMFAPolicy {
        if lock {
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM administrator_mfa_policy WHERE id = \(bind: singletonID) FOR UPDATE").all()
        }
        guard let policy = try await find(singletonID, on: db) else { throw Abort(.internalServerError) }
        return policy
    }

    static func setRequired(_ required: Bool, by actorID: UUID, on db: Database) async throws {
        try await db.transaction { transaction in
            guard let sql = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            try await AdministratorAccess.lock(sql)
            let policy = try await current(on: transaction, lock: true)
            guard let actor = try await Administrator.find(actorID, on: transaction), actor.disabledAt == nil else {
                throw Abort(.unauthorized)
            }
            guard actor.role == "administrator" else { throw Abort(.forbidden) }
            guard policy.required != required else { return }

            if required {
                let counts = try await sql.raw("""
                    SELECT count(*) FILTER (WHERE role = 'administrator' AND disabled_at IS NULL) AS active_admins,
                           count(*) FILTER (WHERE role = 'administrator' AND disabled_at IS NULL AND mfa_enabled_at IS NOT NULL) AS mfa_admins
                    FROM administrators
                    """).first()
                let activeAdmins = Int(try counts?.decode(column: "active_admins", as: Int64.self) ?? 0)
                let mfaAdmins = Int(try counts?.decode(column: "mfa_admins", as: Int64.self) ?? 0)
                let activeInvites = try await sql.raw("""
                    SELECT count(*) AS count FROM administrator_invites
                    WHERE role = 'administrator' AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now()
                    """).first()?.decode(column: "count", as: Int64.self) ?? 0
                if let error = enableError(activeAdministrators: activeAdmins,
                    mfaEnabledAdministrators: mfaAdmins, activeAdministratorInvites: Int(activeInvites)) {
                    let reason: String
                    switch error {
                    case .noActiveAdministrators:
                        reason = "At least one active administrator must exist before MFA can be required."
                    case .administratorsWithoutMFA(let count):
                        reason = "Enable MFA for all active administrators before requiring it (\(count) remaining)."
                    case .pendingAdministratorInvites(let count):
                        reason = "Revoke or let active administrator invites expire before requiring MFA (\(count) remaining)."
                    }
                    throw Abort(.conflict, reason: reason)
                }
            }

            policy.required = required
            try await policy.update(on: transaction)
            if required {
                try await sql.raw("""
                    DELETE FROM admin_sessions WHERE admin_id IN (
                      SELECT id FROM administrators WHERE role = 'administrator' AND disabled_at IS NULL
                    )
                    """).run()
                try await sql.raw("""
                    DELETE FROM administrator_login_challenges WHERE admin_id IN (
                      SELECT id FROM administrators WHERE role = 'administrator' AND disabled_at IS NULL
                    )
                    """).run()
            }
            try await AdministratorSecurityAudit.record(required ? "mfa_policy_required" : "mfa_policy_optional",
                targetID: actorID, actorID: actorID, on: transaction)
        }
    }
}

struct CreateAdministratorMFAPolicy: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS administrator_mfa_policy (
              id UUID PRIMARY KEY CHECK (id = '00000000-0000-0000-0000-000000000002'),
              required BOOLEAN NOT NULL DEFAULT FALSE
            )
            """).run()
        try await sql.raw("INSERT INTO administrator_mfa_policy (id, required) VALUES (\(bind: AdministratorMFAPolicy.singletonID), false) ON CONFLICT (id) DO NOTHING").run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE IF EXISTS administrator_mfa_policy").run()
    }
}

struct AddAdministratorMFARequirementAuditActions: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_valid").run()
        try await sql.raw("""
            ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_action_valid
            CHECK (action IN ('disabled', 'enabled', 'role_changed', 'mfa_enabled', 'mfa_disabled', 'recovery_code_used',
                              'mfa_policy_required', 'mfa_policy_optional'))
            """).run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DELETE FROM administrator_access_history WHERE action IN ('mfa_policy_required', 'mfa_policy_optional')").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_valid").run()
        try await sql.raw("""
            ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_action_valid
            CHECK (action IN ('disabled', 'enabled', 'role_changed', 'mfa_enabled', 'mfa_disabled', 'recovery_code_used'))
            """).run()
    }
}
