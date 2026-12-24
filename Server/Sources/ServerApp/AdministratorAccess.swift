import Fluent
import SQLKit
import Vapor

struct AddAdministratorAccessState: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrators ADD COLUMN IF NOT EXISTS disabled_at TIMESTAMPTZ").run()
        try await sql.raw("ALTER TABLE administrators ADD COLUMN IF NOT EXISTS disabled_by UUID REFERENCES administrators(id) ON DELETE RESTRICT").run()
        try await sql.raw("""
            DO $$ BEGIN
              ALTER TABLE administrators ADD CONSTRAINT administrators_disabled_state_pair
              CHECK ((disabled_at IS NULL) = (disabled_by IS NULL));
            EXCEPTION WHEN duplicate_object THEN NULL;
            END $$
            """).run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrators DROP CONSTRAINT IF EXISTS administrators_disabled_state_pair").run()
        try await sql.raw("ALTER TABLE administrators DROP COLUMN IF EXISTS disabled_by").run()
        try await sql.raw("ALTER TABLE administrators DROP COLUMN IF EXISTS disabled_at").run()
    }
}

struct CreateAdministratorAccessHistory: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS administrator_access_history (
              id BIGSERIAL PRIMARY KEY,
              target_admin_id UUID NOT NULL REFERENCES administrators(id) ON DELETE RESTRICT,
              actor_admin_id UUID NOT NULL REFERENCES administrators(id) ON DELETE RESTRICT,
              action TEXT NOT NULL CHECK (action IN ('disabled', 'enabled')),
              changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """).run()
        try await sql.raw("CREATE INDEX IF NOT EXISTS administrator_access_history_changed_idx ON administrator_access_history (changed_at DESC, id DESC)").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE IF EXISTS administrator_access_history").run()
    }
}

struct AddAdministratorRoles: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrators ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'administrator'").run()
        try await sql.raw("ALTER TABLE administrator_invites ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'administrator'").run()
        for table in ["administrators", "administrator_invites"] {
            try await sql.raw("""
                DO $$ BEGIN
                  ALTER TABLE \(unsafeRaw: table) ADD CONSTRAINT \(unsafeRaw: table)_role_valid
                  CHECK (role IN ('administrator', 'viewer'));
                EXCEPTION WHEN duplicate_object THEN NULL;
                END $$
                """).run()
        }
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        for table in ["administrator_invites", "administrators"] {
            try await sql.raw("ALTER TABLE \(unsafeRaw: table) DROP CONSTRAINT IF EXISTS \(unsafeRaw: table)_role_valid").run()
            try await sql.raw("ALTER TABLE \(unsafeRaw: table) DROP COLUMN IF EXISTS role").run()
        }
    }
}

struct AddAdministratorRoleChangeAudit: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrator_access_history ADD COLUMN IF NOT EXISTS old_role TEXT").run()
        try await sql.raw("ALTER TABLE administrator_access_history ADD COLUMN IF NOT EXISTS new_role TEXT").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_check").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_valid").run()
        try await sql.raw("ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_action_valid CHECK (action IN ('disabled', 'enabled', 'role_changed'))").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_role_pair").run()
        try await sql.raw("ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_role_pair CHECK ((old_role IS NULL) = (new_role IS NULL))").run()
        try await sql.raw("ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_role_valid CHECK (old_role IS NULL OR (old_role IN ('administrator','viewer') AND new_role IN ('administrator','viewer')))").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_role_valid").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_role_pair").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_valid").run()
        try await sql.raw("ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_action_check CHECK (action IN ('disabled', 'enabled'))").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP COLUMN IF EXISTS new_role").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP COLUMN IF EXISTS old_role").run()
    }
}

struct AddAdministratorMFASecurityAudit: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_valid").run()
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_check").run()
        try await sql.raw("""
            ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_action_valid
            CHECK (action IN ('disabled', 'enabled', 'role_changed', 'mfa_enabled', 'mfa_disabled', 'recovery_code_used'))
            """).run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE administrator_access_history DROP CONSTRAINT IF EXISTS administrator_access_history_action_valid").run()
        try await sql.raw("ALTER TABLE administrator_access_history ADD CONSTRAINT administrator_access_history_action_valid CHECK (action IN ('disabled', 'enabled', 'role_changed'))").run()
    }
}

struct AdministratorAccessEvent {
    let id: Int64
    let targetEmail: String
    let actorEmail: String
    let action: String
    let oldRole: String?
    let newRole: String?
    let changedAt: Date
}

enum AdministratorSecurityAudit {
    static let retentionDays = 365
    static let maximumEvents = 10_000
    private static let actions = ["disabled", "enabled", "role_changed", "mfa_enabled", "mfa_disabled", "recovery_code_used",
                                  "mfa_policy_required", "mfa_policy_optional"]

    static func record(_ action: String, targetID: UUID, actorID: UUID,
                       oldRole: String? = nil, newRole: String? = nil, on db: Database) async throws {
        guard actions.contains(action), (oldRole == nil) == (newRole == nil),
              let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            INSERT INTO administrator_access_history (target_admin_id, actor_admin_id, action, old_role, new_role)
            VALUES (\(bind: targetID), \(bind: actorID), \(bind: action), \(bind: oldRole), \(bind: newRole))
            """).run()
        try await prune(on: db)
    }

    static func prune(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        // Every caller runs in a transaction. This keeps concurrent audit writes
        // from racing the count-based deletion and exceeding the configured cap.
        _ = try await sql.raw("SELECT pg_advisory_xact_lock(hashtextextended('macstate-admin-history-retention', 0))").all()
        try await sql.raw("DELETE FROM administrator_access_history WHERE changed_at < now() - (\(bind: retentionDays) * interval '1 day')").run()
        try await sql.raw("""
            DELETE FROM administrator_access_history
            WHERE id IN (
              SELECT id FROM administrator_access_history ORDER BY id DESC OFFSET \(bind: maximumEvents)
            )
            """).run()
    }
}

enum AdministratorAccess {
    // Serialize all account transitions so two administrators cannot disable
    // each other concurrently and leave the server with no active account.
    static func lock(_ sql: SQLDatabase) async throws {
        _ = try await sql.raw("SELECT pg_advisory_xact_lock(hashtextextended('macstate-administrator-access', 0))").all()
        _ = try await sql.raw("SELECT id FROM administrators ORDER BY id FOR UPDATE").all()
    }

    static func transition(_ targetID: UUID, by actorID: UUID, disable: Bool, on db: Database) async throws {
        try await db.transaction { transaction in
            guard let sql = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            try await lock(sql)
            guard let actor = try await Administrator.find(actorID, on: transaction), actor.disabledAt == nil else {
                throw Abort(.unauthorized)
            }
            guard actor.role == "administrator" else { throw Abort(.forbidden) }
            guard targetID != actorID else { throw Abort(.badRequest, reason: "You cannot change your own administrator access") }
            guard let target = try await Administrator.find(targetID, on: transaction) else { throw Abort(.notFound) }
            if disable {
                guard target.disabledAt == nil else { return }
                if target.role == "administrator" {
                    let activeAdmins = try await Administrator.query(on: transaction)
                        .filter(\.$role == "administrator").filter(\.$disabledAt == nil).count()
                    guard activeAdmins > 1 else { throw Abort(.conflict, reason: "At least one active administrator must remain") }
                }
                target.disabledAt = Date()
                target.disabledBy = actorID
            } else {
                guard target.disabledAt != nil else { return }
                let mfaPolicy = try await AdministratorMFAPolicy.current(on: transaction, lock: true)
                guard !mfaPolicy.required || target.role != "administrator" || target.mfaEnabledAt != nil else {
                    throw Abort(.conflict, reason: "Enable MFA for this account before restoring administrator access")
                }
                target.disabledAt = nil
                target.disabledBy = nil
            }
            try await target.update(on: transaction)
            try await AdminSession.query(on: transaction).filter(\.$adminID == targetID).delete()
            try await sql.raw("DELETE FROM administrator_login_challenges WHERE admin_id = \(bind: targetID)").run()
            try await AdministratorSecurityAudit.record(disable ? "disabled" : "enabled",
                targetID: targetID, actorID: actorID, on: transaction)
        }
    }

    static func changeRole(_ targetID: UUID, by actorID: UUID, to role: String, on db: Database) async throws {
        guard ["administrator", "viewer"].contains(role) else { throw Abort(.badRequest, reason: "Choose a supported account role") }
        try await db.transaction { transaction in
            guard let sql = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            try await lock(sql)
            guard let actor = try await Administrator.find(actorID, on: transaction), actor.disabledAt == nil else {
                throw Abort(.unauthorized)
            }
            guard actor.role == "administrator" else { throw Abort(.forbidden) }
            guard targetID != actorID else { throw Abort(.badRequest, reason: "You cannot change your own role") }
            guard let target = try await Administrator.find(targetID, on: transaction) else { throw Abort(.notFound) }
            let previousRole = target.role
            guard previousRole != role else { return }
            if role == "administrator" {
                let mfaPolicy = try await AdministratorMFAPolicy.current(on: transaction, lock: true)
                guard !mfaPolicy.required || target.mfaEnabledAt != nil else {
                    throw Abort(.conflict, reason: "Enable MFA for this account before promoting it to administrator")
                }
            }
            if previousRole == "administrator", role == "viewer", target.disabledAt == nil {
                let activeAdmins = try await Administrator.query(on: transaction)
                    .filter(\.$role == "administrator").filter(\.$disabledAt == nil).count()
                guard activeAdmins > 1 else { throw Abort(.conflict, reason: "At least one active administrator must remain") }
            }
            target.role = role
            try await target.update(on: transaction)
            try await AdminSession.query(on: transaction).filter(\.$adminID == targetID).delete()
            try await sql.raw("DELETE FROM administrator_login_challenges WHERE admin_id = \(bind: targetID)").run()
            try await AdministratorSecurityAudit.record("role_changed", targetID: targetID,
                actorID: actorID, oldRole: previousRole, newRole: role, on: transaction)
        }
    }

    static func recent(on db: Database) async throws -> [AdministratorAccessEvent] {
        try await db.transaction { transaction in
            guard let sql = transaction as? SQLDatabase else { throw Abort(.internalServerError) }
            try await AdministratorSecurityAudit.prune(on: transaction)
            let rows = try await sql.raw("""
                SELECT h.id, target.email AS target_email, actor.email AS actor_email, h.action, h.old_role, h.new_role, h.changed_at
                FROM administrator_access_history h
                JOIN administrators target ON target.id = h.target_admin_id
                JOIN administrators actor ON actor.id = h.actor_admin_id
                ORDER BY h.id DESC LIMIT 100
                """).all()
            return try rows.map { row in
                AdministratorAccessEvent(id: try row.decode(column: "id", as: Int64.self),
                    targetEmail: try row.decode(column: "target_email", as: String.self),
                    actorEmail: try row.decode(column: "actor_email", as: String.self),
                    action: try row.decode(column: "action", as: String.self),
                    oldRole: try row.decode(column: "old_role", as: String?.self),
                    newRole: try row.decode(column: "new_role", as: String?.self),
                    changedAt: try row.decode(column: "changed_at", as: Date.self))
            }
        }
    }
}

func administratorWriterSession(_ req: Request) async throws -> AdminSession {
    let session = try await administratorSession(req)
    guard let administrator = try await Administrator.find(session.adminID, on: req.db),
          administrator.role == "administrator" else { throw Abort(.forbidden, reason: "Administrator role required") }
    return session
}
