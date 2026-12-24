import Fluent
import SQLKit
import Vapor

struct CreatePolicyHistory: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS policy_history (
              sequence BIGSERIAL PRIMARY KEY,
              changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
              administrator_id UUID NOT NULL,
              before_filevault BOOLEAN NOT NULL, before_firewall BOOLEAN NOT NULL,
              before_minimum TEXT, before_freshness INTEGER NOT NULL,
              after_filevault BOOLEAN NOT NULL, after_firewall BOOLEAN NOT NULL,
              after_minimum TEXT, after_freshness INTEGER NOT NULL,
              restores_sequence BIGINT
            )
            """).run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE policy_history").run()
    }
}

struct AddMinimumAgentVersionToPolicyHistory: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE policy_history ADD COLUMN before_agent_version TEXT").run()
        try await sql.raw("ALTER TABLE policy_history ADD COLUMN after_agent_version TEXT").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE policy_history DROP COLUMN after_agent_version").run()
        try await sql.raw("ALTER TABLE policy_history DROP COLUMN before_agent_version").run()
    }
}

struct PolicyValues: Equatable {
    let fileVault: Bool
    let firewall: Bool
    let minimum: String?
    let minimumAgentVersion: String?
    let freshness: Int
    init(_ policy: PosturePolicy) {
        fileVault = policy.requireFileVault; firewall = policy.requireFirewall
        minimum = policy.minimumMacOSVersion; minimumAgentVersion = policy.minimumAgentVersion
        freshness = policy.freshnessSeconds
    }
    init(fileVault: Bool, firewall: Bool, minimum: String?, minimumAgentVersion: String? = nil, freshness: Int) {
        self.fileVault = fileVault; self.firewall = firewall; self.minimum = minimum
        self.minimumAgentVersion = minimumAgentVersion; self.freshness = freshness
    }
}
struct PolicyChange {
    let sequence: Int
    let changedAt: Date
    let administratorID: UUID
    let before: PolicyValues
    let after: PolicyValues
    let restoresSequence: Int?
    var restoredValues: PolicyValues { before }
}
enum PolicyHistory {
    static let capacity = 500
    // Caller holds the singleton policy row lock and transaction. A failed
    // history insert or prune rolls back the associated policy update.
    static func record(before: PolicyValues, after: PolicyValues, administratorID: UUID,
                       restoresSequence: Int? = nil, on db: Database) async throws {
        guard before != after else { return }
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            INSERT INTO policy_history (administrator_id, before_filevault, before_firewall, before_minimum, before_agent_version, before_freshness,
                                        after_filevault, after_firewall, after_minimum, after_agent_version, after_freshness, restores_sequence)
            VALUES (\(bind: administratorID), \(bind: before.fileVault), \(bind: before.firewall), \(bind: before.minimum), \(bind: before.minimumAgentVersion), \(bind: before.freshness),
                    \(bind: after.fileVault), \(bind: after.firewall), \(bind: after.minimum), \(bind: after.minimumAgentVersion), \(bind: after.freshness), \(bind: restoresSequence))
            """).run()
        try await sql.raw("DELETE FROM policy_history WHERE sequence IN (SELECT sequence FROM policy_history ORDER BY sequence DESC OFFSET \(bind: capacity))").run()
    }
    static func recent(on db: Database) async throws -> [PolicyChange] {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let rows = try await sql.raw("""
            SELECT sequence, changed_at, administrator_id, before_filevault, before_firewall, before_minimum, before_agent_version, before_freshness,
                   after_filevault, after_firewall, after_minimum, after_agent_version, after_freshness, restores_sequence
            FROM policy_history ORDER BY sequence DESC LIMIT \(bind: capacity)
            """).all()
        return try rows.map { row in
            let before = try PolicyValues(fileVault: row.decode(column: "before_filevault", as: Bool.self),
                firewall: row.decode(column: "before_firewall", as: Bool.self), minimum: row.decode(column: "before_minimum", as: String?.self),
                minimumAgentVersion: row.decode(column: "before_agent_version", as: String?.self),
                freshness: row.decode(column: "before_freshness", as: Int.self))
            let after = try PolicyValues(fileVault: row.decode(column: "after_filevault", as: Bool.self),
                firewall: row.decode(column: "after_firewall", as: Bool.self), minimum: row.decode(column: "after_minimum", as: String?.self),
                minimumAgentVersion: row.decode(column: "after_agent_version", as: String?.self),
                freshness: row.decode(column: "after_freshness", as: Int.self))
            return try PolicyChange(sequence: row.decode(column: "sequence", as: Int.self),
                                    changedAt: row.decode(column: "changed_at", as: Date.self),
                                    administratorID: row.decode(column: "administrator_id", as: UUID.self), before: before, after: after,
                                    restoresSequence: try row.decode(column: "restores_sequence", as: Int?.self))
        }
    }

    static func find(_ sequence: Int, on db: Database) async throws -> PolicyChange? {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let rows = try await sql.raw("""
            SELECT sequence, changed_at, administrator_id, before_filevault, before_firewall, before_minimum, before_agent_version, before_freshness,
                   after_filevault, after_firewall, after_minimum, after_agent_version, after_freshness, restores_sequence
            FROM policy_history WHERE sequence = \(bind: sequence)
            """).all()
        guard let row = rows.first else { return nil }
        let before = try PolicyValues(fileVault: row.decode(column: "before_filevault", as: Bool.self),
            firewall: row.decode(column: "before_firewall", as: Bool.self), minimum: row.decode(column: "before_minimum", as: String?.self),
            minimumAgentVersion: row.decode(column: "before_agent_version", as: String?.self),
            freshness: row.decode(column: "before_freshness", as: Int.self))
        let after = try PolicyValues(fileVault: row.decode(column: "after_filevault", as: Bool.self),
            firewall: row.decode(column: "after_firewall", as: Bool.self), minimum: row.decode(column: "after_minimum", as: String?.self),
            minimumAgentVersion: row.decode(column: "after_agent_version", as: String?.self),
            freshness: row.decode(column: "after_freshness", as: Int.self))
        return try PolicyChange(sequence: row.decode(column: "sequence", as: Int.self),
            changedAt: row.decode(column: "changed_at", as: Date.self),
            administratorID: row.decode(column: "administrator_id", as: UUID.self), before: before, after: after,
            restoresSequence: try row.decode(column: "restores_sequence", as: Int?.self))
    }
}
