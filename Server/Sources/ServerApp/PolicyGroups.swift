import Fluent
import SQLKit
import Vapor

protocol PostureRequirementSet {
    var requireFileVault: Bool { get }
    var requireFirewall: Bool { get }
    var minimumMacOSVersion: String? { get }
    var minimumAgentVersion: String? { get }
    var freshnessSeconds: Int { get }
}

extension PosturePolicy: PostureRequirementSet {}

final class PosturePolicyGroup: Model, @unchecked Sendable, PostureRequirementSet {
    static let schema = "posture_policy_groups"
    @ID(key: .id) var id: UUID?
    @Field(key: "name") var name: String
    @Field(key: "require_filevault") var requireFileVault: Bool
    @Field(key: "require_firewall") var requireFirewall: Bool
    @OptionalField(key: "minimum_macos_version") var minimumMacOSVersion: String?
    @OptionalField(key: "minimum_agent_version") var minimumAgentVersion: String?
    @Field(key: "freshness_seconds") var freshnessSeconds: Int

    init() {}
    init(name: String, requireFileVault: Bool, requireFirewall: Bool,
         minimumMacOSVersion: String?, minimumAgentVersion: String? = nil, freshnessSeconds: Int) {
        self.name = name
        self.requireFileVault = requireFileVault
        self.requireFirewall = requireFirewall
        self.minimumMacOSVersion = minimumMacOSVersion
        self.minimumAgentVersion = minimumAgentVersion
        self.freshnessSeconds = freshnessSeconds
    }
}

struct CreatePosturePolicyGroups: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE posture_policy_groups (
              id UUID PRIMARY KEY,
              name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
              require_filevault BOOLEAN NOT NULL,
              require_firewall BOOLEAN NOT NULL,
              minimum_macos_version TEXT,
              freshness_seconds INTEGER NOT NULL CHECK (freshness_seconds BETWEEN 90 AND 86400),
              created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
              updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """).run()
        try await sql.raw("CREATE UNIQUE INDEX posture_policy_groups_name_ci ON posture_policy_groups (lower(name))").run()
        try await sql.raw("ALTER TABLE devices ADD COLUMN policy_group_id UUID REFERENCES posture_policy_groups(id) ON DELETE SET NULL").run()
        try await sql.raw("CREATE INDEX devices_policy_group_id_idx ON devices (policy_group_id) WHERE policy_group_id IS NOT NULL").run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP INDEX IF EXISTS devices_policy_group_id_idx").run()
        try await sql.raw("ALTER TABLE devices DROP COLUMN policy_group_id").run()
        try await sql.raw("DROP TABLE posture_policy_groups").run()
    }
}

struct PolicyGroupSnapshot: Codable, Equatable {
    let id: UUID
    let name: String
    let fileVault: Bool
    let firewall: Bool
    let minimumMacOSVersion: String?
    let minimumAgentVersion: String?
    let freshnessSeconds: Int

    init(_ group: PosturePolicyGroup) throws {
        id = try group.requireID()
        name = group.name
        fileVault = group.requireFileVault
        firewall = group.requireFirewall
        minimumMacOSVersion = group.minimumMacOSVersion
        minimumAgentVersion = group.minimumAgentVersion
        freshnessSeconds = group.freshnessSeconds
    }
}

struct PolicyGroupChange {
    let sequence: Int
    let changedAt: Date
    let administratorID: UUID
    let action: String
    let groupID: UUID
    let groupName: String
    let deviceID: UUID?
    let deviceName: String?
    let before: PolicyGroupSnapshot?
    let after: PolicyGroupSnapshot?
}

struct CreatePolicyGroupHistory: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE policy_group_history (
              sequence BIGSERIAL PRIMARY KEY,
              changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
              administrator_id UUID NOT NULL,
              action TEXT NOT NULL CHECK (action IN ('created', 'updated', 'deleted', 'assigned', 'unassigned')),
              group_id UUID NOT NULL,
              group_name TEXT NOT NULL,
              device_id UUID,
              device_name TEXT,
              before_state JSONB,
              after_state JSONB
            )
            """).run()
        try await sql.raw("CREATE INDEX policy_group_history_sequence_idx ON policy_group_history (sequence DESC)").run()
    }

    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE policy_group_history").run()
    }
}

enum PolicyGroupHistory {
    static let capacity = 500

    static func record(action: String, groupID: UUID, groupName: String,
                       administratorID: UUID, deviceID: UUID? = nil, deviceName: String? = nil,
                       before: PolicyGroupSnapshot? = nil, after: PolicyGroupSnapshot? = nil,
                       on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let encoder = JSONEncoder()
        let beforeJSON = try before.map { String(decoding: try encoder.encode($0), as: UTF8.self) }
        let afterJSON = try after.map { String(decoding: try encoder.encode($0), as: UTF8.self) }
        try await sql.raw("""
            INSERT INTO policy_group_history
                (administrator_id, action, group_id, group_name, device_id, device_name, before_state, after_state)
            VALUES (\(bind: administratorID), \(bind: action), \(bind: groupID), \(bind: groupName),
                    \(bind: deviceID), \(bind: deviceName), \(bind: beforeJSON)::jsonb, \(bind: afterJSON)::jsonb)
            """).run()
        try await sql.raw("DELETE FROM policy_group_history WHERE sequence IN (SELECT sequence FROM policy_group_history ORDER BY sequence DESC OFFSET \(bind: capacity))").run()
    }

    static func recent(on db: Database) async throws -> [PolicyGroupChange] {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let rows = try await sql.raw("""
            SELECT sequence, changed_at, administrator_id, action, group_id, group_name, device_id, device_name,
                   before_state::text AS before_state, after_state::text AS after_state
            FROM policy_group_history ORDER BY sequence DESC LIMIT \(bind: capacity)
            """).all()
        return try rows.map { row in
            func snapshot(_ column: String) throws -> PolicyGroupSnapshot? {
                guard let json = try row.decode(column: column, as: String?.self),
                      let data = json.data(using: .utf8) else { return nil }
                return try JSONDecoder().decode(PolicyGroupSnapshot.self, from: data)
            }
            return try PolicyGroupChange(sequence: row.decode(column: "sequence", as: Int.self),
                changedAt: row.decode(column: "changed_at", as: Date.self),
                administratorID: row.decode(column: "administrator_id", as: UUID.self),
                action: row.decode(column: "action", as: String.self),
                groupID: row.decode(column: "group_id", as: UUID.self),
                groupName: row.decode(column: "group_name", as: String.self),
                deviceID: row.decode(column: "device_id", as: UUID?.self),
                deviceName: row.decode(column: "device_name", as: String?.self),
                before: try snapshot("before_state"), after: try snapshot("after_state"))
        }
    }
}
