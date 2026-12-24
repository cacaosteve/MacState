import Fluent
import Vapor
import MacStateProtocol
import SQLKit

final class PosturePolicy: Model, @unchecked Sendable {
    static let schema = "posture_policy"
    static let singletonID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    @ID(custom: "id", generatedBy: .user) var id: UUID?
    @Field(key: "require_filevault") var requireFileVault: Bool
    @Field(key: "require_firewall") var requireFirewall: Bool
    @OptionalField(key: "minimum_macos_version") var minimumMacOSVersion: String?
    @OptionalField(key: "minimum_agent_version") var minimumAgentVersion: String?
    @Field(key: "freshness_seconds") var freshnessSeconds: Int
    init() {}
    init(requireFileVault: Bool, requireFirewall: Bool, minimumMacOSVersion: String? = nil,
         minimumAgentVersion: String? = nil, freshnessSeconds: Int = 90) {
        id = Self.singletonID; self.requireFileVault = requireFileVault; self.requireFirewall = requireFirewall
        self.minimumMacOSVersion = minimumMacOSVersion
        self.minimumAgentVersion = minimumAgentVersion
        self.freshnessSeconds = freshnessSeconds
    }
    static func current(on db: Database) async throws -> PosturePolicy {
        guard let policy = try await Self.find(singletonID, on: db) else { throw Abort(.internalServerError) }
        return policy
    }
}

struct AddReportFreshness: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("ALTER TABLE posture_policy ADD COLUMN freshness_seconds INTEGER NOT NULL DEFAULT 90 CHECK (freshness_seconds BETWEEN 90 AND 86400)").run()
    }
    func revert(on db: Database) async throws {
        try await db.schema(PosturePolicy.schema).deleteField("freshness_seconds").update()
    }
}

struct AddMinimumMacOSVersion: AsyncMigration {
    func prepare(on db: Database) async throws {
        try await db.schema(PosturePolicy.schema).field("minimum_macos_version", .string).update()
    }
    func revert(on db: Database) async throws {
        try await db.schema(PosturePolicy.schema).deleteField("minimum_macos_version").update()
    }
}

struct AddMinimumAgentVersion: AsyncMigration {
    func prepare(on db: Database) async throws {
        try await db.schema(PosturePolicy.schema).field("minimum_agent_version", .string).update()
        try await db.schema(PosturePolicyGroup.schema).field("minimum_agent_version", .string).update()
    }
    func revert(on db: Database) async throws {
        try await db.schema(PosturePolicyGroup.schema).deleteField("minimum_agent_version").update()
        try await db.schema(PosturePolicy.schema).deleteField("minimum_agent_version").update()
    }
}

enum MacOSVersion {
    // Strict numeric components prevent lexicographic errors and reject
    // unparseable or ambiguous device values instead of treating them as compliant.
    static func components(_ text: String) -> [Int]? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...3).contains(parts.count) else { return nil }
        var values = [Int]()
        for part in parts {
            guard (1...3).contains(part.utf8.count), part.utf8.allSatisfy({ (48...57).contains($0) }),
                  let value = Int(part), value <= 999 else { return nil }
            values.append(value)
        }
        guard values[0] > 0 else { return nil }
        while values.count < 3 { values.append(0) }
        return values
    }
    static func meets(_ actual: String, minimum: String) -> Bool? {
        guard let actual = components(actual), let minimum = components(minimum) else { return nil }
        return !actual.lexicographicallyPrecedes(minimum)
    }
}

struct CreatePosturePolicy: AsyncMigration {
    func prepare(on db: Database) async throws {
        try await db.schema(PosturePolicy.schema).field("id", .uuid, .identifier(auto: false))
            .field("require_filevault", .bool, .required).field("require_firewall", .bool, .required).create()
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("INSERT INTO posture_policy (id, require_filevault, require_firewall) VALUES (\(bind: PosturePolicy.singletonID), false, false)").run()
    }
    func revert(on db: Database) async throws { try await db.schema(PosturePolicy.schema).delete() }
}

enum PostureHistory {
    static let capacity = 100

    static func appending(_ existing: [PostureChange], from previous: MacPosture?, to current: MacPosture?,
                          previousAgentVersion: String? = nil, currentAgentVersion: String? = nil,
                          hasPreviousReport: Bool = false, observedAt: Date) -> [PostureChange] {
        var changes = existing
        if let previous, let current {
            let differences = [
                ("macOS version", previous.macOSVersion, current.macOSVersion),
                ("Hardware model", previous.hardwareModel, current.hardwareModel),
                ("FileVault", previous.fileVault.rawValue, current.fileVault.rawValue),
                ("Firewall", previous.firewall.rawValue, current.firewall.rawValue)
            ]
            for (field, before, after) in differences where before != after {
                changes.append(PostureChange(observedAt: observedAt, field: field, previous: before, current: after))
            }
        }
        if hasPreviousReport {
            let before = AgentVersion.validated(previousAgentVersion) ?? "unknown"
            let after = AgentVersion.validated(currentAgentVersion) ?? "unknown"
            if before != after {
                changes.append(PostureChange(observedAt: observedAt, field: "MacState agent version",
                                             previous: before, current: after))
            }
        }
        if changes.count > capacity { changes.removeFirst(changes.count - capacity) }
        return changes
    }
}

enum ObservationTime {
    static let clockWarningThreshold: TimeInterval = 60
    // Reporting a lower bound avoids overflowing Int for an extreme clock.
    static let maximumReportedClockAhead: TimeInterval = 7 * 24 * 60 * 60
    // A device clock can be ahead. Never let its timestamp extend the
    // freshness window beyond the moment the server received the report.
    static func effective(_ reported: Date, received: Date) -> Date {
        min(reported, received)
    }

    static func clockAheadSeconds(_ reported: Date, received: Date) -> Int? {
        let difference = reported.timeIntervalSince(received)
        return difference > clockWarningThreshold
            ? Int(min(difference.rounded(.down), maximumReportedClockAhead)) : nil
    }

    static func shouldReplace(previous: Date?, candidate: Date, received: Date) -> Bool {
        guard let previous else { return true }
        // Older servers stored future dates unchanged. Accept the next new
        // batch to recover from such a date, even when the clock was corrected.
        if previous > received { return true }
        return candidate >= previous
    }
}

final class Administrator: Model, @unchecked Sendable {
    static let schema = "administrators"
    @ID(key: .id) var id: UUID?
    @Field(key: "email") var email: String
    @Field(key: "password_hash") var passwordHash: String
    @Field(key: "role") var role: String
    @OptionalField(key: "disabled_at") var disabledAt: Date?
    @OptionalField(key: "disabled_by") var disabledBy: UUID?
    @OptionalField(key: "mfa_secret_ciphertext") var mfaSecretCiphertext: Data?
    @OptionalField(key: "mfa_pending_secret_ciphertext") var mfaPendingSecretCiphertext: Data?
    @OptionalField(key: "mfa_enabled_at") var mfaEnabledAt: Date?
    @OptionalField(key: "mfa_last_counter") var mfaLastCounter: Int64?
    init() {}
    init(email: String, passwordHash: String, role: String = "administrator") {
        self.email = email; self.passwordHash = passwordHash; self.role = role
    }
}
final class AdministratorLoginChallenge: Model, @unchecked Sendable {
    static let schema = "administrator_login_challenges"
    @ID(custom: "token_hash", generatedBy: .user) var id: String?
    @Field(key: "admin_id") var adminID: UUID
    @Field(key: "expires_at") var expiresAt: Date
    @Field(key: "attempt_count") var attemptCount: Int
    @Field(key: "csrf_hash") var csrfHash: String
    init() {}
    init(tokenHash: String, adminID: UUID, expiresAt: Date, csrfHash: String, attemptCount: Int = 0) {
        id = tokenHash; self.adminID = adminID; self.expiresAt = expiresAt
        self.csrfHash = csrfHash; self.attemptCount = attemptCount
    }
}
final class AdministratorMFARecoveryCode: Model, @unchecked Sendable {
    static let schema = "administrator_mfa_recovery_codes"
    @ID(custom: "code_hash", generatedBy: .user) var id: String?
    @Field(key: "admin_id") var adminID: UUID
    @Field(key: "created_at") var createdAt: Date
    @OptionalField(key: "consumed_at") var consumedAt: Date?
    init() {}
    init(adminID: UUID, codeHash: String) {
        self.id = codeHash; self.adminID = adminID; self.createdAt = Date()
    }
}
final class AdminSession: Model, @unchecked Sendable {
    static let schema = "admin_sessions"
    @ID(key: .id) var id: UUID?
    @Field(key: "admin_id") var adminID: UUID
    @Field(key: "token_hash") var tokenHash: String
    @Field(key: "csrf") var csrf: String
    @Field(key: "expires_at") var expiresAt: Date
    init() {}
    init(adminID: UUID, tokenHash: String, csrf: String, expiresAt: Date) {
        self.adminID = adminID; self.tokenHash = tokenHash; self.csrf = csrf; self.expiresAt = expiresAt
    }
}
final class Enrollment: Model, @unchecked Sendable {
    static let schema = "enrollment_tokens"
    @ID(key: .id) var id: UUID?
    @Field(key: "label") var label: String
    @Field(key: "token_hash") var tokenHash: String
    @Field(key: "expires_at") var expiresAt: Date
    @OptionalField(key: "consumed_at") var consumedAt: Date?
    @OptionalField(key: "device_id") var deviceID: UUID?
    init() {}
    init(label: String, tokenHash: String) {
        self.label = label; self.tokenHash = tokenHash; expiresAt = Date().addingTimeInterval(1800)
    }
}
// Remember the resulting device, not its raw secret. A deleted device makes a
// subsequent enrollment retry fail closed; no foreign key is needed for that.
struct AddEnrollmentDevice: AsyncMigration {
    func prepare(on db: Database) async throws {
        try await db.schema(Enrollment.schema).field("device_id", .uuid).update()
    }
    func revert(on db: Database) async throws {
        try await db.schema(Enrollment.schema).deleteField("device_id").update()
    }
}
final class Device: Model, @unchecked Sendable {
    static let schema = "devices"
    @ID(key: .id) var id: UUID?
    @Field(key: "name") var name: String
    @Field(key: "platform_version") var platformVersion: String
    @Field(key: "token_hash") var tokenHash: String
    @Field(key: "enrolled_at") var enrolledAt: Date
    @OptionalField(key: "last_seen") var lastSeen: Date?
    @OptionalField(key: "observed_at") var observedAt: Date?
    @OptionalField(key: "latest_report") var latestReport: String?
    @OptionalField(key: "revoked_at") var revokedAt: Date?
    @OptionalField(key: "policy_group_id") var policyGroupID: UUID?
    init() {}
    init(name: String, platformVersion: String, tokenHash: String) {
        self.name = name; self.platformVersion = platformVersion; self.tokenHash = tokenHash; enrolledAt = Date()
    }
}
final class CheckInReceipt: Model, @unchecked Sendable {
    static let schema = "check_in_receipts"
    @ID(key: .id) var id: UUID?
    @Field(key: "device_id") var deviceID: UUID
    @Field(key: "batch_id") var batchID: UUID
    @Field(key: "received_at") var receivedAt: Date
    init() {}
    init(deviceID: UUID, batchID: UUID) {
        self.deviceID = deviceID; self.batchID = batchID; receivedAt = Date()
    }
}
struct AddCheckInTimelineIndex: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("CREATE INDEX IF NOT EXISTS check_in_receipts_device_received_idx ON check_in_receipts (device_id, received_at DESC, id DESC)").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP INDEX IF EXISTS check_in_receipts_device_received_idx").run()
    }
}
struct AddDeviceTimelineIndex: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("CREATE INDEX IF NOT EXISTS devices_enrollment_timeline_idx ON devices (enrolled_at DESC, id DESC)").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP INDEX IF EXISTS devices_enrollment_timeline_idx").run()
    }
}
struct CreateControlPlane: AsyncMigration {
    func prepare(on db: Database) async throws {
        try await db.schema(Administrator.schema).id().field("email", .string, .required)
            .field("password_hash", .string, .required).unique(on: "email").create()
        try await db.schema(AdminSession.schema).id()
            .field("admin_id", .uuid, .required, .references(Administrator.schema, "id", onDelete: .cascade))
            .field("token_hash", .string, .required).field("csrf", .string, .required)
            .field("expires_at", .datetime, .required).unique(on: "token_hash").create()
        try await db.schema(Enrollment.schema).id().field("label", .string, .required)
            .field("token_hash", .string, .required).field("expires_at", .datetime, .required)
            .field("consumed_at", .datetime).unique(on: "token_hash").create()
        try await db.schema(Device.schema).id().field("name", .string, .required)
            .field("platform_version", .string, .required).field("token_hash", .string, .required)
            .field("enrolled_at", .datetime, .required).field("last_seen", .datetime)
            .field("observed_at", .datetime).field("latest_report", .string).field("revoked_at", .datetime)
            .unique(on: "token_hash").create()
        try await db.schema(CheckInReceipt.schema).id()
            .field("device_id", .uuid, .required, .references(Device.schema, "id", onDelete: .cascade))
            .field("batch_id", .uuid, .required).field("received_at", .datetime, .required)
            .unique(on: "device_id", "batch_id").create()
    }
    func revert(on db: Database) async throws {
        for table in [CheckInReceipt.schema, Device.schema, Enrollment.schema, AdminSession.schema, Administrator.schema] {
            try await db.schema(table).delete()
        }
    }
}
