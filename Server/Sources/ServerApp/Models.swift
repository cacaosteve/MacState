import Fluent
import Vapor

final class Administrator: Model, @unchecked Sendable {
    static let schema = "administrators"
    @ID(key: .id) var id: UUID?
    @Field(key: "email") var email: String
    @Field(key: "password_hash") var passwordHash: String
    init() {}
    init(email: String, passwordHash: String) { self.email = email; self.passwordHash = passwordHash }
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
    init() {}
    init(label: String, tokenHash: String) {
        self.label = label; self.tokenHash = tokenHash; expiresAt = Date().addingTimeInterval(1800)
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
