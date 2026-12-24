import Vapor
import Fluent
import FluentPostgresDriver
import SQLKit
#if os(Linux)
import Glibc
#else
import Darwin
#endif

private struct PasswordResetInput: Decodable {
    let email: String
    let newPassword: String
}

@main
struct ServerMain {
    static func main() async throws {
        var env = try Environment.detect()
        try LoggingSystem.bootstrap(from: &env)
        let app = try await Application.make(env)
        do {
            if CommandLine.arguments.dropFirst().elementsEqual(["reset-admin-password"]) {
                try await resetAdministratorPassword(app)
                print("Administrator password updated; all administrator sessions were signed out.")
            } else {
                try await configure(app)
                try await app.execute()
            }
        } catch {
            try await app.asyncShutdown()
            if CommandLine.arguments.dropFirst().elementsEqual(["reset-admin-password"]) {
                FileHandle.standardError.write(Data("Password recovery failed. Check the local database and administrator account.\n".utf8))
                exit(1)
            }
            if let configurationError = error as? Abort {
                FileHandle.standardError.write(Data("Server configuration failed: \(configurationError.reason)\n".utf8))
                exit(1)
            }
            throw error
        }
        try await app.asyncShutdown()
    }
}

private func resetAdministratorPassword(_ app: Application) async throws {
    // Input must come through a pipe so the executable never echoes a password.
    guard isatty(STDIN_FILENO) == 0 else { throw Abort(.badRequest) }
    let bytes = FileHandle.standardInput.readData(ofLength: 16_385)
    guard bytes.count <= 16_384 else { throw Abort(.badRequest) }
    let input = try JSONDecoder().decode(PasswordResetInput.self, from: bytes)
    let email = input.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard (1...254).contains(email.utf8.count), (16...72).contains(input.newPassword.utf8.count),
          let databaseURL = try SecretConfiguration.environment("DATABASE_URL") else { throw Abort(.badRequest) }
    try app.databases.use(.postgres(url: databaseURL), as: .psql)
    let replacement = try Bcrypt.hash(input.newPassword)
    try await app.db.transaction { db in
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        _ = try await sql.raw("SELECT id FROM administrators WHERE email = \(bind: email) FOR UPDATE").all()
        guard let admin = try await Administrator.query(on: db).filter(\.$email == email).first() else { throw Abort(.notFound) }
        let id = try admin.requireID()
        admin.passwordHash = replacement
        try await admin.update(on: db)
        try await AdminSession.query(on: db).filter(\.$adminID == id).delete()
        let challengeTableExists = try await sql.raw("SELECT to_regclass('public.administrator_login_challenges') IS NOT NULL AS present")
            .first()?.decode(column: "present", as: Bool.self) ?? false
        if challengeTableExists {
            try await sql.raw("DELETE FROM administrator_login_challenges WHERE admin_id = \(bind: id)").run()
        }
    }
}
func configure(_ app: Application) async throws {
    let bootstrapPassword = try SecretConfiguration.environment("ADMIN_PASSWORD")
    let mfaEncryptionKey = try MFAEncryptionKey.resolve(
        direct: Environment.get("ADMIN_MFA_ENCRYPTION_KEY"),
        file: Environment.get("ADMIN_MFA_ENCRYPTION_KEY_FILE"))
    let alertWebhook = try AlertWebhookConfiguration.load()
    guard let databaseURL = try SecretConfiguration.environment("DATABASE_URL"),
          let origin = Environment.get("PUBLIC_ORIGIN"),
          let url = URL(string: origin), ["http", "https"].contains(url.scheme ?? ""),
          url.host != nil, url.path.isEmpty || url.path == "/" else {
        throw Abort(.internalServerError, reason: "DATABASE_URL and PUBLIC_ORIGIN are required")
    }
    let bindHost = Environment.get("BIND_HOST") ?? "127.0.0.1"
    guard TransportSecurity.accepts(origin: url, bindHost: bindHost) else {
        throw Abort(.internalServerError, reason: "HTTP is allowed only when both public origin and bind address are loopback; public servers require HTTPS")
    }
    app.http.server.configuration.hostname = bindHost
    app.http.server.configuration.port = Environment.get("PORT").flatMap(Int.init) ?? 8080
    app.routes.defaultMaxBodySize = "512kb"
    let trustedProxy: String?
    if let configured = Environment.get("TRUSTED_PROXY_IP") {
        guard let address = RateLimitIdentity.canonical(configured) else {
            throw Abort(.internalServerError, reason: "TRUSTED_PROXY_IP must be one IP address")
        }
        trustedProxy = address
    } else { trustedProxy = nil }
    app.middleware.use(SecurityHeaders(trustedProxy: trustedProxy))
    let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
    let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
    ContentConfiguration.global.use(encoder: encoder, for: .json)
    ContentConfiguration.global.use(decoder: decoder, for: .json)
    try app.databases.use(.postgres(url: databaseURL), as: .psql)
    app.migrations.add(CreateControlPlane())
    app.migrations.add(CreatePosturePolicyGroups())
    app.migrations.add(CreatePolicyGroupHistory())
    app.migrations.add(CreatePosturePolicy())
    app.migrations.add(AddMinimumMacOSVersion())
    app.migrations.add(AddMinimumAgentVersion())
    app.migrations.add(AddEnrollmentDevice())
    app.migrations.add(AddCheckInTimelineIndex())
    app.migrations.add(AddDeviceTimelineIndex())
    app.migrations.add(AddReportFreshness())
    app.migrations.add(CreateRepairHistory())
    app.migrations.add(CreatePolicyHistory())
    app.migrations.add(AddMinimumAgentVersionToPolicyHistory())
    app.migrations.add(CreateDeviceNameHistory())
    app.migrations.add(CreateAdministratorInvites())
    app.migrations.add(AddAdministratorAccessState())
    app.migrations.add(CreateAdministratorAccessHistory())
    app.migrations.add(AddAdministratorRoles())
    app.migrations.add(AddAdministratorRoleChangeAudit())
    app.migrations.add(CreateAlertNotificationOutbox())
    app.migrations.add(AddAlertNotificationTestEvents())
    app.migrations.add(CreateSharedRateLimits())
    app.migrations.add(AddAdministratorMFAPersistence())
    app.migrations.add(AddAdministratorMFAChallengeCSRF())
    app.migrations.add(AddAdministratorMFASecurityAudit())
    app.migrations.add(CreateAdministratorMFAPolicy())
    app.migrations.add(AddAdministratorMFARequirementAuditActions())
    app.migrations.add(IndexExpiredEnrollmentTokens())
    try await app.autoMigrate()
    try await app.db.transaction { db in
        try await AdministratorSecurityAudit.prune(on: db)
    }
    try await app.db.transaction { db in
        try await EnrollmentRetention.pruneExpired(on: db)
    }
    try await app.db.transaction { db in
        try await AdministratorInvites.prune(on: db)
    }
    try await MFAEncryptionKey.validateAtStartup(mfaEncryptionKey, on: app.db)
    if try await Administrator.query(on: app.db).first() == nil {
        guard let email = Environment.get("ADMIN_EMAIL"), let password = bootstrapPassword,
              (16...72).contains(password.utf8.count) else {
            throw Abort(.internalServerError, reason: "First start requires ADMIN_EMAIL and a 16–72-byte ADMIN_PASSWORD")
        }
        try await Administrator(email: email.lowercased(), passwordHash: Bcrypt.hash(password)).create(on: app.db)
    }
    let normalizedOrigin = origin.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    try registerRoutes(app, web: WebConfiguration(origin: normalizedOrigin), alertWebhookEnabled: alertWebhook != nil,
                       mfaEncryptionKey: mfaEncryptionKey)
    let pollInterval = Environment.get("ALERT_WEBHOOK_POLL_SECONDS").flatMap(Int.init) ?? 30
    guard (1...3600).contains(pollInterval), Environment.get("VAPOR_ENV") != "production" || pollInterval >= 10 else {
        throw Abort(.internalServerError, reason: "ALERT_WEBHOOK_POLL_SECONDS is outside its supported range")
    }
    app.lifecycle.use(AlertWebhookWorker(configuration: alertWebhook, dashboardURL: normalizedOrigin + "/alerts", pollInterval: pollInterval))
}
