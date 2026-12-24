import Vapor
import Fluent
import SQLKit
import MacStateProtocol
import Crypto

extension EnrollmentRequest: @retroactive Content {}
extension EnrollmentResponse: @retroactive Content {}
extension ServerCapabilities: @retroactive Content {}
extension DeviceCheckIn: @retroactive Content {}
extension CheckInResponse: @retroactive Content {}
extension ApprovedPolicy: @retroactive Content {}
struct LoginForm: Content { let email: String; let password: String; let csrf: String }
struct LoginMFACodeForm: Content { let code: String; let csrf: String }
struct MFASetupForm: Content { let currentPassword: String; let csrf: String }
struct MFAConfirmForm: Content { let code: String; let csrf: String }
struct MFADisableForm: Content { let currentPassword: String; let code: String; let csrf: String }
struct TokenForm: Content { let label: String; let csrf: String }
struct CSRFForm: Content { let csrf: String }
struct DeleteDeviceForm: Content { let csrf: String; let confirmation: String }
struct RenameDeviceForm: Content { let csrf: String; let name: String }
struct AdministratorInviteCreateForm: Content { let csrf: String; let email: String; let role: String? }
struct AdministratorRoleForm: Content { let csrf: String; let role: String }
struct AdministratorMFARequirementForm: Content { let csrf: String; let required: String }
struct AdministratorInviteAcceptForm: Content { let csrf: String; let token: String; let password: String; let confirmPassword: String }
struct ChangePasswordForm: Content {
    let csrf: String; let currentPassword: String; let newPassword: String; let confirmPassword: String
}
struct PosturePolicyForm: Content {
    let csrf: String; let fileVault: String; let firewall: String
    let minimumMacOSVersion: String?; let minimumAgentVersion: String?; let freshnessSeconds: String?
}
struct PosturePolicyGroupForm: Content {
    let csrf: String; let name: String; let fileVault: String; let firewall: String
    let minimumMacOSVersion: String?; let minimumAgentVersion: String?; let freshnessSeconds: String
}
struct DevicePolicyGroupForm: Content { let csrf: String; let groupID: String }
struct BulkDevicePolicyGroupForm: Content { let csrf: String; let groupID: String; let deviceIDs: [UUID] }
struct RestorePolicyForm: Content { let csrf: String; let sequence: Int }
func redirect(_ path: String) -> Response { Response(status: .seeOther, headers: ["Location": path]) }

struct ValidPolicyGroupInput {
    let name: String
    let requireFileVault: Bool
    let requireFirewall: Bool
    let minimumMacOSVersion: String?
    let minimumAgentVersion: String?
    let freshnessSeconds: Int
}

func validatedPolicyGroup(_ form: PosturePolicyGroupForm) throws -> ValidPolicyGroupInput {
    let name = form.name.trimmingCharacters(in: .whitespacesAndNewlines)
    guard (1...60).contains(name.count),
          !name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
          ["required", "optional"].contains(form.fileVault),
          ["required", "optional"].contains(form.firewall) else {
        throw Abort(.badRequest, reason: "Enter a policy group name up to 60 printable characters and valid posture requirements")
    }
    let minimum = (form.minimumMacOSVersion ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    guard minimum.isEmpty || MacOSVersion.components(minimum) != nil else {
        throw Abort(.badRequest, reason: "Enter a numeric macOS version, such as 15.4 or 15.4.1")
    }
    let minimumAgent = (form.minimumAgentVersion ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    guard minimumAgent.isEmpty || AgentVersion.meetsMinimum(minimumAgent, minimum: minimumAgent) == true else {
        throw Abort(.badRequest, reason: "Enter a stable MacState agent version such as 0.1.0")
    }
    let raw = form.freshnessSeconds
    guard (1...5).contains(raw.utf8.count), raw.utf8.allSatisfy({ (48...57).contains($0) }),
          let freshness = Int(raw), (90...86_400).contains(freshness) else {
        throw Abort(.badRequest, reason: "Enter a freshness window between 90 and 86400 seconds")
    }
    return ValidPolicyGroupInput(name: name, requireFileVault: form.fileVault == "required",
        requireFirewall: form.firewall == "required", minimumMacOSVersion: minimum.isEmpty ? nil : minimum,
        minimumAgentVersion: minimumAgent.isEmpty ? nil : minimumAgent,
        freshnessSeconds: freshness)
}

struct FleetAlert {
    let deviceID: UUID
    let deviceName: String
    let reasons: [String]
    let guidance: [String]

    init(deviceID: UUID, deviceName: String, reasons: [String], guidance: [String] = []) {
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.reasons = reasons
        self.guidance = guidance
    }
}

struct FleetAlertPage {
    let total: Int
    let entries: [FleetAlert]
    let fingerprint: String
}
struct AlertSummary: Content {
    let count: Int
    let fingerprint: String
}

func alertFingerprintIdentities(deviceID: UUID, issues: [Pages.DeviceIssue]) -> [String] {
    issues.map { issue in
        let diagnostic = issue.code == "clock_ahead" ? "" : ":\(issue.message)"
        return "\(deviceID.uuidString):\(issue.code)\(diagnostic)"
    }.sorted()
}

private enum LoginAcceptance {
    case rejected
    case session
    case challenge(String, String)
}
private enum LoginMFAResult {
    case expired
    case invalid(remaining: Int)
    case authenticated
}

// Scan in bounded batches and retain only the requested alert page. Alerts are
// observations at request time, rather than a durable history of past alerts.
func fleetAlerts(on db: Database, policy: PosturePolicy, page: Int,
                 category: Pages.IssueCategory? = nil, now: Date = Date()) async throws -> FleetAlertPage {
    let groups = try await PosturePolicyGroup.query(on: db).all()
    let groupByID = Dictionary(uniqueKeysWithValues: groups.compactMap { group in group.id.map { ($0, group) } })
    let batchSize = 25
    let first = (page - 1) * 100
    var cursor: DeviceTimeline.Cursor?
    var count = 0
    var entries = [FleetAlert]()
    var hasher = SHA256()
    while true {
        let batch = try await DeviceTimeline.batch(on: db, after: cursor, limit: batchSize)
        for device in batch {
            let effectivePolicy: any PostureRequirementSet = device.policyGroupID.flatMap { groupByID[$0] } ?? policy
            let issues = Pages.activeIssues(device, policy: effectivePolicy, now: now)
                .filter { category == nil || $0.category == category }
            let reasons = issues.map(\.message)
            guard !reasons.isEmpty, let id = device.id else { continue }
            for identity in alertFingerprintIdentities(deviceID: id, issues: issues) {
                hasher.update(data: Data("\(identity)\n".utf8))
            }
            if count >= first && count < first + 100 {
                entries.append(FleetAlert(deviceID: id, deviceName: device.name, reasons: reasons,
                                          guidance: issues.map(\.guidance)))
            }
            count += 1
        }
        guard batch.count == batchSize, let last = batch.last else { break }
        cursor = try DeviceTimeline.Cursor(last)
    }
    let fingerprint = hasher.finalize().map { String(format: "%02x", $0) }.joined()
    return FleetAlertPage(total: count, entries: entries, fingerprint: fingerprint)
}

func registerRoutes(_ app: Application, web: WebConfiguration, alertWebhookEnabled: Bool = false,
                    mfaEncryptionKey: Data? = nil) throws {
    app.get("health") { req async throws -> Response in
        do {
            guard let sql = req.db as? SQLDatabase,
                  try await sql.raw("SELECT id FROM posture_policy WHERE id = \(bind: PosturePolicy.singletonID)").first() != nil else {
                throw Abort(.serviceUnavailable)
            }
        } catch {
            throw Abort(.serviceUnavailable, reason: "Database readiness check failed")
        }
        return Response(status: .ok, body: .init(string: "macstate-control-plane"))
    }
    app.get("live") { _ in "macstate-control-plane" }
    app.get("style.css") { _ -> Response in
        let response = Response(body: .init(string: Pages.css))
        response.headers.contentType = .css
        return response
    }
    app.get("alert-monitor.js") { _ -> Response in
        let response = Response(body: .init(string: AlertMonitor.script))
        response.headers.contentType = HTTPMediaType(type: "application", subType: "javascript")
        return response
    }
    app.get("login") { req async throws -> Response in
        let csrf = secret()
        let response = Pages.login(csrf: csrf)
        response.cookies["macstate_login_csrf"] = web.cookie(csrf, maxAge: 600)
        response.cookies["macstate_login_challenge"] = web.cookie("", maxAge: 0)
        return response
    }
    app.post("login") { req async throws -> Response in
        try web.checkOrigin(req)
        let input = try req.content.decode(LoginForm.self)
        guard let csrf = req.cookies["macstate_login_csrf"]?.string, csrf.count == 64,
              constantEqual(csrf, input.csrf), input.email.utf8.count <= 254,
              input.password.utf8.count <= 72 else { throw Abort(.forbidden) }
        let admin = try await Administrator.query(on: req.db).filter(\.$email == input.email.lowercased()).first()
        // Verify a dummy hash too, so unknown accounts take the same password path.
        let hash = admin?.passwordHash ?? "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYJrMQbMB0RFGfUCUJcFDR3md3Q1eBte"
        let valid = try await req.password.async.verify(input.password, created: hash)
        guard valid, let admin else { return Pages.login(csrf: csrf, error: "Email or password is incorrect.", status: .unauthorized) }
        let token = secret()
        let session = AdminSession(adminID: try admin.requireID(), tokenHash: digest(token), csrf: secret(),
                                   expiresAt: Date().addingTimeInterval(43200))
        // Serialize session creation with password changes. A password that
        // was verified before a change cannot create a surviving session after it.
        let accepted = try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            let id = try admin.requireID()
            _ = try await sql.raw("SELECT id FROM administrators WHERE id = \(bind: id) FOR UPDATE").all()
            guard let current = try await Administrator.find(id, on: db),
                  constantEqual(current.passwordHash, hash), current.disabledAt == nil else { return LoginAcceptance.rejected }
            if current.mfaEnabledAt != nil {
                try await sql.raw("DELETE FROM administrator_login_challenges WHERE admin_id = \(bind: id) OR expires_at <= now()").run()
                let challenge = secret()
                let challengeCSRF = secret()
                try await AdministratorLoginChallenge(tokenHash: digest(challenge), adminID: id,
                    expiresAt: Date().addingTimeInterval(300), csrfHash: digest(challengeCSRF)).create(on: db)
                return LoginAcceptance.challenge(challenge, challengeCSRF)
            }
            try await session.create(on: db)
            return LoginAcceptance.session
        }
        if case .rejected = accepted {
            return Pages.login(csrf: csrf, error: "Email or password is incorrect.", status: .unauthorized)
        }
        try await AdminSession.query(on: req.db).filter(\.$expiresAt < Date()).delete()
        let response: Response
        switch accepted {
        case .rejected:
            return Pages.login(csrf: csrf, error: "Email or password is incorrect.", status: .unauthorized)
        case .session:
            response = redirect("/")
            response.cookies["macstate_session"] = web.cookie(token, maxAge: 43200)
        case .challenge(let challenge, let challengeCSRF):
            response = Pages.loginMFA(csrf: challengeCSRF)
            response.cookies["macstate_login_challenge"] = web.cookie(challenge, maxAge: 300)
        }
        response.cookies["macstate_login_csrf"] = web.cookie("", maxAge: 0)
        return response
    }
    app.post("login", "mfa") { req async throws -> Response in
        try web.checkOrigin(req)
        let input = try req.content.decode(LoginMFACodeForm.self)
        guard let rawChallenge = req.cookies["macstate_login_challenge"]?.string,
              rawChallenge.count == 64, input.csrf.count == 64, input.code.utf8.count <= 29,
              let key = mfaEncryptionKey else { throw Abort(.forbidden) }
        let challengeHash = digest(rawChallenge)
        let sessionToken = secret()
        let sessionCSRF = secret()
        let result = try await req.db.transaction { db -> LoginMFAResult in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT token_hash FROM administrator_login_challenges WHERE token_hash = \(bind: challengeHash) FOR UPDATE").all()
            guard let challenge = try await AdministratorLoginChallenge.find(challengeHash, on: db),
                  challenge.expiresAt > Date(), challenge.attemptCount < 5,
                  constantEqual(challenge.csrfHash, digest(input.csrf)) else { return .expired }
            _ = try await sql.raw("SELECT id FROM administrators WHERE id = \(bind: challenge.adminID) FOR UPDATE").all()
            guard let admin = try await Administrator.find(challenge.adminID, on: db),
                  admin.disabledAt == nil, admin.mfaEnabledAt != nil,
                  let envelope = admin.mfaSecretCiphertext else {
                try await challenge.delete(on: db)
                return .expired
            }
            let authenticated: Bool
            var acceptedCounter: Int64?
            var usedRecoveryCode = false
            if let secretBytes = try? MFASecretEnvelope.open(envelope, using: key,
                authenticating: MFASecretEnvelope.context(forAdministrator: challenge.adminID)),
               let counter = MFATOTP.matchingCounter(input.code, secret: secretBytes, at: Date(), after: admin.mfaLastCounter) {
                acceptedCounter = counter
                authenticated = true
            } else if let codeHash = MFARecoveryCodes.hash(input.code) {
                let consumed = try await sql.raw("""
                    UPDATE administrator_mfa_recovery_codes SET consumed_at = now()
                    WHERE admin_id = \(bind: challenge.adminID) AND code_hash = \(bind: codeHash) AND consumed_at IS NULL
                    RETURNING code_hash
                    """).first() != nil
                authenticated = consumed
                usedRecoveryCode = consumed
            } else {
                authenticated = false
            }
            guard authenticated else {
                challenge.attemptCount += 1
                if challenge.attemptCount >= 5 { try await challenge.delete(on: db) }
                else { try await challenge.update(on: db) }
                return .invalid(remaining: max(0, 5 - challenge.attemptCount))
            }
            if let acceptedCounter { admin.mfaLastCounter = acceptedCounter }
            try await admin.update(on: db)
            if usedRecoveryCode {
                try await AdministratorSecurityAudit.record("recovery_code_used", targetID: challenge.adminID,
                    actorID: challenge.adminID, on: db)
            }
            try await challenge.delete(on: db)
            let session = AdminSession(adminID: challenge.adminID, tokenHash: digest(sessionToken), csrf: sessionCSRF,
                expiresAt: Date().addingTimeInterval(43200))
            try await session.create(on: db)
            return .authenticated
        }
        switch result {
        case .expired:
            let response = redirect("/login")
            response.cookies["macstate_login_challenge"] = web.cookie("", maxAge: 0)
            return response
        case .invalid(let remaining):
            let response = Pages.loginMFA(csrf: input.csrf,
                error: remaining == 0 ? "Too many attempts. Sign in again." : "Code not accepted. \(remaining) attempts remain.",
                status: .unauthorized)
            if remaining == 0 { response.cookies["macstate_login_challenge"] = web.cookie("", maxAge: 0) }
            return response
        case .authenticated:
            let response = redirect("/")
            response.cookies["macstate_session"] = web.cookie(sessionToken, maxAge: 43200)
            response.cookies["macstate_login_challenge"] = web.cookie("", maxAge: 0)
            return response
        }
    }
    app.post("logout") { req async throws -> Response in
        let session = try await administratorSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        try await session.delete(on: req.db)
        let response = redirect("/login")
        response.cookies["macstate_session"] = web.cookie("", maxAge: 0)
        return response
    }
    app.get("account") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        let admin = try await Administrator.find(session.adminID, on: req.db)
        let mfaRequired = try await AdministratorMFAPolicy.current(on: req.db).required
        return Pages.account(csrf: session.csrf, mfaEnabled: admin?.mfaEnabledAt != nil, mfaRequired: mfaRequired)
    }
    app.post("account", "mfa", "setup") { req async throws -> Response in
        let session = try await administratorSession(req)
        let input = try req.content.decode(MFASetupForm.self)
        try checkCSRF(input.csrf, session: session, req: req, web: web)
        guard let admin = try await Administrator.find(session.adminID, on: req.db) else { throw Abort(.unauthorized) }
        let verifiedHash = admin.passwordHash
        guard input.currentPassword.utf8.count <= 72,
              try await req.password.async.verify(input.currentPassword, created: verifiedHash) else {
            return Pages.account(csrf: session.csrf, mfaEnabled: admin.mfaEnabledAt != nil,
                error: "Current password is incorrect.", status: .unauthorized)
        }
        guard admin.mfaEnabledAt == nil else {
            return Pages.account(csrf: session.csrf, mfaEnabled: true, error: "MFA is already enabled.", status: .conflict)
        }
        guard let mfaEncryptionKey else { throw Abort(.serviceUnavailable, reason: "MFA encryption is not configured") }
        let pendingSecret = MFATOTP.randomSecret()
        let envelope = try MFASecretEnvelope.seal(pendingSecret, using: mfaEncryptionKey,
            authenticating: MFASecretEnvelope.context(forAdministrator: session.adminID))
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM administrators WHERE id = \(bind: session.adminID) FOR UPDATE").all()
            guard let current = try await Administrator.find(session.adminID, on: db),
                  constantEqual(current.passwordHash, verifiedHash), current.disabledAt == nil,
                  current.mfaEnabledAt == nil else { throw Abort(.conflict) }
            current.mfaPendingSecretCiphertext = envelope
            try await current.update(on: db)
        }
        let uri = try MFATOTP.provisioningURI(secret: pendingSecret, account: admin.email, issuer: "MacState")
        return Pages.mfaSetup(csrf: session.csrf, secret: MFABase32.encode(pendingSecret), uri: uri)
    }
    app.post("account", "mfa", "confirm") { req async throws -> Response in
        let session = try await administratorSession(req)
        let input = try req.content.decode(MFAConfirmForm.self)
        try checkCSRF(input.csrf, session: session, req: req, web: web)
        guard let mfaEncryptionKey else { throw Abort(.serviceUnavailable, reason: "MFA encryption is not configured") }
        let recoveryCodes = MFARecoveryCodes.generate()
        let codeHashes = recoveryCodes.compactMap(MFARecoveryCodes.hash)
        guard codeHashes.count == recoveryCodes.count else { throw Abort(.internalServerError) }
        let enabled = try await req.db.transaction { db -> Bool in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            try await AdministratorAccess.lock(sql)
            _ = try await sql.raw("SELECT id FROM administrators WHERE id = \(bind: session.adminID) FOR UPDATE").all()
            guard let admin = try await Administrator.find(session.adminID, on: db),
                  admin.disabledAt == nil, admin.mfaEnabledAt == nil,
                  let pending = admin.mfaPendingSecretCiphertext else { return false }
            let secretBytes = try MFASecretEnvelope.open(pending, using: mfaEncryptionKey,
                authenticating: MFASecretEnvelope.context(forAdministrator: session.adminID))
            guard let counter = MFATOTP.matchingCounter(input.code, secret: secretBytes, at: Date()) else { return false }
            admin.mfaSecretCiphertext = pending
            admin.mfaPendingSecretCiphertext = nil
            admin.mfaEnabledAt = Date()
            admin.mfaLastCounter = counter
            try await admin.update(on: db)
            try await AdministratorSecurityAudit.record("mfa_enabled", targetID: session.adminID,
                actorID: session.adminID, on: db)
            try await sql.raw("DELETE FROM administrator_login_challenges WHERE admin_id = \(bind: session.adminID)").run()
            try await sql.raw("DELETE FROM admin_sessions WHERE admin_id = \(bind: session.adminID) AND id <> \(bind: session.requireID())").run()
            try await sql.raw("DELETE FROM administrator_mfa_recovery_codes WHERE admin_id = \(bind: session.adminID)").run()
            for hash in codeHashes {
                try await sql.raw("INSERT INTO administrator_mfa_recovery_codes (admin_id, code_hash) VALUES (\(bind: session.adminID), \(bind: hash))").run()
            }
            return true
        }
        guard enabled else {
            return Pages.account(csrf: session.csrf, error: "That code was not accepted. Check the authenticator and try again.", status: .unauthorized)
        }
        return Pages.recoveryCodes(csrf: session.csrf, codes: recoveryCodes)
    }
    app.post("account", "mfa", "disable") { req async throws -> Response in
        let session = try await administratorSession(req)
        let input = try req.content.decode(MFADisableForm.self)
        try checkCSRF(input.csrf, session: session, req: req, web: web)
        guard let admin = try await Administrator.find(session.adminID, on: req.db) else { throw Abort(.unauthorized) }
        let verifiedHash = admin.passwordHash
        guard input.currentPassword.utf8.count <= 72,
              try await req.password.async.verify(input.currentPassword, created: verifiedHash) else {
            return Pages.account(csrf: session.csrf, mfaEnabled: true,
                error: "Current password is incorrect.", status: .unauthorized)
        }
        guard let mfaEncryptionKey else { throw Abort(.serviceUnavailable, reason: "MFA encryption is not configured") }
        let disabled = try await req.db.transaction { db -> Bool in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            try await AdministratorAccess.lock(sql)
            guard try await AdministratorMFAPolicy.current(on: db, lock: true).required == false else {
                throw Abort(.conflict, reason: "Turn off the administrator MFA requirement before disabling MFA")
            }
            _ = try await sql.raw("SELECT id FROM administrators WHERE id = \(bind: session.adminID) FOR UPDATE").all()
            guard let current = try await Administrator.find(session.adminID, on: db),
                  constantEqual(current.passwordHash, verifiedHash), current.disabledAt == nil,
                  current.mfaEnabledAt != nil, let envelope = current.mfaSecretCiphertext else { return false }
            let secretBytes = try MFASecretEnvelope.open(envelope, using: mfaEncryptionKey,
                authenticating: MFASecretEnvelope.context(forAdministrator: session.adminID))
            let counter = MFATOTP.matchingCounter(input.code, secret: secretBytes, at: Date(), after: current.mfaLastCounter)
            let recoveryHash = MFARecoveryCodes.hash(input.code)
            let recoveryAccepted: Bool
            if counter == nil, let recoveryHash {
                recoveryAccepted = try await sql.raw("""
                    UPDATE administrator_mfa_recovery_codes SET consumed_at = now()
                    WHERE admin_id = \(bind: session.adminID) AND code_hash = \(bind: recoveryHash) AND consumed_at IS NULL
                    RETURNING code_hash
                    """).first() != nil
            } else { recoveryAccepted = false }
            guard counter != nil || recoveryAccepted else { return false }
            if recoveryAccepted {
                try await AdministratorSecurityAudit.record("recovery_code_used", targetID: session.adminID,
                    actorID: session.adminID, on: db)
            }
            current.mfaSecretCiphertext = nil
            current.mfaPendingSecretCiphertext = nil
            current.mfaEnabledAt = nil
            current.mfaLastCounter = nil
            try await current.update(on: db)
            try await AdministratorSecurityAudit.record("mfa_disabled", targetID: session.adminID,
                actorID: session.adminID, on: db)
            try await sql.raw("DELETE FROM administrator_mfa_recovery_codes WHERE admin_id = \(bind: session.adminID)").run()
            try await sql.raw("DELETE FROM administrator_login_challenges WHERE admin_id = \(bind: session.adminID)").run()
            try await AdminSession.query(on: db).filter(\.$adminID == session.adminID).delete()
            return true
        }
        guard disabled else {
            return Pages.account(csrf: session.csrf, mfaEnabled: true,
                error: "That code was not accepted.", status: .unauthorized)
        }
        let response = redirect("/login")
        response.cookies["macstate_session"] = web.cookie("", maxAge: 0)
        return response
    }
    app.post("account", "password") { req async throws -> Response in
        let session = try await administratorSession(req)
        let input = try req.content.decode(ChangePasswordForm.self)
        try checkCSRF(input.csrf, session: session, req: req, web: web)
        guard let admin = try await Administrator.find(session.adminID, on: req.db) else { throw Abort(.unauthorized) }
        let mfaEnabled = admin.mfaEnabledAt != nil
        guard input.currentPassword.utf8.count <= 72,
              (16...72).contains(input.newPassword.utf8.count),
              input.newPassword == input.confirmPassword else {
            return Pages.account(csrf: session.csrf, mfaEnabled: mfaEnabled,
                error: "Use a matching new password of 16–72 UTF-8 bytes.", status: .badRequest)
        }
        let verifiedHash = admin.passwordHash
        guard try await req.password.async.verify(input.currentPassword, created: verifiedHash) else {
            return Pages.account(csrf: session.csrf, mfaEnabled: mfaEnabled,
                error: "Current password is incorrect.", status: .unauthorized)
        }
        let replacement = try await req.password.async.hash(input.newPassword)
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM administrators WHERE id = \(bind: session.adminID) FOR UPDATE").all()
            guard let current = try await Administrator.find(session.adminID, on: db),
                  constantEqual(current.passwordHash, verifiedHash),
                  current.disabledAt == nil,
                  let active = try await AdminSession.find(session.requireID(), on: db),
                  active.adminID == session.adminID, active.expiresAt > Date() else { throw Abort(.unauthorized) }
            current.passwordHash = replacement
            try await current.update(on: db)
            try await AdminSession.query(on: db).filter(\.$adminID == session.adminID).delete()
            try await sql.raw("DELETE FROM administrator_login_challenges WHERE admin_id = \(bind: session.adminID)").run()
        }
        let response = redirect("/login")
        response.cookies["macstate_session"] = web.cookie("", maxAge: 0)
        return response
    }
    app.get("administrators") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        let canManage = (try await Administrator.find(session.adminID, on: req.db))?.role == "administrator"
        let accessEvents = canManage ? try await AdministratorAccess.recent(on: req.db) : []
        return Pages.administrators(try await Administrator.query(on: req.db).all(),
                                    invites: try await AdministratorInvites.recent(on: req.db),
                                    accessEvents: accessEvents,
                                    mfaRequired: try await AdministratorMFAPolicy.current(on: req.db).required,
                                    currentAdminID: session.adminID, canManage: canManage, csrf: session.csrf)
    }
    app.post("administrators", "mfa-policy") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let input = try req.content.decode(AdministratorMFARequirementForm.self)
        try checkCSRF(input.csrf, session: session, req: req, web: web)
        guard input.required == "true" || input.required == "false" else { throw Abort(.badRequest) }
        try await AdministratorMFAPolicy.setRequired(input.required == "true", by: session.adminID, on: req.db)
        let response = redirect(input.required == "true" ? "/login" : "/administrators")
        if input.required == "true" { response.cookies["macstate_session"] = web.cookie("", maxAge: 0) }
        return response
    }
    app.post("administrators", ":id", "disable") { req async throws -> Response in
            let session = try await administratorWriterSession(req)
            try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
            guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
            try await AdministratorAccess.transition(id, by: session.adminID, disable: true, on: req.db)
            return redirect("/administrators")
        }
    app.post("administrators", ":id", "enable") { req async throws -> Response in
            let session = try await administratorWriterSession(req)
            try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
            guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
            try await AdministratorAccess.transition(id, by: session.adminID, disable: false, on: req.db)
            return redirect("/administrators")
        }
    app.post("administrators", ":id", "role") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(AdministratorRoleForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        try await AdministratorAccess.changeRole(id, by: session.adminID, to: form.role, on: req.db)
        return redirect("/administrators")
    }
    app.post("administrators", "invites") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let input = try req.content.decode(AdministratorInviteCreateForm.self)
        try checkCSRF(input.csrf, session: session, req: req, web: web)
        let email = input.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let role = input.role ?? "administrator"
        guard ["administrator", "viewer"].contains(role) else { throw Abort(.badRequest, reason: "Choose a supported account role") }
        let emailPattern = #"^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+$"#
        guard (3...254).contains(email.utf8.count), email.range(of: emailPattern, options: .regularExpression.union(.caseInsensitive)) != nil else {
            throw Abort(.badRequest, reason: "Enter a valid administrator email address")
        }
        let rawToken = secret()
        let expires = Date().addingTimeInterval(AdministratorInvites.lifetime)
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            try await AdministratorInvites.prune(on: db)
            try await AdministratorAccess.lock(sql)
            let mfaPolicy = try await AdministratorMFAPolicy.current(on: db, lock: true)
            guard role != "administrator" || !mfaPolicy.required else {
                throw Abort(.conflict, reason: "Administrator MFA is required. Invite this person as a viewer, then promote them after they enable MFA.")
            }
            _ = try await sql.raw("SELECT pg_advisory_xact_lock(hashtextextended(\(bind: email), 0))").all()
            let existingAdmin = try await sql.raw("SELECT id FROM administrators WHERE lower(email) = \(bind: email) LIMIT 1").all()
            guard existingAdmin.isEmpty else { throw Abort(.conflict, reason: "An administrator with this email already exists") }
            _ = try await sql.raw("SELECT id FROM administrator_invites WHERE lower(email) = \(bind: email) AND consumed_at IS NULL AND revoked_at IS NULL FOR UPDATE").all()
            if let existing = try await AdministratorInvite.query(on: db).filter(\.$email == email)
                .filter(\.$consumedAt == nil).filter(\.$revokedAt == nil).first() {
                guard existing.expiresAt <= Date() else { throw Abort(.conflict, reason: "An active invite already exists for this email") }
                existing.tokenHash = digest(rawToken); existing.createdBy = session.adminID
                existing.createdAt = Date(); existing.expiresAt = expires; existing.role = role
                try await existing.update(on: db)
            } else {
                try await AdministratorInvite(email: email, tokenHash: digest(rawToken), createdBy: session.adminID,
                                              expiresAt: expires, role: role).create(on: db)
            }
        }
        return Pages.administratorInvite(email: email, token: rawToken, expires: expires, origin: web.origin)
    }
    app.post("administrators", "invites", ":id", "revoke") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM administrator_invites WHERE id = \(bind: id) FOR UPDATE").all()
            guard let invite = try await AdministratorInvite.find(id, on: db) else { throw Abort(.notFound) }
            if invite.consumedAt == nil && invite.revokedAt == nil {
                invite.revokedAt = Date(); try await invite.update(on: db)
            }
        }
        return redirect("/administrators")
    }
    app.get("invite") { req async throws -> Response in
        let csrf = secret()
        let response = Pages.acceptAdministratorInvite(csrf: csrf)
        response.cookies["macstate_invite_csrf"] = .init(string: csrf, expires: Date().addingTimeInterval(600),
            maxAge: 600, path: "/invite", isSecure: web.secure, isHTTPOnly: true, sameSite: .strict)
        return response
    }
    app.post("invite") { req async throws -> Response in
        try web.checkOrigin(req)
        let input = try req.content.decode(AdministratorInviteAcceptForm.self)
        guard let cookieCSRF = req.cookies["macstate_invite_csrf"]?.string,
              cookieCSRF.count == 64, constantEqual(cookieCSRF, input.csrf) else { throw Abort(.forbidden) }
        guard input.token.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil,
              (16...72).contains(input.password.utf8.count), input.password == input.confirmPassword else {
            return Pages.acceptAdministratorInvite(csrf: input.csrf,
                error: "Use a valid invite token and matching password of 16–72 UTF-8 bytes.", status: .badRequest)
        }
        let tokenHash = digest(input.token)
        guard let preview = try await AdministratorInvite.query(on: req.db).filter(\.$tokenHash == tokenHash).first(),
              preview.consumedAt == nil, preview.revokedAt == nil, preview.expiresAt > Date() else {
            return Pages.acceptAdministratorInvite(csrf: input.csrf, error: "This invite is invalid, expired, or already used.", status: .unauthorized)
        }
        let passwordHash = try await req.password.async.hash(input.password)
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            try await AdministratorAccess.lock(sql)
            let mfaPolicy = try await AdministratorMFAPolicy.current(on: db, lock: true)
            _ = try await sql.raw("SELECT id FROM administrator_invites WHERE id = \(bind: preview.requireID()) FOR UPDATE").all()
            guard let invite = try await AdministratorInvite.find(preview.requireID(), on: db),
                  invite.consumedAt == nil, invite.revokedAt == nil, invite.expiresAt > Date() else {
                throw Abort(.unauthorized)
            }
            guard invite.role != "administrator" || !mfaPolicy.required else {
                throw Abort(.conflict, reason: "Administrator MFA is required. Ask the inviter for a viewer invite and enable MFA before promotion.")
            }
            let duplicate = try await sql.raw("SELECT id FROM administrators WHERE lower(email) = \(bind: invite.email) LIMIT 1").all()
            guard duplicate.isEmpty else { throw Abort(.conflict) }
            try await Administrator(email: invite.email, passwordHash: passwordHash, role: invite.role).create(on: db)
            invite.consumedAt = Date()
            try await invite.update(on: db)
        }
        let response = redirect("/login")
        response.cookies["macstate_invite_csrf"] = .init(string: "", expires: Date(timeIntervalSince1970: 1), maxAge: 0,
            path: "/invite", isSecure: web.secure, isHTTPOnly: true, sameSite: .strict)
        return response
    }
    app.get { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        let canManage = (try await Administrator.find(session.adminID, on: req.db))?.role == "administrator"
        let search = ((try? req.query.get(String.self, at: "q")) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard search.utf8.count <= 80, !search.utf8.contains(0) else { throw Abort(.badRequest) }
        func devicesQuery() -> QueryBuilder<Device> {
            let query = Device.query(on: req.db)
            if !search.isEmpty {
                // Bind the entire literal: %, _ and SQL syntax are not patterns.
                let condition: SQLQueryString = "position(lower(\(bind: search)) in lower(\"devices\".\"name\")) > 0"
                query.filter(.custom(condition))
            }
            return query
        }
        let total = try await devicesQuery().count()
        let pageCount = max(1, (total + 99) / 100)
        let rawPage = try? req.query.get(String.self, at: "page")
        let requested = rawPage.flatMap(Int.init) ?? 1
        let page = min(max(1, requested), pageCount)
        let offset = (page - 1) * 100
        let devices = try await devicesQuery().sort(\.$enrolledAt, .descending)
            .sort(\.$id, .descending).range(offset..<(offset + 100)).all()
        let enrollments = try await Enrollment.query(on: req.db).sort(\.$expiresAt, .descending).limit(20).all()
        let policy = try await PosturePolicy.current(on: req.db)
        let policyGroups = try await PosturePolicyGroup.query(on: req.db).sort(\.$name).all()
        let policyGroupMap = Dictionary(uniqueKeysWithValues: policyGroups.compactMap { group in group.id.map { ($0, group) } })
        let alerts = try await fleetAlerts(on: req.db, policy: policy, page: 1)
        return Pages.dashboard(devices: devices, enrollments: enrollments, csrf: session.csrf,
                               canManage: canManage,
                               policy: policy, policyGroups: policyGroupMap,
                               page: page, pageCount: pageCount, totalDevices: total,
                               fleetAlertCount: alerts.total, search: search)
    }
    app.get("inventory.csv") { req async throws -> Response in
        _ = try await administratorSession(req)
        let csv = try await InventoryExport.render(on: req.db)
        let response = Response(body: .init(string: csv))
        response.headers.replaceOrAdd(name: "Content-Type", value: "text/csv; charset=utf-8")
        response.headers.replaceOrAdd(name: "Content-Disposition", value: "attachment; filename=macstate-inventory.csv")
        response.headers.replaceOrAdd(name: "Cache-Control", value: "no-store")
        return response
    }
    app.get("alerts") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        let canManage = (try await Administrator.find(session.adminID, on: req.db))?.role == "administrator"
        let rawCategory = (try? req.query.get(String.self, at: "category")) ?? ""
        let category: Pages.IssueCategory?
        if rawCategory.isEmpty { category = nil }
        else if let parsed = Pages.IssueCategory(rawValue: rawCategory) { category = parsed }
        else { throw Abort(.badRequest, reason: "Unknown alert category") }
        let rawPage = try? req.query.get(String.self, at: "page")
        let requested = min(max(1, rawPage.flatMap(Int.init) ?? 1), 1_000_000)
        let policy = try await PosturePolicy.current(on: req.db)
        let alerts = try await fleetAlerts(on: req.db, policy: policy, page: requested, category: category)
        let pageCount = max(1, (alerts.total + 99) / 100)
        if requested > pageCount {
            return redirect("/alerts?page=\(pageCount)" + (category.map { "&category=\($0.rawValue)" } ?? ""))
        }
        return Pages.alerts(alerts.entries, total: alerts.total, pageNumber: requested,
                            pageCount: pageCount, category: category, csrf: session.csrf,
                            deliveryStatus: try await AlertNotificationStore.status(on: req.db, enabled: alertWebhookEnabled),
                            canManage: canManage)
    }
    app.get("alerts", "summary") { req async throws -> AlertSummary in
        _ = try await administratorSession(req)
        let policy = try await PosturePolicy.current(on: req.db)
        let alerts = try await fleetAlerts(on: req.db, policy: policy, page: 1)
        return AlertSummary(count: alerts.total, fingerprint: alerts.fingerprint)
    }
    app.get("alerts", "history") { req async throws -> Response in
        _ = try await administratorSession(req)
        return Pages.alertNotificationHistory(try await AlertNotificationStore.recent(on: req.db))
    }
    app.post("alerts", "webhook", "test") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        guard alertWebhookEnabled else { throw Abort(.conflict, reason: "Configure a server webhook before sending a test event") }
        let policy = try await PosturePolicy.current(on: req.db)
        let summary = try await fleetAlerts(on: req.db, policy: policy, page: 1)
        try await AlertNotificationStore.queueTest(summary, on: req.db)
        return redirect("/alerts/history")
    }
    app.get("policies") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        let canManage = (try await Administrator.find(session.adminID, on: req.db))?.role == "administrator"
        let groups = try await PosturePolicyGroup.query(on: req.db).sort(\.$name).all()
        guard let sql = req.db as? SQLDatabase else { throw Abort(.internalServerError) }
        let rows = try await sql.raw("""
            SELECT policy_group_id, count(*) AS assigned_count FROM devices
            WHERE policy_group_id IS NOT NULL GROUP BY policy_group_id
            """).all()
        var counts = [UUID: Int]()
        for row in rows {
            counts[try row.decode(column: "policy_group_id", as: UUID.self)] =
                try row.decode(column: "assigned_count", as: Int.self)
        }
        return Pages.policyGroups(groups, assignmentCounts: counts, canManage: canManage, csrf: session.csrf)
    }
    app.post("policy-groups") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(PosturePolicyGroupForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        let input = try validatedPolicyGroup(form)
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT pg_advisory_xact_lock(hashtextextended('macstate-policy-group-names', 0))").first()
            let duplicate = try await sql.raw("SELECT id FROM posture_policy_groups WHERE lower(name) = lower(\(bind: input.name)) LIMIT 1").first()
            guard duplicate == nil else { throw Abort(.conflict, reason: "A policy group with that name already exists") }
            let group = PosturePolicyGroup(name: input.name, requireFileVault: input.requireFileVault,
                requireFirewall: input.requireFirewall, minimumMacOSVersion: input.minimumMacOSVersion,
                minimumAgentVersion: input.minimumAgentVersion,
                freshnessSeconds: input.freshnessSeconds)
            try await group.create(on: db)
            let snapshot = try PolicyGroupSnapshot(group)
            try await PolicyGroupHistory.record(action: "created", groupID: snapshot.id, groupName: snapshot.name,
                administratorID: session.adminID, after: snapshot, on: db)
        }
        return redirect("/policies")
    }
    app.post("policy-groups", ":id") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(PosturePolicyGroupForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        let input = try validatedPolicyGroup(form)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT pg_advisory_xact_lock(hashtextextended('macstate-policy-group-names', 0))").first()
            _ = try await sql.raw("SELECT id FROM posture_policy_groups WHERE id = \(bind: id) FOR UPDATE").all()
            guard let group = try await PosturePolicyGroup.find(id, on: db) else { throw Abort(.notFound) }
            let duplicate = try await sql.raw("SELECT id FROM posture_policy_groups WHERE lower(name) = lower(\(bind: input.name)) AND id <> \(bind: id) LIMIT 1").first()
            guard duplicate == nil else { throw Abort(.conflict, reason: "A policy group with that name already exists") }
            let before = try PolicyGroupSnapshot(group)
            group.name = input.name
            group.requireFileVault = input.requireFileVault
            group.requireFirewall = input.requireFirewall
            group.minimumMacOSVersion = input.minimumMacOSVersion
            if form.minimumAgentVersion != nil { group.minimumAgentVersion = input.minimumAgentVersion }
            group.freshnessSeconds = input.freshnessSeconds
            let after = try PolicyGroupSnapshot(group)
            if before != after {
                try await group.update(on: db)
                try await PolicyGroupHistory.record(action: "updated", groupID: id, groupName: after.name,
                    administratorID: session.adminID, before: before, after: after, on: db)
            }
        }
        return redirect("/policies")
    }
    app.post("policy-groups", ":id", "delete") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM posture_policy_groups WHERE id = \(bind: id) FOR UPDATE").all()
            guard let group = try await PosturePolicyGroup.find(id, on: db) else { throw Abort(.notFound) }
            let assigned = try await Device.query(on: db).filter(\.$policyGroupID == id).count()
            guard assigned == 0 else { throw Abort(.conflict, reason: "Unassign devices before deleting this policy group") }
            let before = try PolicyGroupSnapshot(group)
            try await PolicyGroupHistory.record(action: "deleted", groupID: id, groupName: before.name,
                administratorID: session.adminID, before: before, on: db)
            try await group.delete(on: db)
        }
        return redirect("/policies")
    }
    app.get("policy-group-history") { req async throws -> Response in
        _ = try await administratorSession(req)
        return Pages.policyGroupHistory(try await PolicyGroupHistory.recent(on: req.db), csrf: "")
    }
    app.get("policy-history") { req async throws -> Response in
        let session = try await administratorSession(req)
        let canManage = (try await Administrator.find(session.adminID, on: req.db))?.role == "administrator"
        return Pages.policyHistory(try await PolicyHistory.recent(on: req.db), canManage: canManage, csrf: session.csrf)
    }
    app.post("policy-history", "restore") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(RestorePolicyForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        guard form.sequence > 0 else { throw Abort(.badRequest) }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM posture_policy WHERE id = \(bind: PosturePolicy.singletonID) FOR UPDATE").all()
            guard let historical = try await PolicyHistory.find(form.sequence, on: db) else { throw Abort(.notFound) }
            let policy = try await PosturePolicy.current(on: db)
            let before = PolicyValues(policy)
            let after = historical.restoredValues
            if before != after {
                policy.requireFileVault = after.fileVault; policy.requireFirewall = after.firewall
                policy.minimumMacOSVersion = after.minimum; policy.freshnessSeconds = after.freshness
                policy.minimumAgentVersion = after.minimumAgentVersion
                try await policy.update(on: db)
                try await PolicyHistory.record(before: before, after: after, administratorID: session.adminID,
                                               restoresSequence: historical.sequence, on: db)
            }
        }
        return redirect("/policy-history")
    }
    app.post("posture-policy") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(PosturePolicyForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        guard ["required", "optional"].contains(form.fileVault),
              ["required", "optional"].contains(form.firewall) else { throw Abort(.badRequest) }
        let minimum = (form.minimumMacOSVersion ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard minimum.isEmpty || MacOSVersion.components(minimum) != nil else {
            throw Abort(.badRequest, reason: "Enter a numeric macOS version, such as 15.4 or 15.4.1")
        }
        let minimumAgent = (form.minimumAgentVersion ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard minimumAgent.isEmpty || AgentVersion.meetsMinimum(minimumAgent, minimum: minimumAgent) == true else {
            throw Abort(.badRequest, reason: "Enter a stable MacState agent version such as 0.1.0")
        }
        let freshness: Int?
        if let raw = form.freshnessSeconds {
            guard (1...5).contains(raw.utf8.count), raw.utf8.allSatisfy({ (48...57).contains($0) }),
                  let value = Int(raw), (90...86_400).contains(value) else {
                throw Abort(.badRequest, reason: "Enter a freshness window between 90 and 86400 seconds")
            }
            freshness = value
        } else { freshness = nil } // Older, already-open forms preserve the current setting.
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM posture_policy WHERE id = \(bind: PosturePolicy.singletonID) FOR UPDATE").all()
            let policy = try await PosturePolicy.current(on: db)
            let before = PolicyValues(policy)
            policy.requireFileVault = form.fileVault == "required"
            policy.requireFirewall = form.firewall == "required"
            policy.minimumMacOSVersion = minimum.isEmpty ? nil : minimum
            if form.minimumAgentVersion != nil { policy.minimumAgentVersion = minimumAgent.isEmpty ? nil : minimumAgent }
            if let freshness { policy.freshnessSeconds = freshness }
            let after = PolicyValues(policy)
            if before != after {
                try await policy.update(on: db)
                try await PolicyHistory.record(before: before, after: after, administratorID: session.adminID, on: db)
            }
        }
        return redirect("/")
    }
    app.post("enrollments") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(TokenForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        let label = form.label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...80).contains(label.count) else { throw Abort(.badRequest) }
        let raw = secret()
        let enrollment = Enrollment(label: label, tokenHash: digest(raw))
        try await req.db.transaction { db in
            try await EnrollmentRetention.pruneExpired(on: db)
            try await enrollment.create(on: db)
        }
        return Pages.enrollment(token: raw, label: label, expires: enrollment.expiresAt,
                                origin: web.origin, csrf: session.csrf)
    }
    app.post("enrollments", ":id", "revoke") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        // Same row lock as enrollment consumption: revoke cannot race a successful consume.
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM enrollment_tokens WHERE id = \(bind: id) FOR UPDATE").all()
            guard let item = try await Enrollment.find(id, on: db) else { throw Abort(.notFound) }
            if item.consumedAt == nil {
                // A revoked unused token has no device retry to preserve.
                try await item.delete(on: db)
            }
        }
        return redirect("/")
    }
    app.get("devices", ":id") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        let canManage = (try await Administrator.find(session.adminID, on: req.db))?.role == "administrator"
        guard let id = req.parameters.get("id", as: UUID.self),
              let device = try await Device.find(id, on: req.db) else { throw Abort(.notFound) }
        let groups = try await PosturePolicyGroup.query(on: req.db).sort(\.$name).all()
        let group = device.policyGroupID.flatMap { groupID in groups.first { $0.id == groupID } }
        let defaultPolicy = try await PosturePolicy.current(on: req.db)
        let effectivePolicy: any PostureRequirementSet = group ?? defaultPolicy
        let receipts = try await CheckInReceipt.query(on: req.db).filter(\.$deviceID == id)
            .sort(\.$receivedAt, .descending).sort(\.$id, .descending).limit(25).all()
        return Pages.device(device, csrf: session.csrf,
                            policy: effectivePolicy,
                            policyGroups: groups,
                            checkIns: receipts.map(\.receivedAt),
                            nameChanges: try await DeviceNameHistory.recent(deviceID: id, on: req.db),
                            canManage: canManage)
    }
    app.get("devices", ":id", "activity") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        guard let id = req.parameters.get("id", as: UUID.self),
              let device = try await Device.find(id, on: req.db) else { throw Abort(.notFound) }
        let requested = min(max(1, (try? req.query.get(String.self, at: "page")).flatMap(Int.init) ?? 1), 1_000_000)
        let (total, entries) = try await RepairHistory.page(deviceID: id, number: requested, on: req.db)
        let pages = max(1, (total + RepairHistory.pageSize - 1) / RepairHistory.pageSize)
        if requested > pages { return redirect("/devices/\(id.uuidString)/activity?page=\(pages)") }
        return Pages.repairHistory(device, entries: entries, total: total, pageNumber: requested,
                                   pageCount: pages, csrf: session.csrf)
    }
    app.post("devices", ":id", "policy-group") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(DevicePolicyGroupForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        guard let deviceID = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        let selectedID: UUID?
        if form.groupID.isEmpty { selectedID = nil }
        else if let value = UUID(uuidString: form.groupID) { selectedID = value }
        else { throw Abort(.badRequest, reason: "Choose an available policy group") }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM devices WHERE id = \(bind: deviceID) FOR UPDATE").all()
            guard let device = try await Device.find(deviceID, on: db) else { throw Abort(.notFound) }
            let previousID = device.policyGroupID
            guard previousID != selectedID else { return }
            let oldGroup: PosturePolicyGroup?
            if let previousID { oldGroup = try await PosturePolicyGroup.find(previousID, on: db) }
            else { oldGroup = nil }
            let newGroup: PosturePolicyGroup?
            if let selectedID {
                _ = try await sql.raw("SELECT id FROM posture_policy_groups WHERE id = \(bind: selectedID) FOR UPDATE").all()
                guard let group = try await PosturePolicyGroup.find(selectedID, on: db) else {
                    throw Abort(.badRequest, reason: "Choose an available policy group")
                }
                newGroup = group
            } else { newGroup = nil }
            let oldSnapshot = try oldGroup.map { try PolicyGroupSnapshot($0) }
            let newSnapshot = try newGroup.map { try PolicyGroupSnapshot($0) }
            device.policyGroupID = selectedID
            try await device.update(on: db)
            guard let auditGroup = newSnapshot ?? oldSnapshot else { throw Abort(.internalServerError) }
            try await PolicyGroupHistory.record(action: selectedID == nil ? "unassigned" : "assigned",
                groupID: auditGroup.id, groupName: auditGroup.name, administratorID: session.adminID,
                deviceID: deviceID, deviceName: device.name, before: oldSnapshot, after: newSnapshot, on: db)
        }
        return redirect("/devices/\(deviceID.uuidString)")
    }
    app.post("devices", "policy-group", "bulk") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(BulkDevicePolicyGroupForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        guard (1...100).contains(form.deviceIDs.count), Set(form.deviceIDs).count == form.deviceIDs.count else {
            throw Abort(.badRequest, reason: "Select between 1 and 100 unique devices on this page")
        }
        let selectedID: UUID?
        if form.groupID.isEmpty { selectedID = nil }
        else if let value = UUID(uuidString: form.groupID) { selectedID = value }
        else { throw Abort(.badRequest, reason: "Choose an available policy group") }
        let deviceIDs = form.deviceIDs.sorted { $0.uuidString < $1.uuidString }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            var lockQuery: SQLQueryString = "SELECT id FROM devices WHERE id IN ("
            for (index, id) in deviceIDs.enumerated() {
                if index > 0 { lockQuery.appendLiteral(", ") }
                lockQuery.appendInterpolation(bind: id)
            }
            lockQuery.appendLiteral(") ORDER BY id FOR UPDATE")
            let lockedRows = try await sql.raw(lockQuery).all()
            let lockedIDs = Set(try lockedRows.map { try $0.decode(column: "id", as: UUID.self) })
            guard lockedIDs == Set(deviceIDs) else { throw Abort(.notFound, reason: "One or more selected devices no longer exist") }
            let devices = try await Device.query(on: db).filter(\.$id ~~ deviceIDs).sort(\.$id).all()
            guard devices.count == deviceIDs.count else { throw Abort(.notFound) }

            let newGroup: PosturePolicyGroup?
            if let selectedID {
                _ = try await sql.raw("SELECT id FROM posture_policy_groups WHERE id = \(bind: selectedID) FOR UPDATE").all()
                guard let group = try await PosturePolicyGroup.find(selectedID, on: db) else {
                    throw Abort(.badRequest, reason: "Choose an available policy group")
                }
                newGroup = group
            } else { newGroup = nil }
            let newSnapshot = try newGroup.map { try PolicyGroupSnapshot($0) }
            for device in devices where device.policyGroupID != selectedID {
                let oldGroup: PosturePolicyGroup?
                if let previousID = device.policyGroupID {
                    oldGroup = try await PosturePolicyGroup.find(previousID, on: db)
                } else { oldGroup = nil }
                let oldSnapshot = try oldGroup.map { try PolicyGroupSnapshot($0) }
                device.policyGroupID = selectedID
                try await device.update(on: db)
                guard let auditGroup = newSnapshot ?? oldSnapshot else { throw Abort(.internalServerError) }
                try await PolicyGroupHistory.record(action: selectedID == nil ? "unassigned" : "assigned",
                    groupID: auditGroup.id, groupName: auditGroup.name, administratorID: session.adminID,
                    deviceID: try device.requireID(), deviceName: device.name,
                    before: oldSnapshot, after: newSnapshot, on: db)
            }
        }
        return redirect("/")
    }
    app.post("devices", ":id", "name") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(RenameDeviceForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        let name = form.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...80).contains(name.count), !name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            throw Abort(.badRequest, reason: "Device name must contain 1–80 printable characters")
        }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM devices WHERE id = \(bind: id) FOR UPDATE").all()
            guard let device = try await Device.find(id, on: db) else { throw Abort(.notFound) }
            let previous = device.name
            guard previous != name else { return }
            device.name = name
            try await device.update(on: db)
            try await DeviceNameHistory.record(deviceID: id, administratorID: session.adminID,
                                                previous: previous, current: name, on: db)
        }
        return redirect("/devices/\(id.uuidString)")
    }
    app.post("devices", ":id", "revoke") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM devices WHERE id = \(bind: id) FOR UPDATE").all()
            guard let device = try await Device.find(id, on: db) else { throw Abort(.notFound) }
            device.revokedAt = Date(); try await device.update(on: db)
            try await EnrollmentRetention.removeRetryState(deviceID: id, on: db)
        }
        return redirect("/devices/" + id.uuidString)
    }
    app.get("devices", ":id", "delete") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        guard (try await Administrator.find(session.adminID, on: req.db))?.role == "administrator" else {
            throw Abort(.forbidden, reason: "Administrator role required")
        }
        guard let id = req.parameters.get("id", as: UUID.self),
              let device = try await Device.find(id, on: req.db) else { throw Abort(.notFound) }
        guard device.revokedAt != nil else { throw Abort(.conflict, reason: "Revoke the device before deleting its record") }
        return Pages.confirmDeviceDeletion(device, csrf: session.csrf)
    }
    app.post("devices", ":id", "delete") { req async throws -> Response in
        let session = try await administratorWriterSession(req)
        let form = try req.content.decode(DeleteDeviceForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        guard form.confirmation == "delete" else { throw Abort(.badRequest) }
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM devices WHERE id = \(bind: id) FOR UPDATE").all()
            guard let device = try await Device.find(id, on: db) else { throw Abort(.notFound) }
            guard device.revokedAt != nil else { throw Abort(.conflict, reason: "Revoke the device before deleting its record") }
            try await EnrollmentRetention.removeRetryState(deviceID: id, on: db)
            try await device.delete(on: db)
        }
        return redirect("/")
    }
    app.get("api", "v1", "capabilities") { _ in ServerCapabilities(retryableEnrollment: true) }
    app.post("api", "v1", "enroll") { req async throws -> EnrollmentResponse in
        let input = try req.content.decode(EnrollmentRequest.self)
        let name = input.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard input.token.count == 64, (1...80).contains(name.count), input.platformVersion.count <= 200,
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { throw Abort(.badRequest) }
        if let candidate = input.deviceToken {
            guard candidate.utf8.count == 64, candidate.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
                throw Abort(.badRequest)
            }
        }
        return try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase,
                  let row = try await sql.raw("SELECT id FROM enrollment_tokens WHERE token_hash = \(bind: digest(input.token)) FOR UPDATE").first()
            else { throw Abort(.unauthorized) }
            let id = try row.decode(column: "id", as: UUID.self)
            guard let enrollment = try await Enrollment.find(id, on: db) else { throw Abort(.unauthorized) }
            if enrollment.consumedAt != nil {
                guard let candidate = input.deviceToken, let deviceID = enrollment.deviceID,
                      let device = try await Device.find(deviceID, on: db), device.revokedAt == nil,
                      constantEqual(device.tokenHash, digest(candidate)) else { throw Abort(.unauthorized) }
                return EnrollmentResponse(deviceID: deviceID, deviceToken: candidate)
            }
            guard enrollment.expiresAt > Date() else { throw Abort(.unauthorized) }
            let deviceToken = input.deviceToken ?? secret()
            let device = Device(name: name, platformVersion: input.platformVersion, tokenHash: digest(deviceToken))
            try await device.create(on: db)
            enrollment.consumedAt = Date()
            if input.deviceToken != nil { enrollment.deviceID = try device.requireID() }
            try await enrollment.update(on: db)
            return EnrollmentResponse(deviceID: try device.requireID(), deviceToken: deviceToken)
        }
    }
    app.get("api", "v1", "policy") { req async throws -> ApprovedPolicy in
        _ = try await deviceIdentity(req)
        return .baseline
    }
    app.post("api", "v1", "check-ins") { req async throws -> CheckInResponse in
        let identity = try await deviceIdentity(req)
        let input = try req.content.decode(DeviceCheckIn.self)
        guard input.policy == .baseline, input.report.protocolVersion == 1,
              input.report.events.count <= 100 else { throw Abort(.unprocessableEntity) }
        if let posture = input.report.posture {
            guard (1...32).contains(posture.macOSVersion.utf8.count),
                  (1...64).contains(posture.hardwareModel.utf8.count) else { throw Abort(.unprocessableEntity) }
        }
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
        let report = String(decoding: try encoder.encode(input.report), as: UTF8.self)
        guard report.utf8.count <= 400_000 else { throw Abort(.payloadTooLarge) }
        let deviceID = try identity.requireID()
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM devices WHERE id = \(bind: deviceID) FOR UPDATE").all()
            guard let device = try await Device.find(deviceID, on: db), device.revokedAt == nil else { throw Abort(.unauthorized) }
            if try await CheckInReceipt.query(on: db).filter(\.$deviceID == deviceID)
                .filter(\.$batchID == input.batchID).first() != nil { return }
            try await CheckInReceipt(deviceID: deviceID, batchID: input.batchID).create(on: db)
            try await RepairHistory.remember(input.report.events, deviceID: deviceID, on: db)
            let receivedAt = Date()
            let observedAt = ObservationTime.effective(input.observedAt, received: receivedAt)
            device.lastSeen = receivedAt
            // Offline retries must not overwrite a newer observation with an older one.
            if ObservationTime.shouldReplace(previous: device.observedAt, candidate: observedAt, received: receivedAt) {
                var acceptedReport = input.report
                acceptedReport.agentVersion = AgentVersion.validated(input.report.agentVersion)
                let previous = device.latestReport?.data(using: .utf8).flatMap { data -> FleetReport? in
                    let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
                    return try? decoder.decode(FleetReport.self, from: data)
                }
                let comparison = previous?.posture ?? previous?.lastKnownPosture
                // Never trust a device-supplied comparison point or history.
                // A missing current posture must remain unknown in the dashboard.
                acceptedReport.lastKnownPosture = input.report.posture ?? comparison
                acceptedReport.clockAheadSeconds = ObservationTime.clockAheadSeconds(input.observedAt, received: receivedAt)
                acceptedReport.postureChanges = PostureHistory.appending(
                    previous?.postureChanges ?? [], from: comparison, to: input.report.posture,
                    previousAgentVersion: previous?.agentVersion, currentAgentVersion: acceptedReport.agentVersion,
                    hasPreviousReport: previous != nil, observedAt: observedAt)
                let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
                device.observedAt = observedAt
                device.latestReport = String(decoding: try encoder.encode(acceptedReport), as: UTF8.self)
            }
            try await device.update(on: db)
            try await CheckInReceipt.query(on: db).filter(\.$deviceID == deviceID)
                .filter(\.$receivedAt < Date().addingTimeInterval(-604800)).delete()
        }
        return CheckInResponse(batchID: input.batchID)
    }
}
