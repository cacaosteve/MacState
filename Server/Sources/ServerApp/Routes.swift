import Vapor
import Fluent
import SQLKit
import MacStateProtocol

extension EnrollmentRequest: @retroactive Content {}
extension EnrollmentResponse: @retroactive Content {}
extension DeviceCheckIn: @retroactive Content {}
extension CheckInResponse: @retroactive Content {}
extension ApprovedPolicy: @retroactive Content {}
struct LoginForm: Content { let email: String; let password: String; let csrf: String }
struct TokenForm: Content { let label: String; let csrf: String }
struct CSRFForm: Content { let csrf: String }
func redirect(_ path: String) -> Response { Response(status: .seeOther, headers: ["Location": path]) }

func registerRoutes(_ app: Application, web: WebConfiguration) throws {
    app.get("health") { _ in "macstate-control-plane" }
    app.get("style.css") { _ -> Response in
        let response = Response(body: .init(string: Pages.css))
        response.headers.contentType = .css
        return response
    }
    app.get("login") { req async throws -> Response in
        let csrf = secret()
        let response = Pages.login(csrf: csrf)
        response.cookies["macstate_login_csrf"] = web.cookie(csrf, maxAge: 600)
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
        try await session.create(on: req.db)
        try await AdminSession.query(on: req.db).filter(\.$expiresAt < Date()).delete()
        let response = redirect("/")
        response.cookies["macstate_session"] = web.cookie(token, maxAge: 43200)
        response.cookies["macstate_login_csrf"] = web.cookie("", maxAge: 0)
        return response
    }
    app.post("logout") { req async throws -> Response in
        let session = try await administratorSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        try await session.delete(on: req.db)
        let response = redirect("/login")
        response.cookies["macstate_session"] = web.cookie("", maxAge: 0)
        return response
    }
    app.get { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        let devices = try await Device.query(on: req.db).sort(\.$enrolledAt, .descending).limit(100).all()
        let enrollments = try await Enrollment.query(on: req.db).sort(\.$expiresAt, .descending).limit(20).all()
        return Pages.dashboard(devices: devices, enrollments: enrollments, csrf: session.csrf)
    }
    app.post("enrollments") { req async throws -> Response in
        let session = try await administratorSession(req)
        let form = try req.content.decode(TokenForm.self)
        try checkCSRF(form.csrf, session: session, req: req, web: web)
        let label = form.label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (1...80).contains(label.count) else { throw Abort(.badRequest) }
        let raw = secret()
        let enrollment = Enrollment(label: label, tokenHash: digest(raw))
        try await enrollment.create(on: req.db)
        return Pages.enrollment(token: raw, label: label, expires: enrollment.expiresAt,
                                origin: web.origin, csrf: session.csrf)
    }
    app.post("enrollments", ":id", "revoke") { req async throws -> Response in
        let session = try await administratorSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        // Same row lock as enrollment consumption: revoke cannot race a successful consume.
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM enrollment_tokens WHERE id = \(bind: id) FOR UPDATE").all()
            guard let item = try await Enrollment.find(id, on: db) else { throw Abort(.notFound) }
            if item.consumedAt == nil { item.consumedAt = Date(); try await item.update(on: db) }
        }
        return redirect("/")
    }
    app.get("devices", ":id") { req async throws -> Response in
        guard let session = try? await administratorSession(req) else { return redirect("/login") }
        guard let id = req.parameters.get("id", as: UUID.self),
              let device = try await Device.find(id, on: req.db) else { throw Abort(.notFound) }
        return Pages.device(device, csrf: session.csrf)
    }
    app.post("devices", ":id", "revoke") { req async throws -> Response in
        let session = try await administratorSession(req)
        try checkCSRF(req.content.decode(CSRFForm.self).csrf, session: session, req: req, web: web)
        guard let id = req.parameters.get("id", as: UUID.self) else { throw Abort(.notFound) }
        try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
            _ = try await sql.raw("SELECT id FROM devices WHERE id = \(bind: id) FOR UPDATE").all()
            guard let device = try await Device.find(id, on: db) else { throw Abort(.notFound) }
            device.revokedAt = Date(); try await device.update(on: db)
        }
        return redirect("/devices/" + id.uuidString)
    }
    app.post("api", "v1", "enroll") { req async throws -> EnrollmentResponse in
        let input = try req.content.decode(EnrollmentRequest.self)
        let name = input.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard input.token.count == 64, (1...80).contains(name.count), input.platformVersion.count <= 200,
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { throw Abort(.badRequest) }
        return try await req.db.transaction { db in
            guard let sql = db as? SQLDatabase,
                  let row = try await sql.raw("SELECT id FROM enrollment_tokens WHERE token_hash = \(bind: digest(input.token)) FOR UPDATE").first()
            else { throw Abort(.unauthorized) }
            let id = try row.decode(column: "id", as: UUID.self)
            guard let enrollment = try await Enrollment.find(id, on: db),
                  enrollment.consumedAt == nil, enrollment.expiresAt > Date() else { throw Abort(.unauthorized) }
            let deviceToken = secret()
            let device = Device(name: name, platformVersion: input.platformVersion, tokenHash: digest(deviceToken))
            try await device.create(on: db)
            enrollment.consumedAt = Date(); try await enrollment.update(on: db)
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
              input.report.events.count <= 100, input.observedAt.timeIntervalSinceNow <= 300 else { throw Abort(.unprocessableEntity) }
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
            device.lastSeen = Date()
            // Offline retries must not overwrite a newer observation with an older one.
            if device.observedAt == nil || input.observedAt >= device.observedAt! {
                device.observedAt = input.observedAt; device.latestReport = report
            }
            try await device.update(on: db)
            try await CheckInReceipt.query(on: db).filter(\.$deviceID == deviceID)
                .filter(\.$receivedAt < Date().addingTimeInterval(-604800)).delete()
        }
        return CheckInResponse(batchID: input.batchID)
    }
}
