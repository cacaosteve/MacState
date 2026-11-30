import Vapor
import Fluent
import Crypto

func digest(_ value: String) -> String {
    SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
}
func secret() -> String {
    (0..<32).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
}
func constantEqual(_ lhs: String, _ rhs: String) -> Bool {
    guard lhs.utf8.count == rhs.utf8.count else { return false }
    return zip(lhs.utf8, rhs.utf8).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
}
struct WebConfiguration: Sendable {
    let origin: String
    var secure: Bool { origin.hasPrefix("https://") }
    func checkOrigin(_ req: Request) throws {
        guard req.headers.first(name: .origin) == origin else { throw Abort(.forbidden, reason: "Invalid form origin") }
    }
    func cookie(_ value: String, maxAge: Int) -> HTTPCookies.Value {
        .init(string: value, expires: Date().addingTimeInterval(Double(maxAge)), maxAge: maxAge,
              path: "/", isSecure: secure, isHTTPOnly: true, sameSite: .lax)
    }
}
func administratorSession(_ req: Request) async throws -> AdminSession {
    guard let token = req.cookies["macstate_session"]?.string, token.count == 64,
          let session = try await AdminSession.query(on: req.db).filter(\.$tokenHash == digest(token))
            .filter(\.$expiresAt > Date()).first() else { throw Abort(.unauthorized) }
    return session
}
func deviceIdentity(_ req: Request) async throws -> Device {
    guard let token = req.headers.bearerAuthorization?.token, token.count == 64,
          let device = try await Device.query(on: req.db).filter(\.$tokenHash == digest(token))
            .filter(\.$revokedAt == nil).first() else { throw Abort(.unauthorized) }
    return device
}
func checkCSRF(_ csrf: String, session: AdminSession, req: Request, web: WebConfiguration) throws {
    try web.checkOrigin(req)
    guard constantEqual(csrf, session.csrf) else { throw Abort(.forbidden, reason: "Invalid form token") }
}
actor LoginLimiter {
    private var entries: [String: (Date, Int)] = [:]
    func allow(_ key: String, limit: Int) -> Bool {
        let now = Date()
        if entries.count > 1000 { entries = entries.filter { now.timeIntervalSince($0.value.0) < 60 } }
        let previous = entries[key] ?? (now, 0)
        let active = now.timeIntervalSince(previous.0) < 60 ? previous : (now, 0)
        guard active.1 < limit, entries.count < 10000 else { return false }
        entries[key] = (active.0, active.1 + 1)
        return true
    }
}
struct SecurityHeaders: AsyncMiddleware {
    let limiter = LoginLimiter()
    func respond(to req: Request, chainingTo next: AsyncResponder) async throws -> Response {
        if req.method == .POST && ["/login", "/api/v1/enroll"].contains(req.url.path) {
            let key = (req.remoteAddress?.ipAddress ?? "unknown") + req.url.path
            guard await limiter.allow(key, limit: 30) else { throw Abort(.tooManyRequests) }
        }
        let response = try await next.respond(to: req)
        response.headers.replaceOrAdd(name: .cacheControl, value: "no-store")
        response.headers.replaceOrAdd(name: "X-Content-Type-Options", value: "nosniff")
        response.headers.replaceOrAdd(name: "Referrer-Policy", value: "no-referrer")
        response.headers.replaceOrAdd(name: "Content-Security-Policy",
            value: "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        return response
    }
}
