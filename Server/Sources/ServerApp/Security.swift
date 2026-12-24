import Vapor
import Fluent
import Crypto
#if os(Linux)
import Glibc
#else
import Darwin
#endif

enum SecretConfiguration {
    // Docker Compose can mount secrets as files. Never include the value or
    // the path in an error, and fail closed on ambiguous configuration.
    static func resolve(name: String, direct: String?, file: String?, limit: Int = 8192) throws -> String? {
        guard direct == nil || file == nil else {
            throw Abort(.internalServerError, reason: "Specify only one source for \(name)")
        }
        guard let file else { return direct }
        guard file.hasPrefix("/"), (1...1_048_576).contains(limit) else {
            throw Abort(.internalServerError, reason: "Invalid secret file for \(name)")
        }
        let fd = open(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw Abort(.internalServerError, reason: "Cannot read secret file for \(name)") }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_size > 0, info.st_size <= Int64(limit) else {
            throw Abort(.internalServerError, reason: "Invalid secret file for \(name)")
        }
        var data = Data(); var buffer = [UInt8](repeating: 0, count: min(limit + 1, 4096))
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw Abort(.internalServerError, reason: "Cannot read secret file for \(name)") }
            if count == 0 { break }
            data.append(contentsOf: buffer.prefix(count))
            guard data.count <= limit else { throw Abort(.internalServerError, reason: "Invalid secret file for \(name)") }
        }
        guard !data.isEmpty, let result = String(data: data, encoding: .utf8), !result.utf8.contains(0) else {
            throw Abort(.internalServerError, reason: "Invalid secret file for \(name)")
        }
        return result
    }
    static func environment(_ name: String) throws -> String? {
        try resolve(name: name, direct: Environment.get(name), file: Environment.get(name + "_FILE"))
    }
}

enum RateLimitIdentity {
    static func canonical(_ value: String) -> String? {
        var v4 = in_addr()
        var v6 = in6_addr()
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if value.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            guard inet_ntop(AF_INET, &v4, &output, socklen_t(output.count)) != nil else { return nil }
        } else if value.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            guard inet_ntop(AF_INET6, &v6, &output, socklen_t(output.count)) != nil else { return nil }
        } else { return nil }
        return String(cString: output)
    }
    static func key(peer: String?, headers: [String], trustedProxy: String?) -> String {
        guard let peer, let address = canonical(peer) else { return "unknown" }
        guard address == trustedProxy, headers.count == 1, let forwarded = canonical(headers[0]) else { return address }
        return forwarded
    }
}

enum TransportSecurity {
    static func isLoopback(_ host: String) -> Bool {
        let value: String
        if host.hasPrefix("["), host.hasSuffix("]") {
            value = String(host.dropFirst().dropLast())
        } else {
            value = host
        }
        if value.lowercased() == "localhost" { return true }
        guard let address = RateLimitIdentity.canonical(value) else { return false }
        return address == "127.0.0.1" || address == "::1"
    }

    static func accepts(origin: URL, bindHost: String) -> Bool {
        guard let scheme = origin.scheme?.lowercased() else { return false }
        if scheme == "https" { return true }
        guard scheme == "http", let originHost = origin.host else { return false }
        return isLoopback(originHost) && isLoopback(bindHost)
    }
}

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
    guard let administrator = try await Administrator.find(session.adminID, on: req.db),
          administrator.disabledAt == nil else { throw Abort(.unauthorized) }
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
struct SecurityHeaders: AsyncMiddleware {
    var trustedProxy: String? = nil
    func respond(to req: Request, chainingTo next: AsyncResponder) async throws -> Response {
        if req.method == .POST && ["/login", "/login/mfa", "/api/v1/enroll", "/account/password",
            "/account/mfa/setup", "/account/mfa/confirm", "/account/mfa/disable", "/invite"].contains(req.url.path) {
            let key = RateLimitIdentity.key(peer: req.remoteAddress?.ipAddress,
                headers: req.headers["X-Real-IP"], trustedProxy: trustedProxy) + req.url.path
            let limit = req.url.path.hasPrefix("/account/mfa/") || req.url.path == "/login/mfa" ? 15 : 30
            guard try await SharedLoginLimiter.allow(key, limit: limit, on: req.db) else { throw Abort(.tooManyRequests) }
        }
        let response = try await next.respond(to: req)
        response.headers.replaceOrAdd(name: .cacheControl, value: "no-store")
        response.headers.replaceOrAdd(name: "X-Content-Type-Options", value: "nosniff")
        response.headers.replaceOrAdd(name: "Referrer-Policy", value: "no-referrer")
        let monitor = req.url.path == "/alerts" ? "; script-src 'self'; connect-src 'self'" : ""
        response.headers.replaceOrAdd(name: "Content-Security-Policy",
            value: "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\(monitor)")
        return response
    }
}
