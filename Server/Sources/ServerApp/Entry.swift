import Vapor
import Fluent
import FluentPostgresDriver

@main
struct ServerMain {
    static func main() async throws {
        var env = try Environment.detect()
        try LoggingSystem.bootstrap(from: &env)
        let app = try await Application.make(env)
        do {
            try await configure(app)
            try await app.execute()
        } catch {
            try await app.asyncShutdown()
            throw error
        }
        try await app.asyncShutdown()
    }
}
func configure(_ app: Application) async throws {
    guard let databaseURL = Environment.get("DATABASE_URL"),
          let origin = Environment.get("PUBLIC_ORIGIN"),
          let url = URL(string: origin), ["http", "https"].contains(url.scheme ?? ""),
          url.host != nil, url.path.isEmpty || url.path == "/" else {
        throw Abort(.internalServerError, reason: "DATABASE_URL and PUBLIC_ORIGIN are required")
    }
    let local = ["127.0.0.1", "localhost", "[::1]", "::1"].contains(url.host ?? "")
    guard url.scheme == "https" || local else { throw Abort(.internalServerError, reason: "Public servers require HTTPS") }
    app.http.server.configuration.hostname = Environment.get("BIND_HOST") ?? "127.0.0.1"
    app.http.server.configuration.port = Environment.get("PORT").flatMap(Int.init) ?? 8080
    app.routes.defaultMaxBodySize = "512kb"
    app.middleware.use(SecurityHeaders())
    let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601
    let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
    ContentConfiguration.global.use(encoder: encoder, for: .json)
    ContentConfiguration.global.use(decoder: decoder, for: .json)
    try app.databases.use(.postgres(url: databaseURL), as: .psql)
    app.migrations.add(CreateControlPlane())
    try await app.autoMigrate()
    if try await Administrator.query(on: app.db).first() == nil {
        guard let email = Environment.get("ADMIN_EMAIL"), let password = Environment.get("ADMIN_PASSWORD"),
              (16...72).contains(password.utf8.count) else {
            throw Abort(.internalServerError, reason: "First start requires ADMIN_EMAIL and a 16–72-byte ADMIN_PASSWORD")
        }
        try await Administrator(email: email.lowercased(), passwordHash: Bcrypt.hash(password)).create(on: app.db)
    }
    try registerRoutes(app, web: WebConfiguration(origin: origin.trimmingCharacters(in: CharacterSet(charactersIn: "/"))))
}
