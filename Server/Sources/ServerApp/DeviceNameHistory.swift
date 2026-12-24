import Fluent
import SQLKit
import Vapor

struct CreateDeviceNameHistory: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS device_name_history (
              sequence BIGSERIAL PRIMARY KEY,
              device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
              administrator_id UUID NOT NULL REFERENCES administrators(id) ON DELETE RESTRICT,
              previous_name TEXT NOT NULL,
              current_name TEXT NOT NULL,
              changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
              CHECK (previous_name <> current_name)
            )
            """).run()
        try await sql.raw("CREATE INDEX IF NOT EXISTS device_name_history_device_sequence ON device_name_history (device_id, sequence DESC)").run()
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE device_name_history").run()
    }
}

struct DeviceNameChange {
    let sequence: Int
    let previousName: String
    let currentName: String
    let changedAt: Date
    let administratorEmail: String
}

enum DeviceNameHistory {
    static let capacityPerDevice = 100

    // The caller holds the device row lock and transaction. Pruning and the
    // name update commit together, so failed auditing cannot leave a silent edit.
    static func record(deviceID: UUID, administratorID: UUID, previous: String, current: String,
                       on db: Database) async throws {
        guard previous != current else { return }
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            INSERT INTO device_name_history (device_id, administrator_id, previous_name, current_name)
            VALUES (\(bind: deviceID), \(bind: administratorID), \(bind: previous), \(bind: current))
            """).run()
        try await sql.raw("""
            WITH retained AS (
              SELECT sequence, row_number() OVER (PARTITION BY device_id ORDER BY sequence DESC) AS position
              FROM device_name_history WHERE device_id = \(bind: deviceID)
            )
            DELETE FROM device_name_history
            WHERE sequence IN (SELECT sequence FROM retained WHERE position > \(bind: capacityPerDevice))
            """).run()
    }

    static func recent(deviceID: UUID, on db: Database) async throws -> [DeviceNameChange] {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let rows = try await sql.raw("""
            SELECT h.sequence, h.previous_name, h.current_name, h.changed_at, a.email AS administrator_email
            FROM device_name_history h
            JOIN administrators a ON a.id = h.administrator_id
            WHERE h.device_id = \(bind: deviceID)
            ORDER BY h.sequence DESC LIMIT \(bind: capacityPerDevice)
            """).all()
        return try rows.map { row in
            DeviceNameChange(sequence: try row.decode(column: "sequence", as: Int.self),
                previousName: try row.decode(column: "previous_name", as: String.self),
                currentName: try row.decode(column: "current_name", as: String.self),
                changedAt: try row.decode(column: "changed_at", as: Date.self),
                administratorEmail: try row.decode(column: "administrator_email", as: String.self))
        }
    }
}
