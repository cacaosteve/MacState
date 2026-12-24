import Foundation
import Fluent
import SQLKit
import Vapor
import MacStateProtocol

struct CreateRepairHistory: AsyncMigration {
    func prepare(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("""
            CREATE TABLE IF NOT EXISTS repair_history (
              sequence BIGSERIAL PRIMARY KEY,
              device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
              event_key VARCHAR(80) NOT NULL,
              event_time TIMESTAMPTZ NOT NULL,
              received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              is_imported BOOLEAN NOT NULL DEFAULT FALSE,
              outcome TEXT NOT NULL CHECK (outcome IN ('repaired', 'error')),
              event_json TEXT CHECK (event_json IS NULL OR octet_length(event_json) <= 16384),
              UNIQUE (device_id, event_key)
            )
            """).run()
        try await sql.raw("CREATE INDEX IF NOT EXISTS repair_history_device_sequence_idx ON repair_history (device_id, sequence DESC)").run()
        // Seed what the previous server already saved, without inventing
        // events that have fallen out of the latest snapshot.
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        var offset = 0
        while true {
            let devices = try await Device.query(on: db).sort(\.$id, .ascending).range(offset..<(offset + 20)).all()
            for device in devices {
                guard let id = device.id, let bytes = device.latestReport?.data(using: .utf8),
                      let report = try? decoder.decode(FleetReport.self, from: bytes) else { continue }
                try await RepairHistory.remember(report.events, deviceID: id, on: db, imported: true)
            }
            if devices.count < 20 { break }
            offset += devices.count
        }
    }
    func revert(on db: Database) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        try await sql.raw("DROP TABLE repair_history").run()
    }
}

struct StoredRepair {
    let eventTime: Date
    let receivedAt: Date
    let outcome: String
    let event: FleetEvent?
    let imported: Bool
}

enum RepairHistory {
    static let capacity = 500
    static let pageSize = 50
    static let maxEventBytes = 16_384

    // Caller holds the device row lock and the check-in transaction. Replayed
    // snapshots reuse identifiers; legacy reports use a content fingerprint.
    static func remember(_ events: [FleetEvent], deviceID: UUID, on db: Database, imported: Bool = false) async throws {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let relevant = events.filter { $0.outcome == "repaired" || $0.outcome == "error" }
        guard !relevant.isEmpty else { return }
        let encoder = JSONEncoder(); encoder.dateEncodingStrategy = .iso8601; encoder.outputFormatting = [.sortedKeys]
        for event in relevant {
            let data = try encoder.encode(event)
            let json = String(decoding: data, as: UTF8.self)
            let key = event.id.map { "id:" + $0.uuidString.lowercased() } ?? "legacy:" + digest(json)
            let stored: String? = data.count <= maxEventBytes ? json : nil
            try await sql.raw("""
                INSERT INTO repair_history (device_id, event_key, event_time, outcome, event_json, is_imported)
                VALUES (\(bind: deviceID), \(bind: key), \(bind: event.time), \(bind: event.outcome), \(bind: stored), \(bind: imported))
                ON CONFLICT (device_id, event_key) DO NOTHING
                """).run()
        }
        try await sql.raw("""
            DELETE FROM repair_history WHERE sequence IN (
              SELECT sequence FROM repair_history WHERE device_id = \(bind: deviceID)
              ORDER BY sequence DESC OFFSET \(bind: capacity)
            )
            """).run()
    }

    static func page(deviceID: UUID, number: Int, on db: Database) async throws -> (Int, [StoredRepair]) {
        guard let sql = db as? SQLDatabase else { throw Abort(.internalServerError) }
        let totalRow = try await sql.raw("SELECT COUNT(*) AS total FROM repair_history WHERE device_id = \(bind: deviceID)").first()
        let total = try totalRow?.decode(column: "total", as: Int.self) ?? 0
        let offset = (number - 1) * pageSize
        let rows = try await sql.raw("""
            SELECT event_time, received_at, outcome, event_json, is_imported FROM repair_history
            WHERE device_id = \(bind: deviceID) ORDER BY sequence DESC LIMIT \(bind: pageSize) OFFSET \(bind: offset)
            """).all()
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        let entries = try rows.map { row -> StoredRepair in
            let json = try row.decode(column: "event_json", as: String?.self)
            let event = json.flatMap { $0.data(using: .utf8) }.flatMap { try? decoder.decode(FleetEvent.self, from: $0) }
            return StoredRepair(eventTime: try row.decode(column: "event_time", as: Date.self),
                                receivedAt: try row.decode(column: "received_at", as: Date.self),
                                outcome: try row.decode(column: "outcome", as: String.self), event: event,
                                imported: try row.decode(column: "is_imported", as: Bool.self))
        }
        return (total, entries)
    }
}
