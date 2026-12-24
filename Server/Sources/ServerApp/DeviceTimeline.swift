import Foundation
import Fluent
import SQLKit

/// Stable, bounded traversal of devices in dashboard timeline order.
/// Keyset pagination keeps each batch seekable as fleets grow, instead of
/// making later batches walk and discard every earlier row.
enum DeviceTimeline {
    struct Cursor {
        let enrolledAt: Date
        let id: UUID

        init(_ device: Device) throws {
            enrolledAt = device.enrolledAt
            id = try device.requireID()
        }
    }

    static func batch(on db: Database, after cursor: Cursor?, limit: Int) async throws -> [Device] {
        precondition(limit > 0)
        let query = Device.query(on: db)
        if let cursor {
            let condition: SQLQueryString = "(\"devices\".\"enrolled_at\" < \(bind: cursor.enrolledAt) OR (\"devices\".\"enrolled_at\" = \(bind: cursor.enrolledAt) AND \"devices\".\"id\" < \(bind: cursor.id)))"
            query.filter(.custom(condition))
        }
        return try await query.sort(\.$enrolledAt, .descending).sort(\.$id, .descending)
            .limit(limit).all()
    }
}
