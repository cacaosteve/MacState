import Foundation

// Portable wire models: no XPC, AppKit, Darwin, or Vapor dependency.
public struct EnrollmentRequest: Codable, Sendable {
    public var token: String
    public var name: String
    public var platformVersion: String
    public init(token: String, name: String, platformVersion: String) {
        self.token = token; self.name = name; self.platformVersion = platformVersion
    }
}
public struct ApprovedPolicy: Codable, Equatable, Sendable {
    public let identifier: String
    public let revision: Int
    public static let baseline = ApprovedPolicy(identifier: "managed-file-v1", revision: 1)
}
public struct EnrollmentResponse: Codable, Sendable {
    public var deviceID: UUID
    public var deviceToken: String
    public var policy: ApprovedPolicy
    public init(deviceID: UUID, deviceToken: String, policy: ApprovedPolicy = .baseline) {
        self.deviceID = deviceID; self.deviceToken = deviceToken; self.policy = policy
    }
}
public struct FleetMetadata: Codable, Sendable {
    public var kind: String
    public var uid: UInt32
    public var gid: UInt32
    public var mode: String
    public var size: Int64
    public var linkCount: UInt64
    public var inode: UInt64
    public var modifiedSeconds: Int64
    public var modifiedNanoseconds: Int64
}
public struct FleetObservation: Codable, Sendable {
    public var compliant: Bool
    public var reasons: [String]
    public var metadata: FleetMetadata?
}
public struct FleetFailure: Codable, Sendable {
    public var stage: String
    public var message: String
    public var replacementCommitted: Bool
    public var metadata: FleetMetadata?
}
public struct FleetEvent: Codable, Sendable {
    public var time: Date
    public var trigger: String
    public var outcome: String
    public var details: [String]
    public var before: FleetObservation?
    public var after: FleetObservation?
    public var failure: FleetFailure?
    public var afterInspectionError: String?
}
public struct FleetReport: Codable, Sendable {
    public var protocolVersion: Int
    public var observation: FleetObservation?
    public var repaired: Bool
    public var error: String?
    public var events: [FleetEvent]
    public init(error: String) {
        protocolVersion = 1; observation = nil; repaired = false; self.error = error; events = []
    }
}
public struct DeviceCheckIn: Codable, Sendable {
    public var batchID: UUID
    public var observedAt: Date
    public var policy: ApprovedPolicy
    public var report: FleetReport
    public init(batchID: UUID = UUID(), observedAt: Date = Date(), policy: ApprovedPolicy = .baseline,
                report: FleetReport) {
        self.batchID = batchID; self.observedAt = observedAt; self.policy = policy; self.report = report
    }
}
public struct CheckInResponse: Codable, Sendable {
    public var batchID: UUID
    public var policy: ApprovedPolicy
    public var checkInSeconds: Int
    public init(batchID: UUID, policy: ApprovedPolicy = .baseline, checkInSeconds: Int = 30) {
        self.batchID = batchID; self.policy = policy; self.checkInSeconds = checkInSeconds
    }
}
