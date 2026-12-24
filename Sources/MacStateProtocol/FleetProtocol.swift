import Foundation

public enum AgentVersion {
    /// Version reported by new MacState fleet agents. Keep in sync with the Xcode app's MARKETING_VERSION.
    public static let current = "0.1.0"

    /// Accept only short semantic versions from device reports. Older clients and
    /// malformed self-reported values remain unknown instead of breaking check-in.
    public static func validated(_ value: String?) -> String? {
        guard let value, value.utf8.count <= 48,
              value.range(of: #"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"#,
                          options: .regularExpression) != nil else { return nil }
        return value
    }

    /// Compare stable semantic versions for an administrator's minimum-agent
    /// policy. Prerelease builds remain reportable but are unknown for this
    /// comparison until an explicit rollout policy for prereleases exists.
    public static func meetsMinimum(_ actual: String?, minimum: String) -> Bool? {
        func stableComponents(_ value: String) -> [Int]? {
            guard validated(value) == value, !value.contains("-") && !value.contains("+") else { return nil }
            let parts = value.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 3 else { return nil }
            let numbers = parts.compactMap { Int($0) }
            return numbers.count == 3 ? numbers : nil
        }
        guard let actual, let actualParts = stableComponents(actual),
              let minimumParts = stableComponents(minimum) else { return nil }
        return !actualParts.lexicographicallyPrecedes(minimumParts)
    }
}

// Portable wire models: no XPC, AppKit, Darwin, or Vapor dependency.
public struct EnrollmentRequest: Codable, Sendable {
    public var token: String
    public var name: String
    public var platformVersion: String
    // Optional for older clients. New clients generate and persist this secret
    // before making a retryable enrollment request.
    public var deviceToken: String?
    public init(token: String, name: String, platformVersion: String, deviceToken: String? = nil) {
        self.token = token; self.name = name; self.platformVersion = platformVersion
        self.deviceToken = deviceToken
    }
}
public struct ServerCapabilities: Codable, Sendable {
    public var retryableEnrollment: Bool
    public init(retryableEnrollment: Bool) { self.retryableEnrollment = retryableEnrollment }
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
    // Older local services do not supply an identifier.
    public var id: UUID?
    public var time: Date
    public var trigger: String
    public var outcome: String
    public var details: [String]
    public var before: FleetObservation?
    public var after: FleetObservation?
    public var failure: FleetFailure?
    public var afterInspectionError: String?
}
public enum PostureState: String, Codable, Sendable {
    case enabled, disabled, inProgress, unknown
}
/// Safe outcome labels for fixed local posture probes. Raw command output is
/// intentionally never included in a fleet report.
public enum MacPostureProbeStatus: String, Codable, Equatable, Sendable {
    case reported, commandFailed, timedOut, outputTooLarge, unrecognized
}
public struct MacPostureProbeDiagnostics: Codable, Equatable, Sendable {
    public var hardwareModel: MacPostureProbeStatus
    public var fileVault: MacPostureProbeStatus
    public var firewall: MacPostureProbeStatus

    public init(hardwareModel: MacPostureProbeStatus, fileVault: MacPostureProbeStatus,
                firewall: MacPostureProbeStatus) {
        self.hardwareModel = hardwareModel
        self.fileVault = fileVault
        self.firewall = firewall
    }
}
public struct MacPosture: Codable, Equatable, Sendable {
    public var macOSVersion: String
    public var hardwareModel: String
    public var fileVault: PostureState
    public var firewall: PostureState
    // Optional so reports saved by earlier agent versions remain decodable.
    public var probeDiagnostics: MacPostureProbeDiagnostics?
    public init(macOSVersion: String, hardwareModel: String, fileVault: PostureState, firewall: PostureState,
                probeDiagnostics: MacPostureProbeDiagnostics? = nil) {
        self.macOSVersion = macOSVersion; self.hardwareModel = hardwareModel
        self.fileVault = fileVault; self.firewall = firewall
        self.probeDiagnostics = probeDiagnostics
    }
}
public struct PostureChange: Codable, Equatable, Sendable {
    public var observedAt: Date
    public var field: String
    public var previous: String
    public var current: String
    public init(observedAt: Date, field: String, previous: String, current: String) {
        self.observedAt = observedAt; self.field = field; self.previous = previous; self.current = current
    }
}
public struct FleetReport: Codable, Sendable {
    public var protocolVersion: Int
    public var observation: FleetObservation?
    public var repaired: Bool
    public var error: String?
    public var events: [FleetEvent]
    // Optional so reports from existing installed agents stay compatible.
    public var agentVersion: String?
    // Optional to keep older agents and saved reports decodable.
    public var posture: MacPosture?
    public var postureChanges: [PostureChange]?
    // Server-maintained comparison point, never treated as a current observation.
    public var lastKnownPosture: MacPosture?
    // Server-derived warning from the accepted observation, not device input.
    public var clockAheadSeconds: Int?
    public init(error: String) {
        protocolVersion = 1; observation = nil; repaired = false; self.error = error
        events = []; agentVersion = nil; posture = nil; postureChanges = nil
        lastKnownPosture = nil; clockAheadSeconds = nil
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
