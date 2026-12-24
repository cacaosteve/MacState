import Foundation

public enum Contract {
    public static let version = 1
    public static let service = "dev.macstate.agent"
    public static let configPath = "/Library/Application Support/MacState/config.json"
    public static let fileName = "managed.json"
    public static let desired = Data("{\"managed\":true,\"schemaVersion\":1}\n".utf8)
}

// Only scalar inputs and a JSON Data reply cross XPC. No caller-supplied paths,
// commands, ownership, or arbitrary policy documents reach the root process.
@objc public protocol MacStateXPC {
    func status(_ version: Int, withReply reply: @escaping (Data) -> Void)
    func reconcile(_ version: Int, withReply reply: @escaping (Data) -> Void)
}

public struct Configuration: Codable {
    public let serviceName: String
    public let stateDirectory: String
    public let allowedUID: UInt32
    public let clientRequirement: String
    public let serverRequirement: String
    public let intervalSeconds: Int

    public func validate() throws {
        guard stateDirectory.hasPrefix("/"), serviceName.hasPrefix("dev.macstate."),
              (2...3600).contains(intervalSeconds) else {
            throw StateError.message("Invalid configuration")
        }
        for requirement in [clientRequirement, serverRequirement] {
            // Lab mode only: exact executable code directory hashes, no permissive fallback.
            guard requirement.range(of: #"^cdhash H\"[0-9a-fA-F]{40}\"$"#,
                                    options: .regularExpression) != nil else {
                throw StateError.message("Expected an exact cdhash requirement")
            }
        }
    }
}

public enum StateError: Error, CustomStringConvertible {
    case message(String)
    public var description: String { switch self { case .message(let text): return text } }
}

// Metadata only: file contents and symlink destinations never enter event records.
public struct FileMetadata: Codable, Equatable {
    public let kind: String
    public let uid: UInt32
    public let gid: UInt32
    public let mode: String
    public let size: Int64
    public let linkCount: UInt64
    public let inode: UInt64
    public let modifiedSeconds: Int64
    public let modifiedNanoseconds: Int64
}
public struct Observation: Codable, Equatable {
    public let compliant: Bool
    public let reasons: [String]
    public let metadata: FileMetadata?
    public init(compliant: Bool, reasons: [String], metadata: FileMetadata? = nil) {
        self.compliant = compliant; self.reasons = reasons; self.metadata = metadata
    }
}
public enum OperationStage: String, Codable, CaseIterable {
    case inspection, preflight, createTemporary, setOwnership, setPermissions
    case write, syncFile, replace, syncDirectory, verification
}
public struct OperationFailure: Error, Codable, CustomStringConvertible {
    public let stage: OperationStage
    public let message: String
    public let replacementCommitted: Bool
    public let metadata: FileMetadata?
    public var description: String { "\(stage.rawValue): \(message)" }
    public init(stage: OperationStage, message: String, replacementCommitted: Bool = false,
                metadata: FileMetadata? = nil) {
        self.stage = stage; self.message = message
        self.replacementCommitted = replacementCommitted; self.metadata = metadata
    }
}
public struct Event: Codable {
    // Optional so clients can still read reports from older installed daemons.
    public let id: UUID?
    public let time: Date
    public let trigger: String
    public let outcome: String
    public let details: [String]
    public let before: Observation?
    public let after: Observation?
    public let failure: OperationFailure?
    public let afterInspectionError: String?
}
// Enables deterministic verification-failure tests without exposing fault controls over XPC.
public protocol StateStore {
    func inspect() throws -> Observation
    func repair() throws
}
public struct Report: Codable {
    public let protocolVersion: Int
    public let observation: Observation?
    public let repaired: Bool
    public let error: String?
    public let events: [Event]
    public init(observation: Observation? = nil, repaired: Bool = false,
                error: String? = nil, events: [Event] = []) {
        protocolVersion = Contract.version
        self.observation = observation; self.repaired = repaired
        self.error = error; self.events = events
    }
    public func encoded() -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        // Every member above has a total JSON representation.
        return try! encoder.encode(self)
    }
}

/// Human-readable alternative to the complete JSON report for terminal checks.
/// The JSON shape remains the default so existing scripts and the GUI keep the
/// full event history.
public enum StatusSummary {
    public static func render(_ report: Report) -> String {
        var lines: [String] = []
        if let error = report.error {
            lines.append("Service error: \(error)")
        }
        if let observation = report.observation {
            lines.append("Policy: \(observation.compliant ? "compliant" : "needs attention")")
            if !observation.reasons.isEmpty {
                lines.append("Reasons: \(observation.reasons.joined(separator: ", "))")
            }
            if let metadata = observation.metadata {
                lines.append("Managed file: mode \(metadata.mode), owner \(metadata.uid):\(metadata.gid), \(metadata.size) bytes, inode \(metadata.inode)")
            }
        } else {
            lines.append("Policy: unavailable")
        }
        let repairs = report.events.filter { $0.outcome == "repaired" }.count
        let failures = report.events.filter { $0.failure != nil || $0.outcome == "error" }.count
        lines.append("Recent activity: \(report.events.count) retained, \(repairs) repairs, \(failures) failures")
        if let latest = report.events.last {
            let formatter = ISO8601DateFormatter()
            lines.append("Latest event: \(latest.outcome) (\(latest.trigger)) at \(formatter.string(from: latest.time))")
            if let failure = latest.failure {
                lines.append("Failure stage: \(failure.stage.rawValue); replacement committed: \(failure.replacementCommitted)")
            }
        }
        return lines.joined(separator: "\n")
    }
}

public enum Access {
    public static func allows(uid: UInt32, configuredUID: UInt32) -> Bool {
        uid == configuredUID
    }
}
