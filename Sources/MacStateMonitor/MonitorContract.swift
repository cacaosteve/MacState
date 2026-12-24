import Foundation
import Darwin
#if SWIFT_PACKAGE
import MacStateCore
#endif

// Compiled into both signed peers. There is no path or policy argument.
@objc(MacStateActivityXPC) protocol ActivityXPC {
    func snapshot(retry: Bool, withReply reply: @escaping (Data) -> Void)
}

struct MonitorIdentity {
    static let target = "/Library/Application Support/MacState/state/managed.json"
    static let hostID = "com.nexatrode.macstate"
    static let extensionID = hostID + ".endpoint"
    private let team: String

    init?(team: String? = Bundle.main.object(forInfoDictionaryKey: "MacStateTeam") as? String) {
        guard let team, team.utf8.count == 10,
              team.range(of: #"^[A-Z0-9]{10}$"#, options: .regularExpression) != nil else { return nil }
        self.team = team
    }

    var serviceName: String { "\(team).\(Self.hostID).events" }
    var hostRequirement: String { requirement(Self.hostID) }
    var extensionRequirement: String { requirement(Self.extensionID) }

    private func requirement(_ id: String) -> String {
        "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and identifier \"\(id)\""
    }

    static func allows(uid: UInt32, operatorUID: UInt32?) -> Bool {
        guard let operatorUID else { return false }
        return uid == operatorUID
    }

    // Only the installed, administrator-owned configuration defines the operator.
    // Use the same descriptor for checking metadata and reading the JSON.
    static func installedOperator() -> UInt32? {
        let fd = open(Contract.configPath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == 0, info.st_nlink == 1,
              info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o022 == 0,
              (1...16_384).contains(info.st_size),
              let data = try? file.read(upToCount: 16_385), data.count == info.st_size,
              let config = try? JSONDecoder().decode(Configuration.self, from: data),
              config.serviceName == Contract.service,
              config.stateDirectory + "/" + Contract.fileName == target else { return nil }
        do { try config.validate() } catch { return nil }
        return config.allowedUID
    }
}

struct FileActivity: Identifiable, Codable, Equatable {
    enum Operation: String, Codable {
        case permissions, ownership, write, truncated, created, replaced, renamedIn, renamedAway, removed
    }
    let id: UUID
    let time: Date
    let operation: Operation
    let mode: String?
    let process: String
    let pid: Int32
    let signingIdentifier: String?
    let teamIdentifier: String?
}

enum MonitorState: String, Codable {
    case monitoring, needsFullDiskAccess, notEntitled, notPrivileged, tooManyClients
    case connectionFailed, filterFailed, subscriptionFailed
}

struct MonitorSnapshot: Codable, Equatable {
    static let capacity = 100
    let state: MonitorState
    let events: [FileActivity]
    let historyPersistent: Bool
}
