import Darwin
import EndpointSecurity
import Foundation

enum EndpointEvents {
    static let paths = [MonitorIdentity.target, "/System/Volumes/Data" + MonitorIdentity.target]
    static let types = [ES_EVENT_TYPE_NOTIFY_SETMODE, ES_EVENT_TYPE_NOTIFY_SETOWNER,
                        ES_EVENT_TYPE_NOTIFY_WRITE, ES_EVENT_TYPE_NOTIFY_TRUNCATE,
                        ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_RENAME,
                        ES_EVENT_TYPE_NOTIFY_UNLINK]

    // ES owns all pointers. Copy only matching event fields before the handler returns.
    static func decode(_ message: UnsafePointer<es_message_t>) -> FileActivity? {
        guard message.pointee.action_type == ES_ACTION_TYPE_NOTIFY else { return nil }
        let result = message.pointee.action.notify
        if result.result_type == ES_RESULT_TYPE_AUTH, result.result.auth == ES_AUTH_RESULT_DENY {
            return nil
        }
        let operation: FileActivity.Operation
        var mode: String?
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_NOTIFY_SETMODE:
            let event = message.pointee.event.setmode
            guard matches(event.target) else { return nil }
            operation = .permissions
            mode = String(format: "%04o", Int(event.mode) & 0o7777)
        case ES_EVENT_TYPE_NOTIFY_SETOWNER:
            guard matches(message.pointee.event.setowner.target) else { return nil }
            operation = .ownership
        case ES_EVENT_TYPE_NOTIFY_WRITE:
            guard matches(message.pointee.event.write.target) else { return nil }
            operation = .write
        case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
            guard matches(message.pointee.event.truncate.target) else { return nil }
            operation = .truncated
        case ES_EVENT_TYPE_NOTIFY_CREATE:
            let event = message.pointee.event.create
            // A successful NOTIFY_CREATE refers to the newly created existing file.
            guard event.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE,
                  matches(event.destination.existing_file) else { return nil }
            operation = .created
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            let event = message.pointee.event.rename
            if event.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE,
               matches(event.destination.existing_file) {
                operation = .replaced
            } else if event.destination_type == ES_DESTINATION_TYPE_NEW_PATH,
                      let directory = path(event.destination.new_path.dir),
                      let name = string(event.destination.new_path.filename),
                      !name.contains("/"), paths.contains(directory + "/" + name) {
                operation = .renamedIn
            } else if matches(event.source) {
                operation = .renamedAway
            } else {
                return nil
            }
        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            guard matches(message.pointee.event.unlink.target) else { return nil }
            operation = .removed
        default:
            return nil
        }

        let actor = message.pointee.process
        let executable = path(actor.pointee.executable)
        let name = executable?.split(separator: "/").last.map(String.init)
        // Preserve the kernel-reported code-signing identity without retaining
        // the executable path, which can contain usernames or private locations.
        let signingIdentifier = string(actor.pointee.signing_id)
        let teamIdentifier = string(actor.pointee.team_id)
        let timestamp = message.pointee.time
        return FileActivity(id: UUID(),
                            time: Date(timeIntervalSince1970: Double(timestamp.tv_sec) + Double(timestamp.tv_nsec) / 1e9),
                            operation: operation, mode: mode, process: name ?? "Unknown",
                            pid: audit_token_to_pid(actor.pointee.audit_token),
                            signingIdentifier: signingIdentifier, teamIdentifier: teamIdentifier)
    }

    private static func matches(_ file: UnsafePointer<es_file_t>) -> Bool {
        guard let path = path(file) else { return false }
        return paths.contains(path)
    }

    private static func path(_ file: UnsafePointer<es_file_t>) -> String? {
        guard !file.pointee.path_truncated else { return nil }
        return string(file.pointee.path)
    }

    private static func string(_ token: es_string_token_t) -> String? {
        guard token.length > 0, token.length <= Int(PATH_MAX) else { return nil }
        return String(bytes: UnsafeRawBufferPointer(start: token.data, count: token.length), encoding: .utf8)
    }
}

final class ActivityHistory {
    private let lock = NSLock()
    private let store = ActivityHistoryStore()
    private var events = [FileActivity]()
    private var persistent: Bool

    init() {
        do {
            events = try store.load()
            persistent = true
        } catch {
            // Keep monitoring in memory if the protected history store is unavailable.
            persistent = false
        }
    }

    func append(_ activity: FileActivity) {
        lock.lock()
        defer { lock.unlock() }
        if events.count == MonitorSnapshot.capacity { events.removeFirst() }
        events.append(activity)
        persistent = (try? store.save(events)) != nil
    }

    func recent() -> [FileActivity] {
        lock.lock()
        defer { lock.unlock() }
        return events.reversed()
    }

    var isPersistent: Bool {
        lock.lock()
        defer { lock.unlock() }
        return persistent
    }
}

/// Root-only, bounded event history. The host app never opens this file; it gets
/// snapshots through the operator-checked and code-pinned XPC service.
private struct ActivityHistoryStore {
    private static let directoryName = "monitor"
    private static let fileName = "activity.json"
    private static let maximumBytes = 1_048_576

    enum StoreError: Error {
        case unavailable
        case unsafePath
        case invalidData
        case io
    }

    func load() throws -> [FileActivity] {
        guard geteuid() == 0 else { throw StoreError.unavailable }
        let directory = try openDirectory(create: true)
        defer { close(directory) }
        let descriptor = openat(directory, Self.fileName, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        if descriptor < 0 {
            if errno == ENOENT { return [] }
            throw StoreError.unsafePath
        }
        defer { close(descriptor) }

        var info = stat()
        guard fstat(descriptor, &info) == 0, safeFile(info),
              info.st_size >= 0, info.st_size <= Self.maximumBytes else { throw StoreError.unsafePath }
        var data = Data()
        data.reserveCapacity(Int(info.st_size))
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let count = read(descriptor, &buffer, buffer.count)
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw StoreError.io
            }
            guard data.count + count <= Self.maximumBytes else { throw StoreError.invalidData }
            data.append(contentsOf: buffer[..<count])
        }
        guard let decoded = try? JSONDecoder().decode([FileActivity].self, from: data),
              decoded.count <= MonitorSnapshot.capacity else { throw StoreError.invalidData }
        return decoded
    }

    func save(_ events: [FileActivity]) throws {
        guard geteuid() == 0, events.count <= MonitorSnapshot.capacity,
              let data = try? JSONEncoder().encode(events), data.count <= Self.maximumBytes else {
            throw StoreError.invalidData
        }
        let directory = try openDirectory(create: true)
        defer { close(directory) }

        // Refuse to replace an unexpected object, symlink, or hard-linked file.
        var existing = stat()
        if fstatat(directory, Self.fileName, &existing, AT_SYMLINK_NOFOLLOW) == 0 {
            guard safeFile(existing) else { throw StoreError.unsafePath }
        } else if errno != ENOENT {
            throw StoreError.io
        }

        let temporaryName = ".activity-\(UUID().uuidString).tmp"
        let descriptor = openat(directory, temporaryName, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else { throw StoreError.io }
        var keepTemporary = true
        defer {
            close(descriptor)
            if keepTemporary { _ = unlinkat(directory, temporaryName, 0) }
        }
        guard fchown(descriptor, 0, 0) == 0, fchmod(descriptor, 0o600) == 0,
              writeAll(data, to: descriptor), fsync(descriptor) == 0 else { throw StoreError.io }
        var temporary = stat()
        guard fstat(descriptor, &temporary) == 0, safeFile(temporary) else { throw StoreError.unsafePath }
        guard renameat(directory, temporaryName, directory, Self.fileName) == 0 else { throw StoreError.io }
        keepTemporary = false
        guard fsync(directory) == 0 else { throw StoreError.io }
    }

    private func openDirectory(create: Bool) throws -> Int32 {
        let base = open("/Library/Application Support/MacState", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard base >= 0 else { throw StoreError.unavailable }
        defer { close(base) }
        var baseInfo = stat()
        guard fstat(base, &baseInfo) == 0, baseInfo.st_uid == 0,
              baseInfo.st_mode & S_IFMT == S_IFDIR,
              baseInfo.st_mode & 0o022 == 0 else { throw StoreError.unsafePath }

        var directory = openat(base, Self.directoryName, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        if directory < 0, errno == ENOENT, create {
            guard mkdirat(base, Self.directoryName, 0o700) == 0 || errno == EEXIST else { throw StoreError.io }
            directory = openat(base, Self.directoryName, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        }
        guard directory >= 0 else { throw StoreError.unsafePath }
        var info = stat()
        guard fstat(directory, &info) == 0, info.st_uid == 0, info.st_gid == 0,
              info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o777 == 0o700 else {
            close(directory)
            throw StoreError.unsafePath
        }
        return directory
    }

    private func safeFile(_ info: stat) -> Bool {
        info.st_uid == 0 && info.st_gid == 0 && info.st_nlink == 1 &&
            info.st_mode & S_IFMT == S_IFREG && info.st_mode & 0o777 == 0o600
    }

    private func writeAll(_ data: Data, to descriptor: Int32) -> Bool {
        data.withUnsafeBytes { raw in
            guard let baseAddress = raw.baseAddress else { return true }
            var offset = 0
            while offset < raw.count {
                let count = write(descriptor, baseAddress.advanced(by: offset), raw.count - offset)
                if count < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                guard count > 0 else { return false }
                offset += count
            }
            return true
        }
    }
}
