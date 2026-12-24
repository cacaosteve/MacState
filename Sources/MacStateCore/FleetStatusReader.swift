import Foundation
import Darwin

enum FleetStatusRead {
    case notEnrolled
    case enrollmentPending
    case connected(FleetConnectionStatus)
    case unavailable
}

// Reads no credential contents. Refuse unsafe local state rather than presenting
// it as a clean enrollment or displaying an untrusted status as current.
enum FleetStatusReader {
    private static func safe(_ fd: Int32, directory: Bool) -> Bool {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == getuid(), info.st_mode & 0o077 == 0,
              info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG),
              directory || (info.st_nlink == 1 && info.st_size <= 512_000) else { return false }
        errno = 0
        guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else { return errno == ENOENT }
        acl_free(UnsafeMutableRawPointer(acl))
        return false
    }

    static func read(directory path: URL) -> FleetStatusRead {
        let directory = open(path.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { return errno == ENOENT ? .notEnrolled : .unavailable }
        defer { close(directory) }
        guard safe(directory, directory: true) else { return .unavailable }
        let pending = openat(directory, "enrollment.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        let pendingError = errno
        if pending >= 0 {
            defer { close(pending) }
            guard safe(pending, directory: false) else { return .unavailable }
            return .enrollmentPending
        }
        if pendingError != ENOENT { return .unavailable }
        let credential = openat(directory, "credential.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        let credentialError = errno
        if credential >= 0 { defer { close(credential) }; guard safe(credential, directory: false) else { return .unavailable } }
        else if credentialError != ENOENT { return .unavailable }

        let status = openat(directory, "status.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        let statusError = errno
        guard status >= 0 else {
            return statusError == ENOENT && credential < 0 ? .notEnrolled : .unavailable
        }
        defer { close(status) }
        guard credential >= 0, safe(status, directory: false) else { return .unavailable }
        var bytes = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let count = Darwin.read(status, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { return .unavailable }
            if count == 0 { break }
            bytes.append(contentsOf: buffer.prefix(count))
            guard bytes.count <= 512_000 else { return .unavailable }
        }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        guard let decoded = try? decoder.decode(FleetConnectionStatus.self, from: bytes) else { return .unavailable }
        return .connected(decoded)
    }
}

// The system registration is an administrator-owned declaration, not an
// instruction supplied by the network or the unprivileged app.
enum FleetSystemSync {
    enum State: Equatable { case absent, configured, unavailable }
    static let label = "dev.macstate.fleet-sync"
    private struct Marker: Decodable {
        let version: Int
        let label: String
        let operatorUID: UInt32
        let stateDirectory: String
    }
    private static func safe(_ fd: Int32, owner: uid_t, directory: Bool) -> Bool {
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == owner, info.st_mode & 0o022 == 0,
              info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG),
              directory || (info.st_nlink == 1 && info.st_size > 0 && info.st_size <= 4096) else { return false }
        errno = 0
        guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else { return errno == ENOENT }
        acl_free(UnsafeMutableRawPointer(acl)); return false
    }
    static func read(base: URL, stateDirectory: URL, operatorUID: uid_t, trustedOwner: uid_t = 0) -> State {
        let directory = open(base.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { return errno == ENOENT ? .absent : .unavailable }
        defer { close(directory) }
        guard safe(directory, owner: trustedOwner, directory: true) else { return .unavailable }
        let file = openat(directory, "fleet-system.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard file >= 0 else { return errno == ENOENT ? .absent : .unavailable }
        defer { close(file) }
        guard safe(file, owner: trustedOwner, directory: false) else { return .unavailable }
        var result = Data(); var buffer = [UInt8](repeating: 0, count: 1024)
        while true {
            let count = Darwin.read(file, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { return .unavailable }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(count))
            guard result.count <= 4096 else { return .unavailable }
        }
        guard let marker = try? JSONDecoder().decode(Marker.self, from: result),
              marker.version == 1, marker.label == label, marker.operatorUID == operatorUID,
              marker.stateDirectory.hasPrefix("/"),
              URL(fileURLWithPath: marker.stateDirectory).standardizedFileURL.path == stateDirectory.standardizedFileURL.path
        else { return .unavailable }
        return .configured
    }
}
