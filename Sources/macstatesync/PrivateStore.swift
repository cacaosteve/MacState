import Foundation
import Darwin

// Credentials and the single pending snapshot are owner-only. No server-provided
// filename is accepted, symlinks/hard links are refused, and updates use rename.
final class PrivateStore {
    private let directory: Int32
    let lock: Int32
    private let names: Set<String> = ["credential.json", "pending.json", "status.json"]
    init(path: String) throws {
        guard path.hasPrefix("/") else { throw SyncError("Sync directory must be absolute") }
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw SyncError("Could not open private sync directory") }
        var info = stat()
        guard fstat(directory, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            close(directory); throw SyncError("Sync directory must be private and owned by this account")
        }
        lock = openat(directory, ".lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0 else { close(directory); throw SyncError("Could not open sync lock") }
        guard fstat(lock, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_nlink == 1, info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            close(lock); close(directory); throw SyncError("Unsafe sync lock")
        }
    }
    deinit { close(lock); close(directory) }
    func read(_ name: String) throws -> Data? {
        guard names.contains(name) else { throw SyncError("Unsupported sync artifact") }
        let file = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard file >= 0 else {
            if errno == ENOENT { return nil }
            throw SyncError("Could not open sync artifact")
        }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0, info.st_size <= 512_000 else {
            throw SyncError("Unsafe or oversized sync artifact")
        }
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let count = Darwin.read(file, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { throw SyncError("Could not read sync artifact") }
            if count == 0 { break }
            result.append(contentsOf: buffer.prefix(count))
            guard result.count <= 512_000 else { throw SyncError("Sync artifact is too large") }
        }
        return result
    }
    func write(_ name: String, data: Data) throws {
        guard names.contains(name), data.count <= 512_000 else { throw SyncError("Unsupported sync artifact") }
        let temporary = ".sync-" + UUID().uuidString
        let file = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw SyncError("Could not create sync artifact") }
        defer { close(file); unlinkat(directory, temporary, 0) }
        guard fchmod(file, 0o600) == 0 else { throw SyncError("Could not secure sync artifact") }
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let count = Darwin.write(file, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw SyncError("Could not write sync artifact") }
                offset += count
            }
        }
        guard fsync(file) == 0, renameat(directory, temporary, directory, name) == 0,
              fsync(directory) == 0 else { throw SyncError("Could not commit sync artifact") }
    }
    func remove(_ name: String) throws {
        guard names.contains(name) else { throw SyncError("Unsupported sync artifact") }
        if unlinkat(directory, name, 0) != 0 && errno != ENOENT { throw SyncError("Could not remove sync artifact") }
        guard fsync(directory) == 0 else { throw SyncError("Could not sync private directory") }
    }
}
