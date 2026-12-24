import Foundation
import Darwin

// This is a per-user registration; credentials remain in the private fleet directory.
struct FleetLaunchAgentStore {
    let directory: URL

    private func name(_ label: String) throws -> String {
        guard !label.isEmpty, label.utf8.count <= 200,
              label.unicodeScalars.allSatisfy({ CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-").contains($0) }) else {
            throw StoreError.invalidLabel
        }
        return label + ".plist"
    }

    private func openDirectory(create: Bool) throws -> Int32? {
        if create {
            do { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]) }
            catch where (error as NSError).code == NSFileWriteFileExistsError { }
        }
        let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0, errno == ENOENT, !create { return nil }
        guard fd >= 0 else { throw StoreError.system(errno) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == getuid(), info.st_mode & 0o022 == 0 else {
            close(fd); throw StoreError.unsafeDirectory
        }
        return fd
    }

    private func checkExisting(_ fd: Int32, _ name: String) throws {
        var info = stat()
        if fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) != 0 {
            if errno == ENOENT { return }
            throw StoreError.system(errno)
        }
        guard info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1, info.st_uid == getuid() else {
            throw StoreError.unsafeFile
        }
    }

    func install(label: String, data: Data) throws -> URL {
        let filename = try name(label)
        guard let fd = try openDirectory(create: true) else { throw StoreError.unsafeDirectory }
        defer { close(fd) }
        try checkExisting(fd, filename)
        let temporary = ".macstate-\(UUID().uuidString)"
        let out = openat(fd, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard out >= 0 else { throw StoreError.system(errno) }
        defer { close(out); unlinkat(fd, temporary, 0) }
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let n = write(out, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw StoreError.system(errno) }
                offset += n
            }
        }
        guard fsync(out) == 0 else { throw StoreError.system(errno) }
        try checkExisting(fd, filename)
        guard renameat(fd, temporary, fd, filename) == 0 else { throw StoreError.system(errno) }
        return directory.appendingPathComponent(filename)
    }

    func remove(label: String) throws {
        let filename = try name(label)
        guard let fd = try openDirectory(create: false) else { return }
        defer { close(fd) }
        try checkExisting(fd, filename)
        if unlinkat(fd, filename, 0) != 0 && errno != ENOENT { throw StoreError.system(errno) }
    }

    enum StoreError: Error { case invalidLabel, unsafeDirectory, unsafeFile, system(Int32) }
}
