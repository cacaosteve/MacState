import Foundation
import Darwin

// All path traversal is descriptor-relative and refuses symlinks. Directory
// descriptors stay open, so an ancestor rename cannot redirect an operation.
public final class FileStore: StateStore {
    private let directory: Int32
    private let owner: uid_t
    private let group: gid_t
    private let maximumSize = 4096
    // Internal test seam; never selectable through configuration or XPC.
    var beforeOperation: ((OperationStage) throws -> Void)?

    private func perform<T>(_ stage: OperationStage, committed: Bool = false,
                            _ body: () throws -> T) throws -> T {
        do {
            try beforeOperation?(stage)
            return try body()
        } catch {
            throw OperationFailure(stage: stage, message: String(describing: error),
                                   replacementCommitted: committed)
        }
    }
    private func snapshot(_ value: stat) -> FileMetadata {
        let kind: String
        switch value.st_mode & S_IFMT {
        case S_IFREG: kind = "regular"
        case S_IFLNK: kind = "symlink"
        case S_IFDIR: kind = "directory"
        case S_IFIFO: kind = "fifo"
        default: kind = "other"
        }
        return FileMetadata(kind: kind, uid: value.st_uid, gid: value.st_gid,
                            mode: String(format: "%04o", UInt32(value.st_mode & 0o7777)),
                            size: value.st_size, linkCount: UInt64(value.st_nlink),
                            inode: UInt64(value.st_ino), modifiedSeconds: Int64(value.st_mtimespec.tv_sec),
                            modifiedNanoseconds: Int64(value.st_mtimespec.tv_nsec))
    }

    public init(path: String, owner: uid_t = geteuid(), group: gid_t = getegid()) throws {
        guard path.hasPrefix("/") else { throw StateError.message("State path must be absolute") }
        self.owner = owner; self.group = group
        var current = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard current >= 0 else { throw Self.failure("open root") }
        do {
            let components = path.split(separator: "/").map(String.init)
            guard !components.isEmpty, !components.contains(".."), !components.contains(".") else {
                throw StateError.message("Invalid state directory")
            }
            for component in components {
                let next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard next >= 0 else { throw Self.failure("open directory") }
                close(current); current = next
                var metadata = stat()
                guard fstat(current, &metadata) == 0 else { throw Self.failure("stat directory") }
                // Ancestors may be root-owned; none may be writable by other users.
                guard (metadata.st_uid == 0 || metadata.st_uid == owner),
                      metadata.st_mode & 0o022 == 0 else {
                    throw StateError.message("Untrusted state-directory ancestor")
                }
            }
            var final = stat()
            guard fstat(current, &final) == 0, final.st_uid == owner else {
                throw StateError.message("State directory has wrong owner")
            }
            directory = current
        } catch { close(current); throw error }
    }
    deinit { close(directory) }
    private static func failure(_ operation: String) -> StateError {
        .message("\(operation): \(String(cString: strerror(errno)))")
    }

    public func inspect() throws -> Observation {
        // Capture unsafe objects themselves without following their links. The opened
        // descriptor is checked again below; this snapshot never authorizes an open.
        var entry = stat()
        if fstatat(directory, Contract.fileName, &entry, AT_SYMLINK_NOFOLLOW) == 0 {
            guard entry.st_mode & S_IFMT == S_IFREG, entry.st_nlink == 1 else {
                throw OperationFailure(stage: .inspection,
                    message: "Managed file must be regular with one link; symlinks refused",
                    metadata: snapshot(entry))
            }
        } else if errno != ENOENT {
            throw OperationFailure(stage: .inspection, message: Self.failure("stat entry").description)
        }
        let file = openat(directory, Contract.fileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if file < 0 {
            if errno == ENOENT { return Observation(compliant: false, reasons: ["missing"]) }
            throw Self.failure("open managed file (symlinks refused)")
        }
        defer { close(file) }
        var metadata = stat()
        guard fstat(file, &metadata) == 0 else { throw Self.failure("stat managed file") }
        guard metadata.st_mode & S_IFMT == S_IFREG, metadata.st_nlink == 1 else {
            throw OperationFailure(stage: .inspection,
                message: "Managed file must be a regular file with one link", metadata: snapshot(metadata))
        }
        var reasons: [String] = []
        if metadata.st_uid != owner || metadata.st_gid != group { reasons.append("ownership") }
        if metadata.st_mode & 0o7777 != 0o600 { reasons.append("permissions") }
        if metadata.st_size > maximumSize {
            reasons.append("contents")
        } else {
            var bytes = [UInt8](repeating: 0, count: maximumSize + 1)
            var total = 0
            while total < bytes.count {
                let amount = bytes.withUnsafeMutableBytes { buffer in
                    read(file, buffer.baseAddress!.advanced(by: total), buffer.count - total)
                }
                if amount < 0 {
                    if errno == EINTR { continue }
                    throw Self.failure("read managed file")
                }
                if amount == 0 { break }
                total += amount
            }
            if Data(bytes.prefix(total)) != Contract.desired { reasons.append("contents") }
        }
        return Observation(compliant: reasons.isEmpty, reasons: reasons, metadata: snapshot(metadata))
    }

    public func repair() throws {
        try perform(.preflight) { _ = try inspect() }
        let temporary = ".managed-\(UUID().uuidString)"
        let file = try perform(.createTemporary) {
            let result = openat(directory, temporary,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard result >= 0 else { throw Self.failure("create temporary file") }
            return result
        }
        defer { close(file); unlinkat(directory, temporary, 0) }
        try perform(.setOwnership) {
            guard fchown(file, owner, group) == 0 else { throw Self.failure("set ownership") }
        }
        try perform(.setPermissions) {
            guard fchmod(file, 0o600) == 0 else { throw Self.failure("set permissions") }
        }
        try perform(.write) {
            try Contract.desired.withUnsafeBytes { buffer in
                var offset = 0
                while offset < buffer.count {
                    let amount = write(file, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
                    if amount < 0 && errno == EINTR { continue }
                    guard amount > 0 else { throw Self.failure("write temporary file") }
                    offset += amount
                }
            }
        }
        try perform(.syncFile) {
            guard fsync(file) == 0 else { throw Self.failure("sync temporary file") }
        }
        try perform(.replace) {
            guard renameat(directory, temporary, directory, Contract.fileName) == 0 else {
                throw Self.failure("replace managed file")
            }
        }
        // Rename has already changed the named file, even if this sync fails.
        try perform(.syncDirectory, committed: true) {
            guard fsync(directory) == 0 else { throw Self.failure("sync state directory") }
        }
    }
}
