import Darwin
import Foundation

enum LocalCommandFailure: Error, Equatable, Sendable {
    case commandFailed
    case timedOut
    case outputTooLarge
}

enum LocalCommand {
    // Only fixed executable paths and arguments chosen by the collector are used
    // in production. This interface is internal to the executable and tests.
    static func run(_ executable: String, arguments: [String], timeout: TimeInterval) -> String? {
        guard let data = runData(executable, arguments: arguments, timeout: timeout,
                                 maxOutput: 1024, acceptedExitCodes: [0]),
              let text = String(data: data, encoding: .utf8) else { return nil }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func runData(_ executable: String, arguments: [String], timeout: TimeInterval,
                        maxOutput: Int, acceptedExitCodes: Set<Int32>) -> Data? {
        guard case .success(let data) = runDetailed(executable, arguments: arguments, timeout: timeout,
                                                    maxOutput: maxOutput, acceptedExitCodes: acceptedExitCodes) else {
            return nil
        }
        return data
    }

    static func runDetailed(_ executable: String, arguments: [String], timeout: TimeInterval,
                            maxOutput: Int, acceptedExitCodes: Set<Int32>) -> Result<Data, LocalCommandFailure> {
        guard executable.hasPrefix("/"), (0...60).contains(timeout), timeout > 0,
              (1...512_000).contains(maxOutput), !acceptedExitCodes.isEmpty,
              !([executable] + arguments).contains(where: { $0.utf8.contains(0) }) else { return .failure(.commandFailed) }
        var descriptors: [Int32] = [-1, -1]
        guard pipe(&descriptors) == 0 else { return .failure(.commandFailed) }
        defer { if descriptors[0] >= 0 { close(descriptors[0]) }; if descriptors[1] >= 0 { close(descriptors[1]) } }
        guard fcntl(descriptors[0], F_SETFD, FD_CLOEXEC) == 0,
              fcntl(descriptors[1], F_SETFD, FD_CLOEXEC) == 0,
              fcntl(descriptors[0], F_SETFL, O_NONBLOCK) == 0 else { return .failure(.commandFailed) }

        var actions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { return .failure(.commandFailed) }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, descriptors[1], STDOUT_FILENO) == 0,
              posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_addclose(&actions, descriptors[0]) == 0,
              posix_spawn_file_actions_addclose(&actions, descriptors[1]) == 0 else { return .failure(.commandFailed) }

        var argv = ([executable] + arguments).map { strdup($0) }
        let environment: [String] = ["LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"]
        var env = environment.map { strdup($0) }
        defer { for pointer in argv { free(pointer) }; for pointer in env { free(pointer) } }
        guard argv.allSatisfy({ $0 != nil }), env.allSatisfy({ $0 != nil }) else { return .failure(.commandFailed) }
        argv.append(nil); env.append(nil)
        var attributes: posix_spawnattr_t?
        guard posix_spawnattr_init(&attributes) == 0 else { return .failure(.commandFailed) }
        defer { posix_spawnattr_destroy(&attributes) }
        guard posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0 else { return .failure(.commandFailed) }
        var pid: pid_t = 0
        guard posix_spawn(&pid, executable, &actions, &attributes, &argv, &env) == 0 else { return .failure(.commandFailed) }
        close(descriptors[1]); descriptors[1] = -1

        var reaped = false
        defer {
            if !reaped {
                // The unreaped child still reserves its PID, so the signal cannot
                // be delivered to a later process that reused that PID.
                _ = kill(pid, SIGKILL)
                var ignored: Int32 = 0
                while waitpid(pid, &ignored, 0) < 0 && errno == EINTR {}
            }
        }
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        var status: Int32 = 0
        var eof = false
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: min(maxOutput + 1, 8192))
        while true {
            if !eof {
                while true {
                    let count = read(descriptors[0], &buffer, buffer.count)
                    if count > 0 {
                        guard data.count + count <= maxOutput else { return .failure(.outputTooLarge) }
                        data.append(contentsOf: buffer[..<count])
                    } else if count == 0 {
                        eof = true; break
                    } else if errno == EINTR {
                        continue
                    } else if errno == EAGAIN || errno == EWOULDBLOCK {
                        break
                    } else { return .failure(.commandFailed) }
                }
            }
            if !reaped {
                let result = waitpid(pid, &status, WNOHANG)
                if result == pid { reaped = true }
                else if result < 0 && errno != EINTR { reaped = true; return .failure(.commandFailed) }
            }
            if reaped && eof {
                // Darwin wait status: distinguish normal exit from a signal.
                guard status & 0x7f == 0, acceptedExitCodes.contains((status >> 8) & 0xff) else { return .failure(.commandFailed) }
                return .success(data)
            }
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            guard remaining > 0 else { return .failure(.timedOut) }
            var item = pollfd(fd: descriptors[0], events: Int16(POLLIN | POLLHUP), revents: 0)
            // Wake periodically even if stdout is closed but the child is alive.
            let delay = Int32(max(1, min(50, ceil(remaining * 1000))))
            if eof { _ = poll(nil, 0, delay) }
            else if poll(&item, 1, delay) < 0 && errno != EINTR { return .failure(.commandFailed) }
        }
    }
}
