import Foundation
import MacStateProtocol

/// Read-only, low-sensitivity facts for fleet visibility. Commands and arguments
/// are fixed in the binary; no server response can cause local command execution.
enum MacPostureCollector {
    enum ProbeResult: Sendable {
        case output(String)
        case commandFailed
        case timedOut
        case outputTooLarge
    }
    typealias Probe = @Sendable (String, [String], TimeInterval) async -> ProbeResult

    static func collect(run: @escaping Probe = { executable, arguments, timeout in
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let result = LocalCommand.runDetailed(executable, arguments: arguments, timeout: timeout,
                                                      maxOutput: 1024, acceptedExitCodes: [0])
                switch result {
                case .success(let bytes):
                    guard let text = String(data: bytes, encoding: .utf8) else {
                        continuation.resume(returning: .commandFailed)
                        return
                    }
                    continuation.resume(returning: .output(text.trimmingCharacters(in: .whitespacesAndNewlines)))
                case .failure(.timedOut): continuation.resume(returning: .timedOut)
                case .failure(.outputTooLarge): continuation.resume(returning: .outputTooLarge)
                case .failure(.commandFailed): continuation.resume(returning: .commandFailed)
                }
            }
        }
    }) async -> MacPosture {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let macOSVersion = "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
        // Background launchd jobs can be heavily deprioritized. Run the fixed
        // probes concurrently so each has more time without tripling the delay.
        async let modelProbe = run("/usr/sbin/sysctl", ["-n", "hw.model"], 15)
        async let encryptionProbe = run("/usr/bin/fdesetup", ["status"], 15)
        async let firewallProbe = run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"], 15)
        let (modelResult, encryptionResult, firewallResult) = await (modelProbe, encryptionProbe, firewallProbe)
        let model = output(from: modelResult)
        let encryption = output(from: encryptionResult)
        let firewallOutput = output(from: firewallResult)
        let validModel = model.flatMap { value -> String? in
            let bytes = value.utf8
            let isModelByte: (UInt8) -> Bool = {
                (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) ||
                    [UInt8(ascii: ","), UInt8(ascii: "."), UInt8(ascii: "_"), UInt8(ascii: "-")].contains($0)
            }
            guard !bytes.isEmpty, bytes.count <= 64, bytes.allSatisfy(isModelByte) else { return nil }
            return value
        }
        let fileVault = fileVaultState(encryption)
        let firewall = firewallState(firewallOutput)
        return MacPosture(macOSVersion: String(macOSVersion.prefix(32)),
                          hardwareModel: validModel ?? "Unknown",
                          fileVault: fileVault, firewall: firewall,
                          probeDiagnostics: MacPostureProbeDiagnostics(
                            hardwareModel: diagnostic(modelResult, recognized: validModel != nil),
                            fileVault: diagnostic(encryptionResult, recognized: fileVault != .unknown),
                            firewall: diagnostic(firewallResult, recognized: firewall != .unknown)))
    }

    private static func diagnostic(_ result: ProbeResult, recognized: Bool) -> MacPostureProbeStatus {
        switch result {
        case .commandFailed: return .commandFailed
        case .timedOut: return .timedOut
        case .outputTooLarge: return .outputTooLarge
        case .output: return recognized ? .reported : .unrecognized
        }
    }

    private static func output(from result: ProbeResult) -> String? {
        if case .output(let value) = result { return value }
        return nil
    }

    private static func fileVaultState(_ output: String?) -> PostureState {
        guard let output else { return .unknown }
        let value = output.lowercased()
        if value.contains("encryption in progress") || value.contains("decryption in progress") {
            return .inProgress
        }
        if value.contains("filevault is on") { return .enabled }
        if value.contains("filevault is off") { return .disabled }
        return .unknown
    }

    private static func firewallState(_ output: String?) -> PostureState {
        guard let output else { return .unknown }
        let value = output.lowercased()
        if value.contains("firewall is enabled") { return .enabled }
        if value.contains("firewall is disabled") { return .disabled }
        return .unknown
    }

}
