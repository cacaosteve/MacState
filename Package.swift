// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "MacState", platforms: [.macOS(.v13)],
    products: [.library(name: "MacStateProtocol", targets: ["MacStateProtocol"]), .executable(name: "macstate", targets: ["macstate"]),
               .executable(name: "macstated", targets: ["macstated"]),
               .executable(name: "macstatesync", targets: ["macstatesync"])],
    targets: [
        .target(name: "MacStateProtocol"),
        .executableTarget(name: "macstatesync", dependencies: ["MacStateProtocol"]),
        .target(name: "MacStateCore"),
        .target(name: "MacStateMonitor", dependencies: ["MacStateCore"],
                linkerSettings: [.linkedLibrary("EndpointSecurity"), .linkedLibrary("bsm")]),
        .target(name: "MacStateService", dependencies: ["MacStateCore"]),
        .executableTarget(name: "macstate", dependencies: ["MacStateCore"]),
        .executableTarget(name: "macstated", dependencies: ["MacStateCore", "MacStateService"]),
        .testTarget(name: "MacStateCoreTests", dependencies: ["MacStateCore"]),
        .testTarget(name: "MacStateServiceTests", dependencies: ["MacStateService"]),
        .testTarget(name: "MacStateMonitorTests", dependencies: ["MacStateMonitor"]),
        .testTarget(name: "MacStateSyncTests", dependencies: ["macstatesync"])
    ])
