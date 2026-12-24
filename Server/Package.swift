// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "MacStateServer", platforms: [.macOS(.v13)],
    products: [.executable(name: "MacStateServer", targets: ["ServerApp"])],
    dependencies: [
        .package(name: "MacState", path: ".."),
        .package(url: "https://github.com/vapor/vapor.git", from: "4.110.0"),
        .package(url: "https://github.com/vapor/fluent.git", from: "4.12.0"),
        .package(url: "https://github.com/vapor/fluent-postgres-driver.git", from: "2.9.0"),
        .package(url: "https://github.com/vapor/sql-kit.git", from: "3.30.0")
    ],
    targets: [
        .executableTarget(name: "ServerApp", dependencies: [
            .product(name: "MacStateProtocol", package: "MacState"),
            .product(name: "Vapor", package: "vapor"), .product(name: "Fluent", package: "fluent"),
            .product(name: "FluentPostgresDriver", package: "fluent-postgres-driver"),
            .product(name: "SQLKit", package: "sql-kit")]),
        .testTarget(name: "ServerAppTests", dependencies: ["ServerApp", .product(name: "XCTVapor", package: "vapor")])
    ])
