// swift-tools-version: 5.9
// Linux builds need only the portable wire models, not macOS agent targets.
import PackageDescription
let package = Package(
    name: "MacState",
    products: [.library(name: "MacStateProtocol", targets: ["MacStateProtocol"])],
    targets: [.target(name: "MacStateProtocol")]
)
