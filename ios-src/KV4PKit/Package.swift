// swift-tools-version:5.9
// Platform-independent kv4p HT protocol code: KISS framing, the kv4p vendor
// commands, IMA ADPCM audio, tones and band limits. No UIKit or CoreBluetooth,
// so `swift test` runs on macOS (and Linux) without a simulator.
import PackageDescription

let package = Package(
    name: "KV4PKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "KV4PKit", targets: ["KV4PKit"]),
    ],
    targets: [
        .target(name: "KV4PKit"),
        .testTarget(name: "KV4PKitTests", dependencies: ["KV4PKit"]),
    ]
)
