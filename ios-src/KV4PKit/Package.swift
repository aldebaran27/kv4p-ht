// swift-tools-version:5.9
// Platform-independent kv4p HT protocol code: KISS framing, the kv4p vendor
// commands, IMA ADPCM audio, APRS, encryption and FreeDV voice (Codec2).
// No UIKit or CoreBluetooth, so `swift test` runs on a Mac without a simulator.
import PackageDescription

let package = Package(
    name: "KV4PKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "KV4PKit", targets: ["KV4PKit"]),
    ],
    targets: [
        // Codec2 (LGPL-2.1, https://github.com/drowe67/codec2), the speech codec
        // FreeDV uses. Only the core codec is vendored; see Sources/Codec2/README.md.
        .target(
            name: "Codec2",
            cSettings: [
                .define("NDEBUG"),
                .define("GIT_HASH", to: "\"e39d3f9\""), // upstream commit, normally set by CMake
                .unsafeFlags(["-w"]), // upstream code; don't drown our warnings
            ]
        ),
        .target(name: "KV4PKit", dependencies: ["Codec2"]),
        .testTarget(name: "KV4PKitTests", dependencies: ["KV4PKit"]),
    ]
)
