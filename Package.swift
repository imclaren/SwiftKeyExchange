// swift-tools-version: 5.9

import Foundation
import PackageDescription

// KeyExchangeGo is the Go standard library code that SwiftKeyExchange calls
// on macOS versions whose CryptoKit lacks a feature. It is built by
// scripts/build-go-library.sh and published with each release. Set
// SWIFTKEYEXCHANGE_LOCAL_GO=1 to use the copy that the script writes to
// build/ instead, as the tests of an unreleased change must.
//
// A zip records the times of its files, so each build has another checksum.
// To release, build the library once, put the checksum that the script
// prints below, and attach that same build/KeyExchangeGo.xcframework.zip to
// the GitHub release whose tag the URL names.
let keyExchangeGo: Target
if ProcessInfo.processInfo.environment["SWIFTKEYEXCHANGE_LOCAL_GO"] == "1" {
    keyExchangeGo = .binaryTarget(name: "KeyExchangeGo", path: "build/KeyExchangeGo.xcframework")
} else {
    keyExchangeGo = .binaryTarget(
        name: "KeyExchangeGo",
        url: "https://github.com/imclaren/SwiftKeyExchange/releases/download/v2.0.0/KeyExchangeGo.xcframework.zip",
        checksum: "112e46c1f2a8a255cff08c1c070ea5f2c96bceb06960c59ccb77fafaebddd8b8"
    )
}

let package = Package(
    name: "SwiftKeyExchange",
    platforms: [
        .macOS(.v12)
    ],
    products: [
        .library(name: "SwiftKeyExchange", targets: ["SwiftKeyExchange"])
    ],
    targets: [
        keyExchangeGo,
        .target(
            name: "SwiftKeyExchange",
            dependencies: ["KeyExchangeGo"],
            linkerSettings: [
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Security"),
                .linkedLibrary("resolv"),
            ]
        ),
        .testTarget(name: "SwiftKeyExchangeTests", dependencies: ["SwiftKeyExchange"]),
    ]
)
