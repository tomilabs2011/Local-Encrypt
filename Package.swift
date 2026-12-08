// swift-tools-version: 5.10
//
// LocalEncrypt — file, folder, text, vault and disk encryption for macOS (and, later, iOS).
//
// Targets
//   LocalEncryptCore    Portable encryption engine (the .lenc format, archives, keys, passwords).
//                       Builds on macOS, iOS and Linux.
//   LocalEncryptSystem  macOS integration: Keychain, disks (diskutil), vaults (hdiutil),
//                       disk/folder watchers, automation. Compiles to an empty module elsewhere.
//   lenc                The command line tool.
//   LocalEncryptApp     The SwiftUI macOS app (only declared when building on macOS).
//
import PackageDescription

var products: [Product] = [
    .library(name: "LocalEncryptCore", targets: ["LocalEncryptCore"]),
    .library(name: "LocalEncryptSystem", targets: ["LocalEncryptSystem"]),
    .executable(name: "lenc", targets: ["lenc"]),
]

var targets: [Target] = [
    .target(
        name: "LocalEncryptCore",
        dependencies: [
            .product(name: "Crypto", package: "swift-crypto"),
            .product(name: "_CryptoExtras", package: "swift-crypto"),
        ]
    ),
    .target(
        name: "LocalEncryptSystem",
        dependencies: ["LocalEncryptCore"]
    ),
    .executableTarget(
        name: "lenc",
        dependencies: [
            "LocalEncryptCore",
            "LocalEncryptSystem",
            .product(name: "ArgumentParser", package: "swift-argument-parser"),
        ]
    ),
    .testTarget(
        name: "LocalEncryptCoreTests",
        dependencies: ["LocalEncryptCore", "LocalEncryptSystem"]
    ),
]

#if os(macOS)
products.append(.executable(name: "LocalEncrypt", targets: ["LocalEncryptApp"]))
targets.append(
    .executableTarget(
        name: "LocalEncryptApp",
        dependencies: ["LocalEncryptCore", "LocalEncryptSystem"]
    )
)
#endif

let package = Package(
    name: "LocalEncrypt",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
    ],
    products: products,
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", .upToNextMajor(from: "3.15.0")),
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.5.0"),
    ],
    targets: targets
)
