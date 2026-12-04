// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "swift-nio-ssh",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "NIOSSH", targets: ["NIOSSH"])],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", exact: "2.94.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "3.15.1"),
        .package(url: "https://github.com/apple/swift-atomics.git", exact: "1.3.1"),
    ],
    targets: [.target(
        name: "NIOSSH",
        dependencies: [
            .product(name: "NIOCore", package: "swift-nio"),
            .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
            .product(name: "NIOFoundationCompat", package: "swift-nio"),
            .product(name: "Crypto", package: "swift-crypto"),
            .product(name: "_CryptoExtras", package: "swift-crypto"),
            .product(name: "Atomics", package: "swift-atomics"),
        ],
        swiftSettings: [.enableUpcomingFeature("MemberImportVisibility")]
    )]
)
