// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "CloudSSHMobile",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "CloudSSHMobileCore", targets: ["CloudSSHMobileCore"]),
        .library(name: "CloudSSHDirectSSH", targets: ["CloudSSHDirectSSH"]),
        .library(name: "CloudSSHMobileTerminal", targets: ["CloudSSHMobileTerminal"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", exact: "2.94.0"),
        .package(path: "Vendor/swift-nio-ssh"),
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "3.15.1"),
        .package(url: "https://github.com/migueldeicaza/SwiftTerm.git", exact: "1.19.0"),
    ],
    targets: [
        .target(name: "CloudSSHMobileCore"),
        .target(name: "COpenSSHKeyKDF", cSettings: [.headerSearchPath("compat"), .headerSearchPath("vendor")]),
        .target(name: "CloudSSHDirectSSH", dependencies: [
            "CloudSSHMobileCore", "COpenSSHKeyKDF",
            .product(name: "NIOCore", package: "swift-nio"),
            .product(name: "NIOPosix", package: "swift-nio"),
            .product(name: "NIOSSH", package: "swift-nio-ssh"),
        ]),
        .target(name: "CloudSSHMobileTerminal", dependencies: [
            "CloudSSHMobileCore",
            .product(name: "SwiftTerm", package: "SwiftTerm", condition: .when(platforms: [.iOS])),
        ]),
        .executableTarget(name: "MobileChecks", dependencies: [
            "CloudSSHMobileCore", "CloudSSHDirectSSH",
            .product(name: "NIOCore", package: "swift-nio"),
            .product(name: "NIOPosix", package: "swift-nio"),
            .product(name: "NIOSSH", package: "swift-nio-ssh"),
            .product(name: "Crypto", package: "swift-crypto"),
        ], path: "Checks"),
    ]
)
