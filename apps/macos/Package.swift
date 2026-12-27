// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SSHTun",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "SSHTunCore",
            targets: ["SSHTunCore"]
        ),
        .executable(
            name: "SSHTunApp",
            targets: ["SSHTunApp"]
        ),
    ],
    targets: [
        .target(
            name: "SSHTunCore",
            path: "Sources/SSHTunCore",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("ServiceManagement"),
                .linkedFramework("Network"),
                .linkedFramework("AppKit"),
            ]
        ),
        .executableTarget(
            name: "SSHTunApp",
            dependencies: ["SSHTunCore"],
            path: "Sources/SSHTunApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("UserNotifications"),
            ]
        ),
        .testTarget(
            name: "SSHTunCoreTests",
            dependencies: ["SSHTunCore"],
            path: "Tests/SSHTunCoreTests"
        ),
    ]
)
