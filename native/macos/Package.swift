// swift-tools-version:5.9
//
// MasterVPN macOS integration. UNVERIFIED: written on Linux; never compiled,
// signed or run. See docs/macos.md.
//
// SwiftPM holds the sources and the unit tests for the pure parts. It cannot
// produce the shipping artifacts: a `.systemextension` bundle inside
// `MasterVPN.app/Contents/Library/SystemExtensions`, signed with the Network
// Extension entitlements, needs Xcode targets. `project.yml` (XcodeGen)
// describes those targets so that no `.xcodeproj` is checked in.
import PackageDescription

let package = Package(
    name: "MasterVPNMac",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "MasterVPNShared", targets: ["MasterVPNShared"]),
        // Linked into the Tauri app through a C ABI (DesktopBridge.swift).
        .library(name: "MasterVPNApp", type: .static, targets: ["MasterVPNApp"]),
        .executable(name: "MasterVPNTunnel", targets: ["MasterVPNTunnel"]),
    ],
    dependencies: [
        // PLACEHOLDER pin: choose and review an exact wireguard-apple commit.
        // WireGuardKit's Go bridge (libwg-go.a) is built by an Xcode
        // "External Build System" target; plain `swift build` cannot build it.
        .package(url: "https://git.zx2c4.com/wireguard-apple", exact: "1.0.15-26"),
    ],
    targets: [
        // Message shapes and routing/protection policy. No NetworkExtension.
        .target(name: "MasterVPNShared"),
        // Activation (OSSystemExtensionRequest) and configuration
        // (NETunnelProviderManager) inside the desktop app.
        .target(name: "MasterVPNApp", dependencies: ["MasterVPNShared"]),
        // The NEPacketTunnelProvider system extension.
        .executableTarget(
            name: "MasterVPNTunnel",
            dependencies: [
                "MasterVPNShared",
                .product(name: "WireGuardKit", package: "wireguard-apple"),
            ]
        ),
        .testTarget(name: "MasterVPNSharedTests", dependencies: ["MasterVPNShared"]),
    ]
)
