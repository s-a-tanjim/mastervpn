// swift-tools-version:5.5
// The parts of the tunnel extension that need no iOS, for `swift test`. The
// extension compiles the same sources itself (extension.yml).

import PackageDescription

let package = Package(
  name: "MasterVPNShared",
  platforms: [.macOS(.v12), .iOS(.v15)],
  targets: [
    .target(name: "MasterVPNShared", path: "Shared"),
    .testTarget(
      name: "MasterVPNSharedTests", dependencies: ["MasterVPNShared"], path: "SharedTests"),
  ]
)
