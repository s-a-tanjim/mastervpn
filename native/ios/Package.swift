// swift-tools-version:5.5
// The parts of the tunnel extension that need no iOS, for `swift test`. The
// extension compiles the same sources itself (extension.yml).

import PackageDescription

let package = Package(
  name: "PyxisShared",
  platforms: [.macOS(.v12), .iOS(.v15)],
  targets: [
    .target(name: "PyxisShared", path: "Shared"),
    .testTarget(
      name: "PyxisSharedTests", dependencies: ["PyxisShared"], path: "SharedTests"),
  ]
)
