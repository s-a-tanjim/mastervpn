// swift-tools-version:5.5
// Built by the crate's build script; the library is named after the crate.

import PackageDescription

let package = Package(
  name: "tauri-plugin-mastervpn",
  platforms: [.iOS(.v15)],
  products: [
    .library(name: "tauri-plugin-mastervpn", type: .static, targets: ["tauri-plugin-mastervpn"])
  ],
  dependencies: [
    // tauri-plugin puts Tauri's own Swift here.
    .package(name: "Tauri", path: "../.tauri/tauri-api")
  ],
  targets: [
    .target(
      name: "tauri-plugin-mastervpn",
      dependencies: [.byName(name: "Tauri")],
      path: "Sources")
  ]
)
