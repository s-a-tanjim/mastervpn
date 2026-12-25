import XCTest

@testable import MasterVPNShared

func prefixes(_ texts: String...) throws -> [Prefix] {
  try texts.map { try Prefix($0) }
}

func fixture(_ name: String) throws -> Data {
  // native/ios/SharedTests/<this file>
  var root = URL(fileURLWithPath: #filePath)
  for _ in 0..<4 { root.deleteLastPathComponent() }
  return try Data(contentsOf: root.appendingPathComponent("tests/fixtures/mobile/\(name)"))
}

final class TunnelPlanTests: XCTestCase {
  private func settings(
    addresses: [String] = ["198.51.100.7/32"],
    routes: [String] = [],
    blocked: [String] = [],
    dnsServers: [String] = [],
    mtu: Int = 1420
  ) throws -> TunnelSettings {
    TunnelSettings(
      addresses: try addresses.map { try Prefix($0) },
      routes: try routes.map { try Prefix($0) },
      blocked: try blocked.map { try Prefix($0) },
      dnsServers: dnsServers,
      searchDomains: [],
      mtu: mtu)
  }

  /// What the controller blocks beside an IPv4 full tunnel.
  private let blockedIpv6 = ["2000::/3", "fc00::/7"]

  func testAFullTunnelOfBothFamiliesCarriesBoth() throws {
    let plan = try planTunnel(
      settings(addresses: ["198.51.100.7/32", "2001:db8::7/128"], routes: ["0.0.0.0/0", "::/0"]))
    XCTAssertEqual(plan.ipv4?.addresses, try prefixes("198.51.100.7/32"))
    XCTAssertEqual(plan.ipv4?.includedRoutes, try prefixes("0.0.0.0/0"))
    XCTAssertEqual(plan.ipv6?.addresses, try prefixes("2001:db8::7/128"))
    XCTAssertEqual(plan.ipv6?.includedRoutes, try prefixes("::/0"))
  }

  func testAnIpv4SplitTunnelLeavesIpv6Untouched() throws {
    let plan = try planTunnel(settings(routes: ["203.0.113.0/24"]))
    XCTAssertEqual(plan.ipv4?.includedRoutes, try prefixes("203.0.113.0/24"))
    XCTAssertNil(plan.ipv6)
  }

  func testAFamilyThatIsOnlyBlockedEntersTheTunnelToBeDropped() throws {
    let plan = try planTunnel(settings(routes: ["0.0.0.0/0"], blocked: blockedIpv6))
    XCTAssertEqual(plan.ipv4?.includedRoutes, try prefixes("0.0.0.0/0"))
    XCTAssertEqual(plan.ipv6?.addresses, try prefixes("fdb3:5c1e:9a47::1/128"))
    XCTAssertEqual(plan.ipv6?.includedRoutes, try prefixes("2000::/3", "fc00::/7"))
  }

  func testIpv4ThatIsOnlyBlockedHasAnAddressToo() throws {
    let plan = try planTunnel(
      settings(addresses: ["2001:db8::7/128"], routes: ["::/0"], blocked: ["0.0.0.0/0"]))
    XCTAssertEqual(plan.ipv4?.addresses, try prefixes("192.0.0.8/32"))
    XCTAssertEqual(plan.ipv4?.includedRoutes, try prefixes("0.0.0.0/0"))
  }

  func testBlockedNetworksOfACarriedFamilyEnterTheTunnel() throws {
    let plan = try planTunnel(
      settings(
        routes: ["0.0.0.0/0", "2001:db8:8::/48"], blocked: blockedIpv6 + ["192.0.2.0/24"]))
    XCTAssertEqual(plan.ipv4?.includedRoutes, try prefixes("0.0.0.0/0", "192.0.2.0/24"))
    XCTAssertEqual(
      plan.ipv6?.includedRoutes, try prefixes("2001:db8:8::/48", "2000::/3", "fc00::/7"))
  }

  func testAFamilyWithOnlyADnsServerIsNotUntouched() throws {
    let plan = try planTunnel(
      settings(routes: ["203.0.113.0/24"], dnsServers: ["2001:db8:8::53"]))
    XCTAssertEqual(plan.dnsServers, ["2001:db8:8::53"])
    XCTAssertEqual(plan.ipv6?.addresses, try prefixes("fdb3:5c1e:9a47::1/128"))
    XCTAssertEqual(plan.ipv6?.includedRoutes, [])
  }

  func testWithoutRoutesTheFamilyOfTheAddressIsStillTheTunnels() throws {
    let plan = try planTunnel(settings())
    XCTAssertEqual(plan.ipv4?.includedRoutes, [])
    XCTAssertNil(plan.ipv6)
  }

  func testIpv6IsRefusedOnAnInterfaceThatCannotCarryIt() throws {
    let refused = [
      try settings(routes: ["::/0"], mtu: 1279),
      try settings(addresses: ["2001:db8::7/128"], mtu: 1279),
      try settings(dnsServers: ["2001:db8:8::53"], mtu: 1279),
      try settings(routes: ["0.0.0.0/0"], blocked: blockedIpv6, mtu: 1279),
    ]
    for settings in refused {
      XCTAssertThrowsError(try planTunnel(settings)) {
        XCTAssertEqual($0 as? PlanError, .mtuTooSmallForIpv6)
      }
    }
    XCTAssertNoThrow(try planTunnel(settings(routes: ["::/0"], mtu: 1280)))
    XCTAssertNoThrow(try planTunnel(settings(routes: ["0.0.0.0/0"], mtu: 1200)))
  }

  func testOnlyAPrefixIsRead() {
    for text in ["", "192.0.2.0", "192.0.2.0/", "/24", "192.0.2.0/33", "2001:db8::/129", "192.0.2.0/-1"]
    {
      XCTAssertThrowsError(try Prefix(text), text)
    }
  }

  func testSubnetMasks() {
    let masks = [
      0: "0.0.0.0", 1: "128.0.0.0", 8: "255.0.0.0", 20: "255.255.240.0", 32: "255.255.255.255",
    ]
    for (length, mask) in masks { XCTAssertEqual(subnetMask(length: length), mask) }
  }

  /// A Rust test and a Kotlin one read the same file.
  func testReadsTheSettingsThatRustWrites() throws {
    XCTAssertEqual(
      try TunnelSettings(json: fixture("tunnel-settings.json")),
      TunnelSettings(
        addresses: try prefixes("198.51.100.7/32", "2001:db8:7::7/128"),
        routes: try prefixes("203.0.113.0/24", "2001:db8:8::/48"),
        blocked: try prefixes("192.0.2.0/24"),
        dnsServers: ["203.0.113.53", "2001:db8:8::53"],
        searchDomains: ["corp.example.com"],
        mtu: 1420))
  }
}
