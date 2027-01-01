import XCTest

@testable import PyxisShared

final class UnderlyingTests: XCTestCase {
  /// A Rust test reads the same file.
  func testWritesWhatRustReads() throws {
    let underlying = Underlying(
      addresses: ["192.0.2.23/24", "2001:db8:1::23/64"], online: true,
      dnsServers: ["192.0.2.53", "fe80::53"], searchDomains: ["home.example"],
      interface: "wlan0")
    let written = try JSONSerialization.jsonObject(with: JSONEncoder().encode(underlying))
    let expected = try JSONSerialization.jsonObject(with: fixture("underlying.json"))
    XCTAssertEqual(written as? NSDictionary, expected as? NSDictionary)
  }

  func testTellsOfNoDnsServers() throws {
    let written = try JSONEncoder().encode(Underlying.none)
    let object = try JSONSerialization.jsonObject(with: written) as? NSDictionary
    XCTAssertEqual(
      object,
      [
        "addresses": [String](), "online": false, "dnsServers": [String](),
        "searchDomains": [String](), "privateDns": false, "localNetworkDenied": false,
      ])
  }

  func testPrefixLengthsOfNetmasks() {
    XCTAssertEqual(prefixLength(netmask: []), 0)
    XCTAssertEqual(prefixLength(netmask: [0, 0, 0, 0]), 0)
    XCTAssertEqual(prefixLength(netmask: [255, 255, 240, 0]), 20)
    XCTAssertEqual(prefixLength(netmask: [255, 255, 255]), 24)
    XCTAssertEqual(prefixLength(netmask: [255, 255, 255, 255]), 32)
    XCTAssertEqual(prefixLength(netmask: [UInt8](repeating: 255, count: 8)), 64)
  }

  func testInterfacesOfVpnsAreNotUnderlying() {
    for name in ["utun3", "ipsec0", "ppp0"] { XCTAssertTrue(isTunnel(interface: name), name) }
    for name in ["en0", "pdp_ip0"] { XCTAssertFalse(isTunnel(interface: name), name) }
  }

  func testTheScopeOfALinkLocalAddressIsLeftOut() {
    XCTAssertEqual(withoutScope("fe80::1%en0"), "fe80::1")
    XCTAssertEqual(withoutScope("192.0.2.1"), "192.0.2.1")
  }
}
