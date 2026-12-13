// UNVERIFIED: written on Linux; never compiled or run. See docs/macos.md.

import XCTest

@testable import MasterVPNShared

final class TunnelPolicyTests: XCTestCase {
    func testFullTunnelWithProtectionUsesIncludeAllNetworks() throws {
        let plan = try TunnelPolicy.plan(routing: .full, protection: .whileActive, allowLan: true).get()
        XCTAssertTrue(plan.includeAllNetworks)
        XCTAssertTrue(plan.excludeLocalNetworks)
        XCTAssertTrue(plan.excludedRoutes.isEmpty)
    }

    func testSplitWithProtectionIsRefusedNeverDowngraded() {
        for routing in [RoutingRequest.include(["10.0.0.0/8"]), .exclude(["192.0.2.0/24"])] {
            guard case .failure(let refusal) = TunnelPolicy.plan(
                routing: routing, protection: .whileActive, allowLan: false)
            else { return XCTFail("\(routing) must be refused until qualified") }
            XCTAssertFalse(refusal.alternatives.isEmpty)
        }
    }

    func testUnprotectedConnectionsAreNotOffered() {
        if case .success = TunnelPolicy.plan(routing: .full, protection: .off, allowLan: false) {
            XCTFail("protection off is not offered on macOS yet")
        }
    }

    func testProfileReaderRejectsHooksAndHostnames() {
        let base = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.0.0.2/32
            DNS = 10.0.0.1

            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            AllowedIPs = 0.0.0.0/0, ::/0
            """
        XCTAssertNoThrow(try WireGuardProfile.parse(base + "\nEndpoint = 192.0.2.1:51820\n"))
        XCTAssertTrue(try WireGuardProfile.parse(base + "\nEndpoint = 192.0.2.1:51820\n").coversFullTunnel)
        XCTAssertThrowsError(try WireGuardProfile.parse(base + "\nEndpoint = vpn.example.com:51820\n"))
        XCTAssertThrowsError(try WireGuardProfile.parse(base.replacingOccurrences(
            of: "DNS = 10.0.0.1", with: "DNS = 10.0.0.1\nPostUp = id") + "\nEndpoint = 192.0.2.1:51820\n"))
    }
}
