import Foundation

/// IPv6 does not work on an interface with a smaller MTU.
let ipv6MinimumMtu = 1280

enum Family {
  case ipv4
  case ipv6

  /// Of an address as Rust writes them.
  init(of address: String) {
    self = address.contains(":") ? .ipv6 : .ipv4
  }

  var addressBits: Int { self == .ipv4 ? 32 : 128 }
}

/// An address, with a prefix length, as Rust writes them: `192.0.2.0/24`.
struct Prefix: Equatable {
  let address: String
  let length: Int

  var family: Family { Family(of: address) }

  init(_ text: String) throws {
    let parts = text.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count == 2, !parts[0].isEmpty, let length = Int(parts[1]),
      (0...Family(of: text).addressBits).contains(length)
    else { throw PlanError.notAPrefix }
    self.address = String(parts[0])
    self.length = length
  }
}

enum PlanError: Error, Equatable, LocalizedError {
  case notAPrefix
  case mtuTooSmallForIpv6

  var errorDescription: String? {
    switch self {
    case .notAPrefix: return "The controller sent an address without a prefix length."
    case .mtuTooSmallForIpv6: return "IPv6 needs an MTU of at least \(ipv6MinimumMtu)."
    }
  }
}

/// `TunnelSettings` of `crates/service/src/mobile/host.rs`.
struct TunnelSettings: Equatable {
  let addresses: [Prefix]
  let routes: [Prefix]
  let blocked: [Prefix]
  let dnsServers: [String]
  let searchDomains: [String]
  let mtu: Int
}

extension TunnelSettings {
  private struct Message: Decodable {
    let addresses: [String]
    let routes: [String]
    let blocked: [String]
    let dnsServers: [String]
    let searchDomains: [String]
    let mtu: Int
  }

  init(json: Data) throws {
    let message = try JSONDecoder().decode(Message.self, from: json)
    self.init(
      addresses: try message.addresses.map { try Prefix($0) },
      routes: try message.routes.map { try Prefix($0) },
      blocked: try message.blocked.map { try Prefix($0) },
      dnsServers: message.dnsServers,
      searchDomains: message.searchDomains,
      mtu: message.mtu)
  }
}

/// What `NEPacketTunnelNetworkSettings` is told.
struct TunnelPlan: Equatable {
  /// `NEIPv4Settings` or `NEIPv6Settings`.
  struct FamilyPlan: Equatable {
    let addresses: [Prefix]
    let includedRoutes: [Prefix]
  }

  /// `nil` leaves the family outside the VPN.
  let ipv4: FamilyPlan?
  let ipv6: FamilyPlan?
  let dnsServers: [String]
  let searchDomains: [String]
  let mtu: Int
}

/// The device's address in a family that the VPN blocks or that its server gave
/// no address for. iOS takes no routes of a family without one. Nothing answers
/// to it: Rust drops what a session blocks.
///
/// IPv4: the dummy address of RFC 7600, which IANA keeps for a host that has no
/// other and which no network uses. IPv6: from the locally assigned range
/// `fd00::/8` of RFC 4193, with a random network number.
private func placeholder(_ family: Family) throws -> Prefix {
  try Prefix(family == .ipv4 ? "192.0.0.8/32" : "fdb3:5c1e:9a47::1/128")
}

/// iOS lets a family pass the VPN that has no settings of its own; it has no
/// call that refuses one, as Android does. So, for each family:
///
/// - the settings carry or block some of it: it has an address, if need be a
///   placeholder, and all its networks are included routes, the blocked ones
///   too, whose packets Rust drops;
/// - they name nothing of it: it is untouched, as on a desktop.
///
/// IPv6 on an interface that cannot carry it would leave its routes unset, so
/// that is an error also where IPv6 is only blocked.
func planTunnel(_ settings: TunnelSettings) throws -> TunnelPlan {
  func plan(_ family: Family) throws -> TunnelPlan.FamilyPlan? {
    let addresses = settings.addresses.filter { $0.family == family }
    let routes = (settings.routes + settings.blocked).filter { $0.family == family }
    let hasDns = settings.dnsServers.contains { Family(of: $0) == family }
    if addresses.isEmpty && routes.isEmpty && !hasDns { return nil }
    return TunnelPlan.FamilyPlan(
      addresses: addresses.isEmpty ? [try placeholder(family)] : addresses,
      includedRoutes: routes)
  }
  let ipv6 = try plan(.ipv6)
  if ipv6 != nil && settings.mtu < ipv6MinimumMtu { throw PlanError.mtuTooSmallForIpv6 }
  return TunnelPlan(
    ipv4: try plan(.ipv4),
    ipv6: ipv6,
    dnsServers: settings.dnsServers,
    searchDomains: settings.searchDomains,
    mtu: settings.mtu)
}

/// `255.255.255.0` for 24, which `NEIPv4Settings` wants in place of a length.
func subnetMask(length: Int) -> String {
  (0..<4).map { byte in
    let ones = min(max(length - byte * 8, 0), 8)
    return String(0xff & (0xff << (8 - ones)))
  }.joined(separator: ".")
}
