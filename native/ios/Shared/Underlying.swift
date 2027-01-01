import Foundation

/// `Underlying` of `crates/service/src/mobile/host.rs`.
struct Underlying: Codable, Equatable {
  /// The device's own on the network under the VPN, with prefix lengths.
  var addresses: [String]
  var online: Bool
  /// What name rules need, which iOS has none of: it tells no app its DNS
  /// servers.
  var dnsServers: [String] = []
  var searchDomains: [String] = []
  var interface: String? = nil
  var privateDns = false
  /// Android's alone to tell.
  var localNetworkDenied = false

  static let none = Underlying(addresses: [], online: false)
}

/// Whether an interface of this name belongs to a VPN, this one or another.
func isTunnel(interface name: String) -> Bool {
  ["utun", "ipsec", "ppp", "tun", "tap"].contains { name.hasPrefix($0) }
}

/// The prefix length of a netmask. The system leaves out zeros at its end.
func prefixLength(netmask: [UInt8]) -> Int {
  var length = 0
  for byte in netmask {
    length += (~byte).leadingZeroBitCount
    if byte != 0xff { break }
  }
  return length
}

/// Without the interface that the system adds to a link-local address.
func withoutScope(_ address: String) -> String {
  String(address.prefix { $0 != "%" })
}
