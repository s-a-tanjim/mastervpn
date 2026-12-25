import Foundation
import Network

/// The network under the tunnel, watched for as long as the process runs.
/// UNVERIFIED: never compiled or run.
final class UnderlyingNetwork {
  private static let firstAnswerSeconds = 1

  private let monitor = NWPathMonitor()
  private let queue = DispatchQueue(label: "app.mastervpn.mobile.tunnel.network")
  private let known = DispatchGroup()
  // Used on `queue` only.
  private var watching = false
  private var interface: String?
  private var underlying: Underlying?

  func watch() {
    queue.sync {
      if watching { return }
      watching = true
      known.enter()
      monitor.pathUpdateHandler = { [weak self] path in self?.update(path) }
      monitor.start(queue: queue)
    }
  }

  /// Waits a moment for iOS's first answer.
  func current() -> Underlying {
    _ = known.wait(timeout: .now() + .seconds(Self.firstAnswerSeconds))
    return queue.sync { underlying ?? .none }
  }

  private func update(_ path: NWPath) {
    // iOS lists them in the order it prefers them.
    let name = path.availableInterfaces.map { $0.name }.first { !isTunnel(interface: $0) }
    let isFirst = underlying == nil
    let now = Underlying(
      addresses: name.map(addresses(of:)) ?? [],
      online: name != nil && path.status != .unsatisfied)
    let moved = !isFirst && (name != interface || now != underlying)
    interface = name
    underlying = now
    if isFirst { known.leave() }
    if moved { mastervpn_network_changed() }
  }
}

private func addresses(of interface: String) -> [String] {
  var first: UnsafeMutablePointer<ifaddrs>?
  guard getifaddrs(&first) == 0 else { return [] }
  defer { freeifaddrs(first) }
  var found: [String] = []
  var next = first
  while let entry = next?.pointee {
    next = entry.ifa_next
    guard String(cString: entry.ifa_name) == interface,
      let address = entry.ifa_addr, let netmask = entry.ifa_netmask,
      let text = numeric(address),
      let mask = maskBytes(netmask, family: Int32(address.pointee.sa_family))
    else { continue }
    found.append("\(withoutScope(text))/\(prefixLength(netmask: mask))")
  }
  return found
}

private func numeric(_ address: UnsafeMutablePointer<sockaddr>) -> String? {
  var text = [CChar](repeating: 0, count: Int(NI_MAXHOST))
  let result = getnameinfo(
    address, socklen_t(address.pointee.sa_len), &text, socklen_t(text.count), nil, 0,
    NI_NUMERICHOST)
  return result == 0 ? String(cString: text) : nil
}

/// The mask in its socket address, which can end early: `sa_len` says where.
private func maskBytes(_ netmask: UnsafeMutablePointer<sockaddr>, family: Int32) -> [UInt8]? {
  // Where sockaddr_in and sockaddr_in6 have the address, and its size.
  let (offset, size): (Int, Int)
  switch family {
  case AF_INET: (offset, size) = (4, 4)
  case AF_INET6: (offset, size) = (8, 16)
  default: return nil
  }
  let whole = UnsafeRawBufferPointer(start: netmask, count: Int(netmask.pointee.sa_len))
  return [UInt8](whole.dropFirst(offset).prefix(size))
}
