import Foundation
import NetworkExtension

/// What the controller asks of iOS: Swift's side of `MasterVpnHost` in
/// `crates/mobile/include/mastervpn_mobile.h`. UNVERIFIED: never compiled or
/// run.
///
/// There is one for the life of the process, as there is one controller; iOS
/// can use a process for one session after another, each with a provider of its
/// own.
final class ControllerHost {
  static let shared = ControllerHost()

  /// How long iOS has to apply or remove settings.
  private static let settingsSeconds = 10

  private let network = UnderlyingNetwork()
  private let lock = NSLock()
  // Guarded by `lock`.
  private weak var provider: NEPacketTunnelProvider?
  private var isAccepting = false
  private var applied: Data?

  private init() {}

  // MARK: For the provider

  /// Starts the controller, if this process has none yet, for a new session.
  func begin(_ provider: NEPacketTunnelProvider) throws {
    network.watch()
    locked {
      self.provider = provider
      applied = nil
    }
    var host = Self.calls
    var failure = MasterVpnBytes()
    guard mastervpn_start(&host, &failure) else {
      let message = Self.take(failure).map { String(decoding: $0, as: UTF8.self) }
      throw StartError.failed(message ?? "The controller could not start.")
    }
  }

  /// Lets the app's messages through: the session has begun.
  func accept() {
    // A stop may have come first.
    locked { isAccepting = provider != nil }
  }

  var accepting: Bool { locked { isAccepting } }

  /// The tunnel is ending: nothing is in force any more, and nothing will be.
  func finish() {
    locked {
      provider = nil
      isAccepting = false
      applied = nil
    }
  }

  /// The controller's answer to one request, both JSON.
  static func answer(_ request: Data) -> Data? {
    request.withUnsafeBytes { bytes in
      take(mastervpn_answer(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count))
    }
  }

  // MARK: For the controller

  private func establish(_ json: Data) throws {
    let settings = networkSettings(try planTunnel(TunnelSettings(json: json)))
    guard let provider = locked({ self.provider }) else {
      throw StartError.failed("The tunnel is ending.")
    }
    do {
      try apply(settings, to: provider)
    } catch {
      // It may have come into force after the wait.
      try? apply(nil, to: provider)
      throw error
    }
    locked {
      // Not after a stop.
      if self.provider === provider { applied = json }
    }
  }

  /// Leaves `applied` as it is if iOS refuses, which the controller reports.
  private func release() {
    guard let provider = locked({ applied == nil ? nil : self.provider }) else { return }
    if (try? apply(nil, to: provider)) != nil {
      locked { applied = nil }
    }
  }

  private func end() {
    let provider = locked { self.provider }
    // First: a request that comes now would go down with the process.
    finish()
    provider?.cancelTunnelWithError(nil)
  }

  /// Waits for iOS, on a thread of Rust's.
  private func apply(
    _ settings: NEPacketTunnelNetworkSettings?, to provider: NEPacketTunnelProvider
  ) throws {
    let done = DispatchSemaphore(value: 0)
    var failure: Error?
    provider.setTunnelNetworkSettings(settings) { error in
      failure = error
      done.signal()
    }
    guard done.wait(timeout: .now() + .seconds(Self.settingsSeconds)) == .success else {
      throw StartError.failed("iOS did not apply the tunnel's settings in time.")
    }
    if let failure = failure { throw failure }
  }

  private func locked<T>(_ work: () -> T) -> T {
    lock.lock()
    defer { lock.unlock() }
    return work()
  }

  // MARK: The C interface

  /// The context is `shared`, which is never freed.
  private static let calls = MasterVpnHost(
    context: Unmanaged.passUnretained(shared).toOpaque(),
    establish: { context, settings, length, failure in
      do {
        try ControllerHost.of(context).establish(Data(bytes: settings, count: length))
        return true
      } catch {
        failure.pointee = ControllerHost.give(Data(error.localizedDescription.utf8))
        return false
      }
    },
    applied: { context in
      let host = ControllerHost.of(context)
      return ControllerHost.give(host.locked { host.applied })
    },
    underlying: { context in
      ControllerHost.give(try? JSONEncoder().encode(ControllerHost.of(context).network.current()))
    },
    release: { context in ControllerHost.of(context).release() },
    end: { context in ControllerHost.of(context).end() }
  )

  private static func of(_ context: UnsafeMutableRawPointer?) -> ControllerHost {
    guard let context = context else { return shared }
    return Unmanaged<ControllerHost>.fromOpaque(context).takeUnretainedValue()
  }

  /// Bytes for Rust, which frees them.
  private static func give(_ data: Data?) -> MasterVpnBytes {
    guard let data = data else { return MasterVpnBytes() }
    return data.withUnsafeBytes { bytes in
      mastervpn_bytes_copy(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
    }
  }

  /// A copy of bytes from Rust, which are wiped and freed.
  private static func take(_ bytes: MasterVpnBytes) -> Data? {
    guard let data = bytes.data else { return nil }
    defer { mastervpn_bytes_free(bytes) }
    return Data(bytes: data, count: bytes.length)
  }
}

private func networkSettings(_ plan: TunnelPlan) -> NEPacketTunnelNetworkSettings {
  // iOS wants the address of a server and only shows it. WireGuard can have
  // several, so this names none.
  let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
  settings.mtu = NSNumber(value: plan.mtu)
  if let plan = plan.ipv4 {
    let ipv4 = NEIPv4Settings(
      addresses: plan.addresses.map { $0.address },
      subnetMasks: plan.addresses.map { subnetMask(length: $0.length) })
    ipv4.includedRoutes = plan.includedRoutes.map {
      NEIPv4Route(destinationAddress: $0.address, subnetMask: subnetMask(length: $0.length))
    }
    settings.ipv4Settings = ipv4
  }
  if let plan = plan.ipv6 {
    let ipv6 = NEIPv6Settings(
      addresses: plan.addresses.map { $0.address },
      // iOS ignores an address with a longer prefix, as WireGuard's app found.
      networkPrefixLengths: plan.addresses.map { NSNumber(value: min($0.length, 120)) })
    ipv6.includedRoutes = plan.includedRoutes.map {
      NEIPv6Route(
        destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.length))
    }
    settings.ipv6Settings = ipv6
  }
  if !plan.dnsServers.isEmpty || !plan.searchDomains.isEmpty {
    let dns = NEDNSSettings(servers: plan.dnsServers)
    dns.searchDomains = plan.searchDomains
    // Every name goes to the session's servers. Without this iOS asks them
    // only while the tunnel has the default route, and otherwise the network's.
    if !plan.dnsServers.isEmpty { dns.matchDomains = [""] }
    settings.dnsSettings = dns
  }
  return settings
}
