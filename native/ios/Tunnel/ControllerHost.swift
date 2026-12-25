import Foundation
import NetworkExtension

/// What the controller asks of iOS: Swift's side of `MasterVpnHost` in
/// `crates/mobile/include/mastervpn_mobile.h`. UNVERIFIED on a device.
///
/// There is one for the life of the process, as there is one controller; iOS
/// can use a process for one session after another, each with a provider of its
/// own.
final class ControllerHost {
  static let shared = ControllerHost()

  /// How long iOS has to apply or remove settings.
  private static let settingsSeconds = 10

  /// Off the provider's own queue, on which iOS reports that settings are in
  /// force. One request at a time and in order, the first one being Connect.
  let requests = DispatchQueue(label: "app.mastervpn.mobile.tunnel.requests")

  private let network = UnderlyingNetwork()
  private let lock = NSLock()
  // Guarded by `lock`.
  private weak var provider: NEPacketTunnelProvider?
  /// Completes the start that iOS waits for, once.
  private var starting: ((Error?) -> Void)?
  private var isAccepting = false
  /// What `establish` was last given, unless iOS has taken it back.
  private var applied: Data?

  private init() {}

  // MARK: For the provider

  /// Prepares the controller for a new session, with `onDemand` one that iOS
  /// asks for itself. `completion` is called when it is known how the start
  /// went, but not if this throws.
  func begin(
    _ provider: NEPacketTunnelProvider, onDemand: Bool,
    _ completion: @escaping (Error?) -> Void
  ) throws {
    network.watch()
    var host = Self.calls
    var failure = MasterVpnBytes()
    // First: it ends a session that an earlier provider left, whose end must
    // not be taken for the new one's.
    guard mastervpn_start(&host, onDemand, &failure) else {
      let message = Self.take(failure).map { String(decoding: $0, as: UTF8.self) }
      throw StartError.failed(message ?? "The controller could not start.")
    }
    locked {
      self.provider = provider
      starting = completion
      applied = nil
    }
  }

  /// Lets the app's messages through: the session has begun.
  func accept() {
    // A stop may have come first.
    locked { isAccepting = provider != nil }
  }

  var accepting: Bool { locked { isAccepting } }

  /// Ends the tunnel: fails its start, or cancels it if that is complete.
  func finish(_ error: Error?) {
    let provider = locked { self.provider }
    if let fail = close() {
      fail(error ?? StartError.failed("Disconnected."))
    } else {
      provider?.cancelTunnelWithError(error)
    }
  }

  /// iOS ends the tunnel.
  func stop() {
    close()?(StartError.failed("Disconnected."))
  }

  /// Nothing is in force any more, and nothing will be. Returns what completes
  /// a start that iOS still waits for.
  private func close() -> ((Error?) -> Void)? {
    locked {
      provider = nil
      isAccepting = false
      applied = nil
      defer { starting = nil }
      return starting
    }
  }

  /// The controller's answer to one request, both JSON.
  static func answer(_ request: Data) -> Data? {
    request.withUnsafeBytes { bytes in
      take(mastervpn_answer(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count))
    }
  }

  /// What the app left for a start by iOS. Contacts nothing.
  static func storedRequest() throws -> Data {
    let stored = mastervpn_stored_request()
    return try requestToConnect(
      take(stored.request), refused: take(stored.refused), failure: take(stored.failure))
  }

  // MARK: For the controller

  private func establish(_ json: Data) throws {
    let settings = networkSettings(try planTunnel(TunnelSettings(json: json)))
    guard let provider = locked({ self.provider }) else {
      throw StartError.failed("The tunnel is ending.")
    }
    try putInForce(
      settings, from: json,
      change: { try apply($0, to: provider) },
      record: { inForce in
        locked {
          // Not after a stop.
          if self.provider === provider { applied = inForce }
        }
      })
  }

  /// Leaves `applied` as it is if iOS refuses, which the controller reports.
  private func release() {
    guard let provider = locked({ applied == nil ? nil : self.provider }) else { return }
    if (try? apply(nil, to: provider)) != nil {
      locked { applied = nil }
    }
  }

  private func started() {
    let complete: ((Error?) -> Void)? = locked {
      defer { starting = nil }
      return starting
    }
    complete?(nil)
  }

  /// `reason` is a `FailureCode`, or empty. On the queue of the requests, so
  /// that the app has got the answers given so far; the caller must not wait
  /// for it.
  private func end(_ reason: String) {
    guard let ending = locked({ self.provider }) else { return }
    requests.async {
      // Not the next session's.
      guard self.locked({ self.provider === ending }) else { return }
      self.finish(reason.isEmpty ? nil : StartError.sessionFailed(reason))
    }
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
    started: { context in ControllerHost.of(context).started() },
    end: { context, reason, length in
      let code = String(decoding: UnsafeBufferPointer(start: reason, count: length), as: UTF8.self)
      ControllerHost.of(context).end(code)
    }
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
