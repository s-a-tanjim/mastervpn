import Foundation
import Tauri
import UIKit

/// What needs the app. Only Rust calls it (`crates/mobile-plugin/src`).
/// UNVERIFIED on a device.
final class VpnPlugin: Plugin {
  private struct Allowed: Encodable { let allowed: Bool }
  /// iOS has no setting to tell of.
  private struct NoAlwaysOn: Encodable {}
  private struct Exchange: Decodable {
    let request: String
    let status: String?
    let stops: Bool
  }
  private struct Address: Decodable { let url: String }
  private struct OnDemand: Codable { let enabled: Bool }

  private let tunnel = TunnelSession()
  private let windowCover = WindowCover()

  /// iOS asks the user when the app first saves a VPN configuration.
  @objc public func askToConnect(_ invoke: Invoke) {
    tunnel.configure { invoke.resolve(Allowed(allowed: $0)) }
  }

  @objc public func exchange(_ invoke: Invoke) throws {
    let exchange = try invoke.parseArgs(Exchange.self)
    let request = Data(exchange.request.utf8)
    let answered: (Result<TunnelSession.Answer, Error>) -> Void = { result in
      switch result {
      case .success(let answer): invoke.resolve(answer)
      case .failure(let error): invoke.reject(error.localizedDescription)
      }
    }
    if let status = exchange.status {
      tunnel.start(with: request, status: Data(status.utf8), answered)
    } else {
      tunnel.send(request, stops: exchange.stops, answered)
    }
  }

  @objc public func isOnDemand(_ invoke: Invoke) {
    tunnel.isOnDemand { invoke.resolve(OnDemand(enabled: $0)) }
  }

  @objc public func setOnDemand(_ invoke: Invoke) throws {
    let enabled = try invoke.parseArgs(OnDemand.self).enabled
    tunnel.setOnDemand(enabled) { changed in
      if changed { invoke.resolve() } else { invoke.reject("iOS did not save it.") }
    }
  }

  /// iOS has no way to its list of VPNs, only to this app's own page.
  @objc public func openVpnSettings(_ invoke: Invoke) {
    open(UIApplication.openSettingsURLString, invoke)
  }

  @objc public func alwaysOn(_ invoke: Invoke) {
    invoke.resolve(NoAlwaysOn())
  }

  @objc public func discardPhotos(_ invoke: Invoke) {
    do {
      try deleteUploads(in: FileManager.default.temporaryDirectory)
      invoke.resolve()
    } catch {
      invoke.reject(error.localizedDescription)
    }
  }

  @objc public func openUrl(_ invoke: Invoke) throws {
    let address = try invoke.parseArgs(Address.self).url
    guard address.hasPrefix("https://") else {
      invoke.reject("Only https addresses are opened.")
      return
    }
    open(address, invoke)
  }

  private func open(_ address: String, _ invoke: Invoke) {
    guard let url = URL(string: address) else {
      invoke.reject("This is no address.")
      return
    }
    DispatchQueue.main.async {
      UIApplication.shared.open(url, options: [:]) { opened in
        if opened { invoke.resolve() } else { invoke.reject("iOS did not open it.") }
      }
    }
  }
}

@_cdecl("init_plugin_mastervpn")
func initPlugin() -> Plugin {
  VpnPlugin()
}
