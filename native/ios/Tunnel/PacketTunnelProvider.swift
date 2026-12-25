import Foundation
import NetworkExtension

/// The tunnel extension, whose process the controller runs in. UNVERIFIED on a
/// device.
///
/// Only the app that contains the extension can send it messages or start it
/// with a request; iOS sees to that.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  /// How long a stop waits for the controller. iOS ends the process soon after
  /// asking, and takes the settings with it either way.
  private static let stopMilliseconds: UInt32 = 3_000

  private let host = ControllerHost.shared

  /// Completes when the session's settings are in force for the first time, or
  /// when it is over before that (`ControllerHost`). Until then iOS shows
  /// "connecting", and the app's messages are answered.
  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    let asked = options?["request"] as? NSData
    host.requests.async {
      var request: Data
      do {
        // The profiles are in the app's keychain. A start by iOS, on demand or
        // from its settings, has what the app left for it.
        request = try asked.map { $0 as Data } ?? ControllerHost.storedRequest()
      } catch {
        NSLog("MasterVPN did not connect: %@", error.localizedDescription)
        completionHandler(error)
        return
      }
      // It can hold a profile. What iOS keeps of a start's options stays.
      defer { request.resetBytes(in: 0..<request.count) }
      do {
        try self.host.begin(self, onDemand: asked == nil, completionHandler)
      } catch {
        completionHandler(error)
        return
      }
      switch ControllerHost.answer(request).flatMap(StartReply.init(json:)) {
      case .some(.accepted): self.host.accept()
      case .some(.refused(let code)): self.host.finish(StartError.refused(code))
      case .none:
        self.host.finish(StartError.failed("The controller did not understand the request."))
      }
    }
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    host.requests.async {
      // Without a session the app is told that nothing runs.
      let reply = self.host.accepting ? ControllerHost.answer(messageData) : nil
      completionHandler?(reply)
    }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    // Before the queue: it fails an attempt that a request may wait for.
    host.stop()
    host.requests.async {
      _ = mastervpn_disconnect(Self.stopMilliseconds)
      // Also a start that still waited for the queue.
      self.host.stop()
      completionHandler()
    }
  }

  override func sleep(completionHandler: @escaping () -> Void) {
    completionHandler()
  }

  override func wake() {
    // The network may have been replaced without a word of it.
    mastervpn_network_changed()
  }
}
