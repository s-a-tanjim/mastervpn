import Foundation
import NetworkExtension

/// The tunnel extension, whose process the controller runs in. UNVERIFIED:
/// never compiled or run.
///
/// Only the app that contains the extension can send it messages or start it
/// with a request; iOS sees to that.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  /// How long a stop waits for the controller. iOS ends the process soon after
  /// asking, and takes the settings with it either way.
  private static let stopMilliseconds: UInt32 = 3_000

  /// Off the provider's own queue, on which iOS reports that settings are in
  /// force. One request at a time and in order, the first one being Connect.
  private let requests = DispatchQueue(label: "app.mastervpn.mobile.tunnel.requests")

  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    // The profiles are in the app's keychain, so a start by the system's
    // settings has nothing to connect to.
    guard let request = options?["request"] as? NSData else {
      completionHandler(StartError.failed("Open MasterVPN and connect a profile there."))
      return
    }
    requests.async {
      do {
        try ControllerHost.shared.begin(self)
        guard let reply = ControllerHost.answer(request as Data).flatMap(StartReply.init(json:))
        else { throw StartError.failed("The controller did not understand the request.") }
        if case .refused(let code) = reply { throw StartError.refused(code) }
        ControllerHost.shared.accept()
        completionHandler(nil)
      } catch {
        ControllerHost.shared.finish()
        completionHandler(error)
      }
    }
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    requests.async {
      // Without a session the app is told that nothing runs.
      let reply = ControllerHost.shared.accepting ? ControllerHost.answer(messageData) : nil
      completionHandler?(reply)
    }
  }

  override func stopTunnel(
    with reason: NEProviderStopReason, completionHandler: @escaping () -> Void
  ) {
    // Before the queue: it fails an attempt that a request may wait for.
    ControllerHost.shared.finish()
    requests.async {
      _ = mastervpn_disconnect(Self.stopMilliseconds)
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
