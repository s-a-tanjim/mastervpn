import Foundation
import NetworkExtension

/// The app's one VPN configuration and the tunnel extension behind it.
/// UNVERIFIED: never compiled or run.
final class TunnelSession {
  /// `Answer` of `crates/mobile-plugin/src/ios.rs`. Neither: nothing runs.
  struct Answer: Encodable {
    var reply: String?
    var refused: String?

    static let notRunning = Answer()
  }

  typealias Completion = (Result<Answer, Error>) -> Void

  private struct Failure: LocalizedError {
    let errorDescription: String?

    init(_ message: String) { errorDescription = message }
  }

  /// The bundle identifier in `native/ios/extension.yml`.
  private static let extensionIdentifier = "app.mastervpn.mobile.tunnel"
  /// `StartError` of `native/ios/Shared/StartReply.swift`.
  private static let refusalDomain = "app.mastervpn.mobile.tunnel"
  private static let refusalCodeKey = "errorCode"

  /// Less than `deadline` of `crates/ipc/src/client.rs` gives a Connect.
  private static let startSeconds: TimeInterval = 15
  /// How long iOS may still call a tunnel disconnected that it was told to
  /// start.
  private static let settleSeconds: TimeInterval = 2
  private static let poll = DispatchTimeInterval.milliseconds(200)

  /// Everything below runs on it.
  private let queue = DispatchQueue(label: "app.mastervpn.mobile.session")
  private var manager: NETunnelProviderManager?

  /// One start of the extension.
  private struct Start {
    let request: Data
    let status: Data
    let deadline: Date
    let completion: Completion
  }

  // MARK: The configuration

  /// Creates or renews the configuration and says whether the user lets it be
  /// used. It holds no secret and nothing of a profile: iOS stores it outside
  /// the app and shows it in Settings.
  func configure(_ completion: @escaping (Bool) -> Void) {
    load { manager in
      let manager = manager ?? NETunnelProviderManager()
      let tunnel = NETunnelProviderProtocol()
      tunnel.providerBundleIdentifier = Self.extensionIdentifier
      // iOS wants one and shows it; the profile's server stays private.
      tunnel.serverAddress = "MasterVPN"
      // The session's routes win over an app that picks its own interface. The
      // controller already left out the local networks it does not want.
      tunnel.enforceRoutes = true
      tunnel.excludeLocalNetworks = false
      manager.protocolConfiguration = tunnel
      manager.localizedDescription = "MasterVPN"
      // Another VPN app may have turned it off by turning on its own.
      manager.isEnabled = true
      manager.saveToPreferences { error in
        self.queue.async {
          self.manager = nil
          if error != nil {
            completion(false)
            return
          }
          // iOS starts only a configuration that was read after it was saved.
          self.load { completion($0?.isEnabled == true) }
        }
      }
    }
  }

  private func load(_ completion: @escaping (NETunnelProviderManager?) -> Void) {
    NETunnelProviderManager.loadAllFromPreferences { managers, _ in
      self.queue.async {
        self.manager = managers?.first {
          let tunnel = $0.protocolConfiguration as? NETunnelProviderProtocol
          return tunnel?.providerBundleIdentifier == Self.extensionIdentifier
        }
        completion(self.manager)
      }
    }
  }

  /// `nil` without a configuration, which the user can also remove in Settings.
  private func session(_ completion: @escaping (NETunnelProviderSession?) -> Void) {
    queue.async {
      if let session = self.manager?.connection as? NETunnelProviderSession,
        session.status != .invalid
      {
        completion(session)
        return
      }
      self.load { completion($0?.connection as? NETunnelProviderSession) }
    }
  }

  // MARK: Requests

  /// Sends a request to the controller, if one runs.
  func send(_ request: Data, _ completion: @escaping Completion) {
    session { session in
      guard let session = session, Self.isActive(session.status) else {
        completion(.success(.notRunning))
        return
      }
      self.message(request, to: session) { reply in
        if let reply = reply {
          completion(.success(Answer(reply: reply)))
        } else if session.status == .connected || session.status == .reasserting {
          completion(.failure(Failure("The tunnel extension did not answer.")))
        } else {
          // It is starting or ending.
          completion(.success(.notRunning))
        }
      }
    }
  }

  /// Starts the extension with a Connect request, and answers with its reply to
  /// `status` as soon as there is one. An extension that runs gets the request
  /// as a message.
  func start(with request: Data, status: Data, _ completion: @escaping Completion) {
    session { session in
      guard let session = session else {
        completion(.failure(Failure("iOS has no VPN configuration of this app.")))
        return
      }
      self.start(
        session,
        Start(
          request: request, status: status, deadline: Date() + Self.startSeconds,
          completion: completion))
    }
  }

  private func start(_ session: NETunnelProviderSession, _ start: Start) {
    if session.status == .disconnecting {
      again(start) { self.start(session, start) }
      return
    }
    if Self.isActive(session.status) {
      message(start.request, to: session) { reply in
        if let reply = reply {
          start.completion(.success(Answer(reply: reply)))
        } else {
          // Its session is over, and so is the extension soon.
          self.again(start) { self.start(session, start) }
        }
      }
      return
    }
    do {
      // The only way in for a request before the extension runs. iOS hands the
      // options over and does not store them.
      try session.startVPNTunnel(options: ["request": start.request as NSData])
    } catch {
      start.completion(.failure(error))
      return
    }
    awaitAnswer(session, start, since: Date())
  }

  private func awaitAnswer(_ session: NETunnelProviderSession, _ start: Start, since: Date) {
    let settled = Date().timeIntervalSince(since) > Self.settleSeconds
    if settled && !Self.isActive(session.status) {
      refusal(of: session, start.completion)
      return
    }
    message(start.status, to: session) { reply in
      if let reply = reply {
        start.completion(.success(Answer(reply: reply)))
      } else {
        self.again(start) { self.awaitAnswer(session, start, since: since) }
      }
    }
  }

  /// Why the extension ended before it answered.
  private func refusal(
    of session: NETunnelProviderSession, _ completion: @escaping Completion
  ) {
    let unknown = Failure("The tunnel extension did not start.")
    guard #available(iOS 16.0, *) else {
      completion(.failure(unknown))
      return
    }
    session.fetchLastDisconnectError { error in
      let error = error as NSError?
      if let error = error, error.domain == Self.refusalDomain,
        let code = error.userInfo[Self.refusalCodeKey] as? String
      {
        completion(.success(Answer(refused: code)))
      } else {
        completion(.failure(error ?? unknown))
      }
    }
  }

  private func again(_ start: Start, _ work: @escaping () -> Void) {
    if Date() > start.deadline {
      start.completion(.failure(Failure("The tunnel extension did not answer in time.")))
    } else {
      queue.asyncAfter(deadline: .now() + Self.poll, execute: work)
    }
  }

  /// `nil` also when the extension cannot be reached.
  private func message(
    _ request: Data, to session: NETunnelProviderSession,
    _ completion: @escaping (String?) -> Void
  ) {
    do {
      try session.sendProviderMessage(request) { reply in
        self.queue.async { completion(reply.map { String(decoding: $0, as: UTF8.self) }) }
      }
    } catch {
      queue.async { completion(nil) }
    }
  }

  private static func isActive(_ status: NEVPNStatus) -> Bool {
    switch status {
    case .connected, .connecting, .reasserting: return true
    default: return false
    }
  }
}
