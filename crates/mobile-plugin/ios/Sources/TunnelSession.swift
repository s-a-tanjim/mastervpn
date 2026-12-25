import Foundation
import NetworkExtension

/// The app's one VPN configuration and the tunnel extension behind it.
/// UNVERIFIED on a device.
final class TunnelSession {
  /// `Answer` of `crates/mobile-plugin/src/ios.rs`. Neither: nothing runs.
  struct Answer: Encodable {
    var reply: String?
    /// The code of the error that the last extension ended with.
    var ended: String?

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
  private static let errorDomain = "app.mastervpn.mobile.tunnel"
  private static let errorCodeKey = "errorCode"

  /// Until the extension's first answer. That can come at once, but if iOS
  /// carries no message before the start is complete, only after the lookup of
  /// the server (10 seconds) and iOS's own work on the settings (another 10, and
  /// as many to take them back). Less than `deadline` of
  /// `crates/ipc/src/client.rs` gives a Connect.
  private static let startSeconds: TimeInterval = 40
  /// For an answer to one message. Less than the same gives a Disconnect.
  private static let answerSeconds: TimeInterval = 3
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
  /// Whether iOS connects by itself stays as it is, unless `onDemand` is given.
  func configure(onDemand: Bool? = nil, _ completion: @escaping (Bool) -> Void) {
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
      if let onDemand = onDemand {
        // On any network.
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        manager.isOnDemandEnabled = onDemand
      }
      self.save(manager) { completion($0?.isEnabled == true) }
    }
  }

  /// `false` too without a configuration.
  func isOnDemand(_ completion: @escaping (Bool) -> Void) {
    load { completion($0?.isEnabled == true && $0?.isOnDemandEnabled == true) }
  }

  /// Turning it off neither makes a configuration nor takes the VPN from
  /// another app.
  func setOnDemand(_ enabled: Bool, _ completion: @escaping (Bool) -> Void) {
    if enabled {
      configure(onDemand: true, completion)
      return
    }
    load { manager in
      guard let manager = manager, manager.isOnDemandEnabled else {
        completion(true)
        return
      }
      manager.isOnDemandEnabled = false
      self.save(manager) { completion($0?.isOnDemandEnabled == false) }
    }
  }

  /// `nil` if iOS or the user refused.
  private func save(
    _ manager: NETunnelProviderManager,
    _ completion: @escaping (NETunnelProviderManager?) -> Void
  ) {
    manager.saveToPreferences { error in
      self.queue.async {
        self.manager = nil
        if error != nil {
          completion(nil)
          return
        }
        // iOS starts only a configuration that was read after it was saved.
        self.load(completion)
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

  /// Sends a request to the controller, if one runs. With `stops`, iOS stops a
  /// tunnel that does not answer.
  func send(_ request: Data, stops: Bool, _ completion: @escaping Completion) {
    session { session in
      guard let session = session else {
        completion(.success(.notRunning))
        return
      }
      guard Self.isActive(session.status) else {
        self.end(of: session) { completion(.success(Answer(ended: Self.code(of: $0)))) }
        return
      }
      self.message(request, to: session, within: Self.answerSeconds) { reply in
        if let reply = reply {
          completion(.success(Answer(reply: reply)))
        } else if stops {
          session.stopVPNTunnel()
          completion(.success(.notRunning))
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
      again(session, start) { self.start(session, start) }
      return
    }
    if Self.isActive(session.status) {
      let left = start.deadline.timeIntervalSinceNow
      message(start.request, to: session, within: left) { reply in
        if let reply = reply {
          start.completion(.success(Answer(reply: reply)))
        } else {
          // Its session is over, and so is the extension soon.
          self.again(session, start) { self.start(session, start) }
        }
      }
      return
    }
    do {
      // The only way in for a request before the extension runs. Whether iOS
      // stores or logs the options is UNVERIFIED.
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
      failure(of: session, start.completion)
      return
    }
    message(start.status, to: session, within: Self.answerSeconds) { reply in
      if let reply = reply {
        start.completion(.success(Answer(reply: reply)))
      } else {
        self.again(session, start) { self.awaitAnswer(session, start, since: since) }
      }
    }
  }

  /// Why the extension ended before it answered.
  private func failure(
    of session: NETunnelProviderSession, _ completion: @escaping Completion
  ) {
    end(of: session) { error in
      if let code = Self.code(of: error) {
        completion(.success(Answer(ended: code)))
      } else {
        completion(.failure(error ?? Failure("The tunnel extension did not start.")))
      }
    }
  }

  /// The error the last extension ended with. iOS 15 tells none.
  private func end(
    of session: NETunnelProviderSession, _ completion: @escaping (Error?) -> Void
  ) {
    guard #available(iOS 16.0, *) else {
      completion(nil)
      return
    }
    session.fetchLastDisconnectError { completion($0) }
  }

  private static func code(of error: Error?) -> String? {
    guard let error = error as NSError?, error.domain == errorDomain else { return nil }
    return error.userInfo[errorCodeKey] as? String
  }

  private func again(
    _ session: NETunnelProviderSession, _ start: Start, _ work: @escaping () -> Void
  ) {
    if Date() > start.deadline {
      // Reported as failed, so it must not come up later.
      session.stopVPNTunnel()
      start.completion(.failure(Failure("The tunnel extension did not answer in time.")))
    } else {
      queue.asyncAfter(deadline: .now() + Self.poll, execute: work)
    }
  }

  /// Calls `completion` once: with `nil` also when the extension cannot be
  /// reached, or does not answer in time.
  private func message(
    _ request: Data, to session: NETunnelProviderSession, within seconds: TimeInterval,
    _ completion: @escaping (String?) -> Void
  ) {
    // Only used on the queue.
    var waiting = true
    let answer: (String?) -> Void = { reply in
      if waiting {
        waiting = false
        completion(reply)
      }
    }
    queue.asyncAfter(deadline: .now() + seconds) { answer(nil) }
    do {
      try session.sendProviderMessage(request) { reply in
        self.queue.async { answer(reply.map { String(decoding: $0, as: UTF8.self) }) }
      }
    } catch {
      queue.async { answer(nil) }
    }
  }

  private static func isActive(_ status: NEVPNStatus) -> Bool {
    switch status {
    case .connected, .connecting, .reasserting: return true
    default: return false
    }
  }
}
