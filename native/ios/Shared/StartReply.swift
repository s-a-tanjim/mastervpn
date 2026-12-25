import Foundation

/// Whether the controller accepted the command that started the extension, by
/// its `Response` (`crates/ipc/src/lib.rs`).
enum StartReply: Equatable {
  case accepted
  /// Holds an `ErrorCode`.
  case refused(String)

  private struct Message: Decodable {
    struct Result: Decodable {
      struct Reply: Decodable {
        /// Of a status; other replies have no connection.
        struct Body: Decodable { let connection: Connection? }
        struct Connection: Decodable { let session: Session? }
        struct Session: Decodable { let id: String }

        let type: String
        let data: Body?

        var hasSession: Bool { type == "status" && data?.connection?.session != nil }
      }

      let accepted: Reply?
      let refused: String?

      enum CodingKeys: String, CodingKey {
        case accepted = "Ok"
        case refused = "Err"
      }
    }

    let result: Result
  }

  /// `nil` for anything else: an accepted Connect is answered with a status
  /// that has a session. One without answers a Status, or a Disconnect of
  /// nothing.
  init?(json: Data) {
    guard let result = try? JSONDecoder().decode(Message.self, from: json).result else {
      return nil
    }
    if let code = result.refused {
      self = .refused(code)
    } else if result.accepted?.hasSession == true {
      self = .accepted
    } else {
      return nil
    }
  }
}

/// The error a refused start or a failed session ends with. The app reads the
/// code from it (`TunnelSession.swift`).
enum StartError {
  static let domain = "app.mastervpn.mobile.tunnel"
  static let codeKey = "errorCode"

  /// `code` is an `ErrorCode`.
  static func refused(_ code: String) -> NSError {
    coded(code, "MasterVPN refused to connect (\(code)).")
  }

  /// `code` is a `FailureCode`.
  static func sessionFailed(_ code: String) -> NSError {
    coded(code, "The VPN session failed (\(code)).")
  }

  private static func coded(_ code: String, _ message: String) -> NSError {
    NSError(
      domain: domain, code: 1,
      userInfo: [NSLocalizedDescriptionKey: message, codeKey: code])
  }

  static func failed(_ message: String) -> NSError {
    NSError(domain: domain, code: 2, userInfo: [NSLocalizedDescriptionKey: message])
  }
}
