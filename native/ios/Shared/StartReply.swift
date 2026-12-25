import Foundation

/// Whether the controller accepted the command that started the extension, by
/// its `Response` (`crates/ipc/src/lib.rs`).
enum StartReply: Equatable {
  case accepted
  /// Holds an `ErrorCode`.
  case refused(String)

  private struct Message: Decodable {
    struct Result: Decodable {
      struct Reply: Decodable { let type: String }

      let accepted: Reply?
      let refused: String?

      enum CodingKeys: String, CodingKey {
        case accepted = "Ok"
        case refused = "Err"
      }
    }

    let result: Result
  }

  /// `nil` for anything else, such as an answer to another command: only a
  /// Connect is answered with the status here.
  init?(json: Data) {
    guard let result = try? JSONDecoder().decode(Message.self, from: json).result else {
      return nil
    }
    if let code = result.refused {
      self = .refused(code)
    } else if result.accepted?.type == "status" {
      self = .accepted
    } else {
      return nil
    }
  }
}

/// The error a refused start ends with. The app reads the code from it.
enum StartError {
  static let domain = "app.mastervpn.mobile.tunnel"
  static let codeKey = "errorCode"

  static func refused(_ code: String) -> NSError {
    NSError(
      domain: domain, code: 1,
      userInfo: [
        NSLocalizedDescriptionKey: "MasterVPN refused to connect (\(code)).",
        codeKey: code,
      ])
  }

  static func failed(_ message: String) -> NSError {
    NSError(domain: domain, code: 2, userInfo: [NSLocalizedDescriptionKey: message])
  }
}
