import Foundation

/// The request for a start by iOS, by what `mastervpn_stored_request` gave:
/// one of the three, or none after a fault in Rust.
func requestToConnect(_ request: Data?, refused: Data?, failure: Data?) throws -> Data {
  if let request = request { return request }
  if let code = refused {
    throw StartError.sessionFailed(String(decoding: code, as: UTF8.self))
  }
  throw StartError.failed(
    failure.map { String(decoding: $0, as: UTF8.self) } ?? "The stored request was not read.")
}
