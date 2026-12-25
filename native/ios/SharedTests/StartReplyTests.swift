import XCTest

@testable import MasterVPNShared

final class StartReplyTests: XCTestCase {
  /// A Rust test reads the same files.
  func testReadsTheRepliesThatRustWrites() throws {
    XCTAssertEqual(StartReply(json: try fixture("start-accepted.json")), .accepted)
    XCTAssertEqual(
      StartReply(json: try fixture("start-refused.json")), .refused("networkingUnavailable"))
  }

  func testAnythingElseIsNoReplyToAConnect() {
    let others = [
      "", "{}", #"{"result":{}}"#, #"{"result":{"Ok":{"type":"logs","data":{}}}}"#,
      // A Status, or a Disconnect of nothing.
      #"{"result":{"Ok":{"type":"status","data":{"connection":{"session":null}}}}}"#,
      #"{"result":{"Ok":{"type":"status","data":{"connection":{}}}}}"#,
      #"{"result":{"Ok":{"type":"status"}}}"#,
      #"{"result":{"Ok":{"type":"logs","data":{"connection":{"session":{"id":"1"}}}}}}"#,
    ]
    for text in others { XCTAssertNil(StartReply(json: Data(text.utf8)), text) }
  }

  func testARefusalAndAFailureCarryTheirCode() {
    for error in [StartError.refused("busy"), StartError.sessionFailed("busy")] {
      XCTAssertEqual(error.domain, StartError.domain)
      XCTAssertEqual(error.userInfo[StartError.codeKey] as? String, "busy")
    }
    XCTAssertNil(StartError.failed("busy").userInfo[StartError.codeKey])
  }
}
