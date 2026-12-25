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
    ]
    for text in others { XCTAssertNil(StartReply(json: Data(text.utf8)), text) }
  }

  func testARefusalCarriesItsCode() {
    let error = StartError.refused("busy")
    XCTAssertEqual(error.domain, StartError.domain)
    XCTAssertEqual(error.userInfo[StartError.codeKey] as? String, "busy")
  }
}
