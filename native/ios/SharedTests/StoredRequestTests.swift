import XCTest

@testable import MasterVPNShared

final class StoredRequestTests: XCTestCase {
  func testARequestIsTakenAsItIs() throws {
    let request = Data("{}".utf8)
    XCTAssertEqual(try requestToConnect(request, refused: nil, failure: nil), request)
  }

  func testARefusedSignInFailsTheStartWithItsCode() {
    let code = Data("authenticationRejected".utf8)
    XCTAssertThrowsError(try requestToConnect(nil, refused: code, failure: nil)) { error in
      let error = error as NSError
      XCTAssertEqual(error.domain, StartError.domain)
      XCTAssertEqual(error.userInfo[StartError.codeKey] as? String, "authenticationRejected")
    }
  }

  func testNothingToConnectWithFailsTheStart() {
    let words = Data("The keychain failed.".utf8)
    XCTAssertThrowsError(try requestToConnect(nil, refused: nil, failure: words)) { error in
      XCTAssertEqual(error.localizedDescription, "The keychain failed.")
      XCTAssertNil((error as NSError).userInfo[StartError.codeKey])
    }
    XCTAssertThrowsError(try requestToConnect(nil, refused: nil, failure: nil))
  }
}
