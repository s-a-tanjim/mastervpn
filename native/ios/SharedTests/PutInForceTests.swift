import XCTest

@testable import MasterVPNShared

final class PutInForceTests: XCTestCase {
  private struct Refusal: Error {}

  private let earlier = Data("earlier".utf8)
  private let wanted = Data("wanted".utf8)

  /// What is recorded as in force where iOS refuses the changes in `refused`,
  /// and whether the call failed.
  private func outcome(refused: [String?]) -> (recorded: Data?, failed: Bool) {
    var recorded: Data? = earlier
    do {
      try putInForce(
        "settings", from: wanted,
        change: { if refused.contains($0) { throw Refusal() } },
        record: { recorded = $0 })
      return (recorded, false)
    } catch {
      return (recorded, true)
    }
  }

  func testSettingsThatIosAppliedAreInForce() {
    let result = outcome(refused: [])
    XCTAssertEqual(result.recorded, wanted)
    XCTAssertFalse(result.failed)
  }

  func testAFailureLeavesNothingInForceNotEvenEarlierSettings() {
    let result = outcome(refused: ["settings"])
    XCTAssertNil(result.recorded)
    XCTAssertTrue(result.failed)
  }

  func testSettingsThatIosDoesNotTakeBackMayBeInForce() {
    let result = outcome(refused: ["settings", nil])
    XCTAssertEqual(result.recorded, wanted)
    XCTAssertTrue(result.failed)
  }
}
