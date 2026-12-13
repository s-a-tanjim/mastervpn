// UNVERIFIED: written on Linux; never compiled or run. See docs/macos.md.
// Pins the wire shapes against examples taken from crates/ipc and
// docs/linux-controller.md, so Swift and Rust cannot drift silently.

import Foundation
import XCTest

@testable import MasterVPNShared

final class ControlMessagesTests: XCTestCase {
    func decode(_ json: String) throws -> ControlRequest {
        try JSONDecoder().decode(ControlRequest.self, from: Data(json.utf8))
    }

    func testStatusMatchesTheRustShape() throws {
        let request = try decode(#"{"protocolVersion":16,"requestId":42,"command":{"type":"status"}}"#)
        XCTAssertEqual(request.command, .status)
        XCTAssertEqual(request.requestId, 42)
    }

    func testUnknownFieldsAndCommandsAreRefused() {
        XCTAssertThrowsError(try decode(#"{"protocolVersion":16,"requestId":1,"command":{"type":"status","uid":0}}"#))
        XCTAssertThrowsError(try decode(#"{"protocolVersion":16,"requestId":1,"command":{"type":"shell"}}"#))
        XCTAssertThrowsError(try decode(#"{"protocolVersion":16,"requestId":1,"extra":1,"command":{"type":"status"}}"#))
    }

    func testConnectDefaultsAndDomainRules() throws {
        let plain = try decode(#"{"protocolVersion":16,"requestId":2,"command":{"type":"connect","profileId":"5be67ac8-94ea-4adf-ade0-86165d7a0c2e","profileRevision":3,"source":"x"}}"#)
        guard case .connect(let input) = plain.command else { return XCTFail("wrong command") }
        XCTAssertFalse(input.allowBootstrapDns)
        XCTAssertFalse(input.allowLan)
        XCTAssertNil(input.destinations)
        XCTAssertFalse(input.hasDomainRules)
        let ruled = try decode(#"{"protocolVersion":16,"requestId":2,"command":{"type":"connect","profileId":"5be67ac8-94ea-4adf-ade0-86165d7a0c2e","profileRevision":3,"source":"x","domains":{"tunnel":["example.com"],"direct":[],"fixed":[]}}}"#)
        guard case .connect(let ruledInput) = ruled.command else { return XCTFail("wrong command") }
        XCTAssertTrue(ruledInput.hasDomainRules)
    }

    func testOtherEnginesAreUnsupportedNotMalformed() throws {
        let request = try decode(#"{"protocolVersion":16,"requestId":3,"command":{"type":"authentication","sessionId":"s"}}"#)
        XCTAssertEqual(request.command, .unsupported(type: "authentication"))
    }

    func testResultUsesSerdeExternalTagging() throws {
        let error = try JSONSerialization.jsonObject(
            with: ControlResponse(requestId: 9, result: .failure(.permissionDenied)).encoded()
        ) as? [String: Any]
        XCTAssertEqual((error?["result"] as? [String: Any])?["Err"] as? String, "permissionDenied")
        let ok = try JSONSerialization.jsonObject(
            with: ControlResponse(
                requestId: 9,
                result: .success(ControllerStatus(
                    version: "0.1.0", tunnelAvailable: true, supportedProtocols: ["WireGuard"],
                    connection: .disconnected))
            ).encoded()
        ) as? [String: Any]
        let tagged = (ok?["result"] as? [String: Any])?["Ok"] as? [String: Any]
        XCTAssertEqual(tagged?["type"] as? String, "status")
    }
}
