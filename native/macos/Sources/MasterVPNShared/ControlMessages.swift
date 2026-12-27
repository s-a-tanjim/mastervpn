// UNVERIFIED: written on Linux; never compiled. See docs/macos.md.
//
// The same JSON envelope as the Linux/Windows controller IPC
// (crates/ipc/src/lib.rs), carried over NetworkExtension instead of a socket:
//
// - Connect travels as the `startVPNTunnel(options:)` payload under
//   `ControlMessages.optionsKey`, because a provider that is not running
//   cannot receive provider messages.
// - Status and Disconnect travel through `sendProviderMessage`.
//
// Field names, the "type" tag, the `{"Ok": ...}` / `{"Err": "..."}` result
// encoding and the error codes must match serde's output byte-for-byte in
// meaning. Unknown fields are refused, as with `deny_unknown_fields`.
// When mastervpn-core gains a C ABI these types should be generated or
// replaced; until then `MasterVPNSharedTests` pins example payloads.

import Foundation

public enum ControlMessages {
    /// The version these messages were written for. `mastervpn_ipc::PROTOCOL_VERSION`
    /// is 36: the messages here must be brought up to it before this can equal it.
    public static let protocolVersion: UInt16 = 16
    /// `startVPNTunnel(options:)` key holding an encoded Connect request.
    public static let optionsKey = "app.mastervpn.request"
    /// Matches the Linux network server's limit for JSON-escaped profiles.
    public static let maxMessageBytes = 2 * 1024 * 1024
}

public struct ControlRequest: Equatable {
    public var protocolVersion: UInt16
    public var requestId: UInt64
    public var command: ControlCommand

    public init(requestId: UInt64, command: ControlCommand) {
        self.protocolVersion = ControlMessages.protocolVersion
        self.requestId = requestId
        self.command = command
    }
}

public struct ConnectInput: Equatable {
    public var profileId: String
    public var profileRevision: UInt32
    /// Secret WireGuard profile text. Never log or persist.
    public var source: String
    public var allowBootstrapDns: Bool
    public var destinations: [String]?
    public var allowLan: Bool
    /// Domain rules are not implemented on macOS; a non-null value is refused.
    public var hasDomainRules: Bool
}

public enum ControlCommand: Equatable {
    case status
    case connect(ConnectInput)
    case disconnect(sessionId: String)
    /// A command this controller does not offer (OpenVPN, authentication).
    /// Answered with `networkingUnavailable`, as a Linux controller without
    /// that engine does.
    case unsupported(type: String)
}

public enum ControlErrorCode: String, Codable, Error {
    case permissionDenied
    case unsupportedVersion
    case networkingUnavailable
    case invalidProfile
    case busy
    case staleSession
    case staleChallenge
    case challengeExpired
    case invalidAuthenticationResponse
    case recoveryRequired
    case rateLimited
}

// MARK: - Strict decoding

struct AnyKey: CodingKey {
    var stringValue: String
    var intValue: Int? { nil }
    init(_ string: String) { stringValue = string }
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { nil }
}

extension KeyedDecodingContainer where K == AnyKey {
    /// Refuse any key outside `allowed`, mirroring serde's `deny_unknown_fields`.
    func requireOnly(_ allowed: Set<String>) throws {
        for key in allKeys where !allowed.contains(key.stringValue) {
            throw DecodingError.dataCorruptedError(
                forKey: key, in: self, debugDescription: "unknown field")
        }
    }
}

extension ControlRequest: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: AnyKey.self)
        try container.requireOnly(["protocolVersion", "requestId", "command"])
        protocolVersion = try container.decode(UInt16.self, forKey: AnyKey("protocolVersion"))
        requestId = try container.decode(UInt64.self, forKey: AnyKey("requestId"))
        command = try container.decode(ControlCommand.self, forKey: AnyKey("command"))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: AnyKey.self)
        try container.encode(protocolVersion, forKey: AnyKey("protocolVersion"))
        try container.encode(requestId, forKey: AnyKey("requestId"))
        try container.encode(command, forKey: AnyKey("command"))
    }
}

extension ControlCommand: Codable {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: AnyKey.self)
        let type = try c.decode(String.self, forKey: AnyKey("type"))
        switch type {
        case "status":
            try c.requireOnly(["type"])
            self = .status
        case "connect":
            try c.requireOnly([
                "type", "profileId", "profileRevision", "source", "allowBootstrapDns",
                "destinations", "allowLan", "domains",
            ])
            let domainsKey = AnyKey("domains")
            let hasDomains = c.contains(domainsKey) && !(try c.decodeNil(forKey: domainsKey))
            self = .connect(
                ConnectInput(
                    profileId: try c.decode(String.self, forKey: AnyKey("profileId")),
                    profileRevision: try c.decode(UInt32.self, forKey: AnyKey("profileRevision")),
                    source: try c.decode(String.self, forKey: AnyKey("source")),
                    allowBootstrapDns: try c.decodeIfPresent(
                        Bool.self, forKey: AnyKey("allowBootstrapDns")) ?? false,
                    destinations: try c.decodeIfPresent(
                        [String].self, forKey: AnyKey("destinations")),
                    allowLan: try c.decodeIfPresent(Bool.self, forKey: AnyKey("allowLan")) ?? false,
                    hasDomainRules: hasDomains))
        case "disconnect":
            try c.requireOnly(["type", "sessionId"])
            self = .disconnect(sessionId: try c.decode(String.self, forKey: AnyKey("sessionId")))
        case "connectOpenVpn", "authentication", "answerAuthentication":
            // Shape is not inspected; the secret fields are dropped unread.
            self = .unsupported(type: type)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: AnyKey("type"), in: c, debugDescription: "unknown command")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: AnyKey.self)
        switch self {
        case .status:
            try c.encode("status", forKey: AnyKey("type"))
        case .connect(let input):
            try c.encode("connect", forKey: AnyKey("type"))
            try c.encode(input.profileId, forKey: AnyKey("profileId"))
            try c.encode(input.profileRevision, forKey: AnyKey("profileRevision"))
            try c.encode(input.source, forKey: AnyKey("source"))
            try c.encode(input.allowBootstrapDns, forKey: AnyKey("allowBootstrapDns"))
            try c.encode(input.destinations, forKey: AnyKey("destinations"))
            try c.encode(input.allowLan, forKey: AnyKey("allowLan"))
        case .disconnect(let sessionId):
            try c.encode("disconnect", forKey: AnyKey("type"))
            try c.encode(sessionId, forKey: AnyKey("sessionId"))
        case .unsupported(let type):
            try c.encode(type, forKey: AnyKey("type"))
        }
    }
}

// MARK: - Responses

/// Swift mirror of the top level of `ConnectionSnapshot`
/// (crates/core/src/connection/model.rs). Statistics and history details are
/// left empty until the provider links the shared Rust connection manager.
public struct ConnectionSnapshot: Codable, Equatable {
    public struct SessionIdentity: Codable, Equatable {
        public var id: String
        public var profileId: String
        public var profileRevision: UInt32
    }

    public struct History: Codable, Equatable {
        public var truncated = false
        public var events: [String] = []
    }

    public struct Routing: Codable, Equatable {
        public var mode: String
        public var destinationCount: UInt32
        public var localNetworksExcluded: Bool
    }

    public var session: SessionIdentity?
    /// `ConnectionPhase` in camelCase, e.g. "connected".
    public var phase: String
    /// `ProtectionState` in camelCase, e.g. "enforcing".
    public var protection: String
    public var sequence: String
    public var cleanupRequired: Bool
    public var retryCount: UInt32
    /// `FailureCode` in camelCase.
    public var failure: String?
    public var statistics: String? = nil
    public var history = History()
    public var routing: Routing?

    public static let disconnected = ConnectionSnapshot(
        session: nil, phase: "disconnected", protection: "off", sequence: "0",
        cleanupRequired: false, retryCount: 0, failure: nil, routing: nil)
}

public struct ControllerStatus: Codable, Equatable {
    public var version: String
    public var tunnelAvailable: Bool
    public var supportedProtocols: [String]
    /// macOS readiness checks (extension activation, VPN permission) are future work.
    public var checks: [String] = []
    public var connection: ConnectionSnapshot
}

public struct ControlResponse: Encodable {
    public var protocolVersion: UInt16 = ControlMessages.protocolVersion
    public var requestId: UInt64
    public var result: Result<ControllerStatus, ControlErrorCode>

    public init(requestId: UInt64, result: Result<ControllerStatus, ControlErrorCode>) {
        self.requestId = requestId
        self.result = result
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: AnyKey.self)
        try c.encode(protocolVersion, forKey: AnyKey("protocolVersion"))
        try c.encode(requestId, forKey: AnyKey("requestId"))
        var result = c.nestedContainer(keyedBy: AnyKey.self, forKey: AnyKey("result"))
        switch self.result {
        case .success(let status):
            var ok = result.nestedContainer(keyedBy: AnyKey.self, forKey: AnyKey("Ok"))
            try ok.encode("status", forKey: AnyKey("type"))
            try ok.encode(status, forKey: AnyKey("data"))
        case .failure(let code):
            try result.encode(code, forKey: AnyKey("Err"))
        }
    }

    /// Encode with the same size bound the desktop client applies to replies.
    public func encoded() throws -> Data {
        let data = try JSONEncoder().encode(self)
        guard data.count <= 16 * 1024 else { throw ControlErrorCode.networkingUnavailable }
        return data
    }
}
