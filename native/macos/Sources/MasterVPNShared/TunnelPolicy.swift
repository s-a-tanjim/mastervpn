// UNVERIFIED: written on Linux; never compiled. See docs/macos.md.
//
// Which NetworkExtension settings a requested routing/protection combination
// maps to, and which combinations are refused.
//
// PLAN.md section 7, "Protection semantics": on macOS, full-tunnel
// `includeAllNetworks` enforcement and excluded routes are not freely
// composable, and Apple's documented system exceptions matter. Each
// combination must be qualified on real Macs. If strict protection plus a
// requested split policy cannot be enforced, the combination is refused with
// an explanation; it is never silently downgraded to ordinary routing.
//
// `qualified` is deliberately tiny. Nothing in it has been qualified yet
// either; it lists only the combination with a plausible enforcement
// mechanism, so the extension can be exercised. Widen it only with recorded
// packet-capture evidence (PLAN.md section 13).

import Foundation

public enum RoutingRequest: Equatable {
    /// Every IPv4/IPv6 destination through the tunnel.
    case full
    /// Only these destinations use the tunnel.
    case include([String])
    /// The tunnel except these destinations.
    case exclude([String])
}

public enum ProtectionRequest: Equatable {
    /// Ordinary routing; disconnection restores normal access.
    case off
    /// Block outside the tunnel while connecting/connected/reconnecting.
    case whileActive
}

/// Settings for `NETunnelProviderProtocol` (manager level, saved in
/// preferences by the app) and the provider's network settings.
public struct TunnelPlan: Equatable {
    /// `NETunnelProviderProtocol.includeAllNetworks`.
    public var includeAllNetworks: Bool
    /// `NETunnelProviderProtocol.excludeLocalNetworks` (only meaningful with
    /// `includeAllNetworks`).
    public var excludeLocalNetworks: Bool
    /// `NETunnelProviderProtocol.enforceRoutes`.
    public var enforceRoutes: Bool
    /// Routes for `NEIPv4Settings/NEIPv6Settings.includedRoutes`. Empty with
    /// `includeAllNetworks`, where the system routes everything.
    public var includedRoutes: [String]
    /// Routes for `excludedRoutes`.
    public var excludedRoutes: [String]
}

public struct PolicyRefusal: Error, Equatable {
    public var reason: String
    /// Combinations the user can choose instead.
    public var alternatives: [String]
}

public enum TunnelPolicy {
    /// (routing kind, protection) pairs allowed to reach the provider.
    public static let qualified: Set<String> = ["full/whileActive"]

    static func kind(_ routing: RoutingRequest) -> String {
        switch routing {
        case .full: return "full"
        case .include: return "include"
        case .exclude: return "exclude"
        }
    }

    static func key(_ routing: RoutingRequest, _ protection: ProtectionRequest) -> String {
        "\(kind(routing))/\(protection == .off ? "off" : "whileActive")"
    }

    public static func plan(
        routing: RoutingRequest,
        protection: ProtectionRequest,
        allowLan: Bool
    ) -> Result<TunnelPlan, PolicyRefusal> {
        let alternatives = ["Full tunnel with protection while connected"]
        guard qualified.contains(key(routing, protection)) else {
            switch (routing, protection) {
            case (.include, .whileActive):
                // includeAllNetworks captures every destination, so it cannot
                // also leave unselected destinations direct; without it,
                // nothing blocks protected destinations when the tunnel drops.
                return .failure(PolicyRefusal(
                    reason: "Selected-destination routing with protection is not supported on macOS yet: the system cannot keep only the selected destinations blocked when the tunnel fails.",
                    alternatives: alternatives))
            case (.exclude, .whileActive):
                return .failure(PolicyRefusal(
                    reason: "Excluding destinations while protection is on depends on how macOS combines excluded routes with full-tunnel enforcement. This combination has not been qualified.",
                    alternatives: alternatives))
            case (_, .off):
                return .failure(PolicyRefusal(
                    reason: "Connections without protection are not offered on macOS yet.",
                    alternatives: alternatives))
            default:
                return .failure(PolicyRefusal(
                    reason: "This routing and protection combination has not been qualified on macOS.",
                    alternatives: alternatives))
            }
        }
        switch routing {
        case .full:
            return .success(TunnelPlan(
                includeAllNetworks: protection == .whileActive,
                excludeLocalNetworks: allowLan,
                enforceRoutes: false,
                includedRoutes: protection == .whileActive ? [] : ["0.0.0.0/0", "::/0"],
                excludedRoutes: []))
        case .include(let destinations):
            return .success(TunnelPlan(
                includeAllNetworks: false, excludeLocalNetworks: false, enforceRoutes: true,
                includedRoutes: destinations, excludedRoutes: []))
        case .exclude(let destinations):
            return .success(TunnelPlan(
                includeAllNetworks: protection == .whileActive,
                excludeLocalNetworks: allowLan, enforceRoutes: false,
                includedRoutes: ["0.0.0.0/0", "::/0"], excludedRoutes: destinations))
        }
    }
}

extension TunnelPolicy {
    /// The routing intent of a Connect request. The app (to save the plan)
    /// and the provider (to check the saved plan) must compute it identically.
    public static func routing(for input: ConnectInput) throws -> RoutingRequest {
        let profile = try WireGuardProfile.parse(input.source)
        switch input.destinations {
        case .none where profile.coversFullTunnel: return .full
        case .none: return .include(profile.allowedIPs)
        case .some(let selected): return .include(selected)
        }
    }
}
