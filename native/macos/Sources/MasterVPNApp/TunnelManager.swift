// UNVERIFIED: written on Linux; never compiled, signed or run. See docs/macos.md.
//
// App-side control of the packet tunnel: the macOS counterpart of the
// desktop's IPC client (crates/ipc/src/client.rs). It owns exactly one
// NETunnelProviderManager for MasterVPN and never touches other VPN
// configurations.
//
// Secrets: the Connect request (with the profile text) goes to the provider
// only as the transient `startVPNTunnel(options:)` payload. Nothing secret is
// written to `providerConfiguration` or other saved preferences.

import Foundation
import MasterVPNShared
import NetworkExtension

public enum TunnelManagerError: Error, Equatable {
    case refused(PolicyRefusal)
    case notRunning
    case invalidResponse
}

public final class TunnelManager {
    private var manager: NETunnelProviderManager?

    public init() {}

    /// Load MasterVPN's configuration, creating it on first use. Saving a new
    /// configuration shows the system "Add VPN Configurations" prompt.
    public func load() async throws -> NETunnelProviderManager {
        if let manager { return manager }
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        let ours = all.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == ExtensionActivator.extensionIdentifier
        }
        let manager = ours ?? NETunnelProviderManager()
        manager.localizedDescription = "MasterVPN"
        self.manager = manager
        return manager
    }

    /// Apply the policy plan, save it, then start with the Connect request.
    /// The plan is saved first so the system enforces `includeAllNetworks`
    /// before the provider starts any setup ("arm protection before setup").
    public func connect(_ request: ControlRequest, routing: RoutingRequest, allowLan: Bool)
        async throws
    {
        guard case .connect = request.command else { throw TunnelManagerError.invalidResponse }
        let plan: TunnelPlan
        switch TunnelPolicy.plan(routing: routing, protection: .whileActive, allowLan: allowLan) {
        case .success(let value): plan = value
        case .failure(let refusal): throw TunnelManagerError.refused(refusal)
        }
        let manager = try await load()
        let configuration =
            (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = ExtensionActivator.extensionIdentifier
        // Display only; the real endpoints are in the transient request.
        configuration.serverAddress = "MasterVPN"
        configuration.providerConfiguration = [:]
        configuration.includeAllNetworks = plan.includeAllNetworks
        configuration.excludeLocalNetworks = plan.excludeLocalNetworks
        configuration.enforceRoutes = plan.enforceRoutes
        // No on-demand rules: v1 does not offer "always on" protection.
        manager.onDemandRules = nil
        manager.isOnDemandEnabled = false
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        try await manager.saveToPreferences()
        // Reload so the connection object reflects the saved configuration.
        try await manager.loadFromPreferences()
        let data = try JSONEncoder().encode(request)
        try manager.connection.startVPNTunnel(options: [ControlMessages.optionsKey: data as NSData])
    }

    /// Status and Disconnect. When the provider is not running there is no
    /// session: report Disconnected/Off locally, like an idle Linux controller.
    public func send(_ request: ControlRequest) async throws -> Data {
        let manager = try await load()
        guard let session = manager.connection as? NETunnelProviderSession,
            [.connected, .connecting, .reasserting].contains(session.status)
        else {
            if case .status = request.command {
                return try ControlResponse(
                    requestId: request.requestId,
                    result: .success(ControllerStatus(
                        version: "0.0.0", tunnelAvailable: true, supportedProtocols: ["WireGuard"],
                        connection: .disconnected))
                ).encoded()
            }
            throw TunnelManagerError.notRunning
        }
        let message = try JSONEncoder().encode(request)
        return try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(message) { response in
                    if let response {
                        continuation.resume(returning: response)
                    } else {
                        continuation.resume(throwing: TunnelManagerError.invalidResponse)
                    }
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    public var isActive: Bool {
        guard let status = manager?.connection.status else { return false }
        return [.connected, .connecting, .reasserting, .disconnecting].contains(status)
    }
}
