// UNVERIFIED: written on Linux; never compiled, signed or run. See docs/macos.md.
//
// The NEPacketTunnelProvider inside the MasterVPN system extension. On macOS
// this process is the networking controller (PLAN.md section 4): it receives
// the same Connect/Status/Disconnect shapes as the Linux/Windows service and
// revalidates everything it receives.
//
// Caller authentication: only the app that owns the VPN configuration (same
// Developer ID team, matching entitlements) can start this provider or send
// it provider messages; the system enforces that. No custom XPC listener is
// exposed. If one is added, it must check the caller's code signature.
//
// Protection: `includeAllNetworks` is applied by the system when the app saves
// the configuration, before the tunnel starts, and stays in force while the
// system considers the VPN connecting/connected/reasserting. The provider
// refuses to start if the saved configuration does not carry the plan that
// `TunnelPolicy` demands for this request.

import Foundation
import MasterVPNShared
import NetworkExtension
import WireGuardKit
import os

private let log = Logger(subsystem: "app.mastervpn.desktop.tunnel", category: "provider")

enum ProviderError: Error {
    case refused(ControlErrorCode)
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private lazy var adapter = WireGuardAdapter(with: self) { level, message in
        // WireGuardKit messages may include endpoints; keep them private.
        log.log(level: level == .error ? .error : .debug, "\(message, privacy: .private)")
    }

    private var session: ConnectionSnapshot.SessionIdentity?
    private var routing: ConnectionSnapshot.Routing?
    private var sequence: UInt64 = 0

    // MARK: Connect

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        do {
            let (identity, configuration, routing) = try prepare(options: options)
            adapter.start(tunnelConfiguration: configuration) { [weak self] error in
                guard let self else { return }
                if let error {
                    log.error("WireGuard adapter failed to start: \(String(describing: error), privacy: .public)")
                    // The system keeps includeAllNetworks enforcement while it
                    // retries or until the app stops the tunnel.
                    completionHandler(error)
                    return
                }
                self.session = identity
                self.routing = routing
                completionHandler(nil)
            }
        } catch {
            completionHandler(error)
        }
    }

    /// Revalidate the request the app passed in `startVPNTunnel(options:)`.
    /// On-demand and system-initiated starts carry no options and are refused:
    /// "always on" protection is a later, separately qualified mode.
    private func prepare(options: [String: NSObject]?) throws
        -> (ConnectionSnapshot.SessionIdentity, TunnelConfiguration, ConnectionSnapshot.Routing)
    {
        guard let data = options?[ControlMessages.optionsKey] as? Data,
            data.count <= ControlMessages.maxMessageBytes
        else { throw ProviderError.refused(.invalidProfile) }
        let request = try JSONDecoder().decode(ControlRequest.self, from: data)
        guard request.protocolVersion == ControlMessages.protocolVersion else {
            throw ProviderError.refused(.unsupportedVersion)
        }
        guard case .connect(let input) = request.command, !input.hasDomainRules,
            input.profileRevision > 0, UUID(uuidString: input.profileId) != nil
        else { throw ProviderError.refused(.invalidProfile) }

        let profile = try WireGuardProfile.parse(input.source)
        // WireGuardKit derives OS routes from AllowedIPs. A narrower selection
        // would need our own settings generator; refuse rather than route more.
        let routingRequest = try TunnelPolicy.routing(for: input)
        if case .include(let selected) = routingRequest,
            Set(selected) != Set(profile.allowedIPs)
        {
            throw ProviderError.refused(.invalidProfile)
        }
        let plan = try TunnelPolicy.plan(
            routing: routingRequest, protection: .whileActive, allowLan: input.allowLan
        ).get()
        guard let saved = protocolConfiguration as? NETunnelProviderProtocol,
            saved.includeAllNetworks == plan.includeAllNetworks,
            saved.excludeLocalNetworks == plan.excludeLocalNetworks
        else {
            // The app must save the plan's settings before starting.
            throw ProviderError.refused(.invalidProfile)
        }
        let identity = ConnectionSnapshot.SessionIdentity(
            id: UUID().uuidString.lowercased(), profileId: input.profileId,
            profileRevision: input.profileRevision)
        let routing = ConnectionSnapshot.Routing(
            mode: routingRequest == .full ? "full" : "split",
            destinationCount: UInt32(profile.allowedIPs.count),
            localNetworksExcluded: input.allowLan)
        return (identity, try Self.configuration(profile), routing)
    }

    static func configuration(_ profile: WireGuardProfile) throws -> TunnelConfiguration {
        let invalid = ProviderError.refused(.invalidProfile)
        guard let key = PrivateKey(base64Key: profile.privateKey) else { throw invalid }
        var interface = InterfaceConfiguration(privateKey: key)
        interface.addresses = try profile.addresses.map {
            guard let range = IPAddressRange(from: $0) else { throw invalid }
            return range
        }
        interface.dns = try profile.dns.map {
            guard let server = DNSServer(from: $0) else { throw invalid }
            return server
        }
        interface.mtu = profile.mtu
        interface.listenPort = profile.listenPort
        let peers: [PeerConfiguration] = try profile.peers.map { peer in
            guard let publicKey = PublicKey(base64Key: peer.publicKey),
                let endpoint = Endpoint(from: peer.endpoint)
            else { throw invalid }
            var configuration = PeerConfiguration(publicKey: publicKey)
            if let psk = peer.presharedKey {
                guard let key = PreSharedKey(base64Key: psk) else { throw invalid }
                configuration.preSharedKey = key
            }
            configuration.endpoint = endpoint
            configuration.allowedIPs = try peer.allowedIPs.map {
                guard let range = IPAddressRange(from: $0) else { throw invalid }
                return range
            }
            configuration.persistentKeepAlive = peer.persistentKeepalive
            return configuration
        }
        return TunnelConfiguration(name: "MasterVPN", interface: interface, peers: peers)
    }

    // MARK: Disconnect

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        adapter.stop { [weak self] error in
            if let error {
                log.error("WireGuard adapter stop failed: \(String(describing: error), privacy: .public)")
            }
            self?.session = nil
            completionHandler()
        }
    }

    // MARK: Status and Disconnect over provider messages

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard messageData.count <= 16 * 1024,
            let request = try? JSONDecoder().decode(ControlRequest.self, from: messageData)
        else {
            completionHandler?(nil)
            return
        }
        let reply: (Result<ControllerStatus, ControlErrorCode>) -> Void = { result in
            completionHandler?(
                try? ControlResponse(requestId: request.requestId, result: result).encoded())
        }
        guard request.protocolVersion == ControlMessages.protocolVersion else {
            reply(.failure(.unsupportedVersion))
            return
        }
        switch request.command {
        case .status:
            status { reply(.success($0)) }
        case .disconnect(let sessionId):
            guard sessionId == session?.id else {
                reply(.failure(.staleSession))
                return
            }
            // Explicit user disconnect: the system releases includeAllNetworks
            // enforcement once the tunnel is stopped.
            status { snapshot in
                reply(.success(snapshot))
                self.cancelTunnelWithError(nil)
            }
        case .connect:
            // Already running: Connect arrives only through startVPNTunnel.
            reply(.failure(.busy))
        case .unsupported:
            reply(.failure(.networkingUnavailable))
        }
    }

    private func status(_ done: @escaping (ControllerStatus) -> Void) {
        sequence += 1
        let connection = ConnectionSnapshot(
            session: session, phase: session == nil ? "disconnected" : "connected",
            protection: session == nil ? "off" : "enforcing", sequence: String(sequence),
            cleanupRequired: false, retryCount: 0, failure: nil, routing: routing)
        // Verified Connected should require a recent handshake, as on Linux;
        // getRuntimeConfiguration's last_handshake_time_sec is the source.
        adapter.getRuntimeConfiguration { _ in
            done(ControllerStatus(
                version: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString")
                    as? String ?? "0.0.0",
                tunnelAvailable: true, supportedProtocols: ["WireGuard"],
                connection: connection))
        }
    }

    // MARK: Sleep/wake (qualification item; WireGuardKit handles path changes)

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {}
}
