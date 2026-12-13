// UNVERIFIED: written on Linux; never compiled. See docs/macos.md.
//
// TEMPORARY strict reader for the documented WireGuard subset
// (docs/compatibility.md, "WireGuard subset"), so the extension revalidates
// the profile it receives instead of trusting the app. It is a stopgap: the
// authoritative validator is `mastervpn_core::config::parse_profile` in Rust,
// and the plan is to call it from the extension through a C ABI (docs/macos.md,
// "Rust and Swift").
//
// It checks structure, the setting allow-list and limits only. It is NOT yet
// as strict as core: key syntax/length and non-zero keys, CIDR syntax, DNS
// address classes (loopback, link-local, ...), DNS coverage by the routes and
// MTU-versus-IPv6 rules are not checked here. WireGuardKit's typed
// initializers catch malformed keys, ranges and endpoints in the provider;
// the remaining gaps are listed in docs/macos.md and close when core is linked.

import Foundation

public struct WireGuardProfile: Equatable {
    public struct Peer: Equatable {
        public var publicKey: String
        public var presharedKey: String?
        /// Numeric `address:port` or `[v6]:port`. Hostnames are refused (see below).
        public var endpoint: String
        public var allowedIPs: [String]
        public var persistentKeepalive: UInt16?
    }

    /// Secret. Never log.
    public var privateKey: String
    public var addresses: [String]
    public var dns: [String]
    public var mtu: UInt16?
    public var listenPort: UInt16?
    public var peers: [Peer]

    public enum Error: Swift.Error, Equatable {
        case invalid(String)
    }

    public static let maxBytes = 256 * 1024

    public static func parse(_ text: String) throws -> WireGuardProfile {
        func fail(_ reason: String) -> Error { .invalid(reason) }
        guard text.utf8.count <= maxBytes else { throw fail("Profile exceeds 256 KiB.") }
        if text.unicodeScalars.contains(where: {
            $0.properties.generalCategory == .control && !["\n", "\r", "\t"].contains($0)
        }) {
            throw fail("Profile contains unsupported control characters.")
        }
        var section: String?
        var privateKey: String?
        var addresses: [String] = []
        var dns: [String] = []
        var mtu: UInt16?
        var listenPort: UInt16?
        var peers: [Peer] = []
        var seen = Set<String>()

        func list(_ value: String) -> [String] {
            value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        func once(_ key: String) throws {
            guard seen.insert(key).inserted else { throw fail("\(key) appears twice.") }
        }

        let body = text.hasPrefix("\u{feff}") ? String(text.dropFirst()) : text
        for raw in body.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let line = raw.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
                .first.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
            if line.isEmpty { continue }
            if line == "[Interface]" {
                guard section == nil else { throw fail("Only one [Interface] is allowed first.") }
                section = "Interface"
                continue
            }
            if line == "[Peer]" {
                guard section != nil else { throw fail("[Interface] must come first.") }
                guard peers.count < 64 else { throw fail("At most 64 peers are supported.") }
                section = "Peer"
                seen = []
                peers.append(Peer(publicKey: "", presharedKey: nil, endpoint: "", allowedIPs: []))
                continue
            }
            guard let section else { throw fail("[Interface] must come first.") }
            let parts = line.split(separator: "=", maxSplits: 1).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            guard parts.count == 2 else { throw fail("Malformed line.") }
            let (key, value) = (parts[0], parts[1])
            switch (section, key) {
            case ("Interface", "PrivateKey"): try once(key); privateKey = value
            case ("Interface", "Address"): addresses += list(value)
            case ("Interface", "DNS"): dns += list(value)
            case ("Interface", "MTU"):
                try once(key)
                guard let v = UInt16(value), (576...9000).contains(v) else { throw fail("MTU must be 576–9000.") }
                mtu = v
            case ("Interface", "ListenPort"):
                try once(key)
                guard let v = UInt16(value) else { throw fail("Invalid ListenPort.") }
                listenPort = v
            case ("Peer", "PublicKey"): try once(key); peers[peers.count - 1].publicKey = value
            case ("Peer", "PresharedKey"): try once(key); peers[peers.count - 1].presharedKey = value
            case ("Peer", "Endpoint"): try once(key); peers[peers.count - 1].endpoint = value
            case ("Peer", "AllowedIPs"): peers[peers.count - 1].allowedIPs += list(value)
            case ("Peer", "PersistentKeepalive"):
                try once(key)
                guard let v = UInt16(value) else { throw fail("Invalid PersistentKeepalive.") }
                peers[peers.count - 1].persistentKeepalive = v
            default:
                // Includes Table, FwMark, SaveConfig and all Pre/Post hooks.
                throw fail("Unsupported setting \(key).")
            }
        }
        guard let privateKey, !addresses.isEmpty else {
            throw fail("PrivateKey and Address are required.")
        }
        guard !peers.isEmpty else { throw fail("At least one [Peer] is required.") }
        guard (1...16).contains(dns.count) else { throw fail("1–16 DNS servers are required.") }
        for peer in peers {
            guard !peer.publicKey.isEmpty, !peer.endpoint.isEmpty, !peer.allowedIPs.isEmpty else {
                throw fail("Every peer needs PublicKey, Endpoint and AllowedIPs.")
            }
            // Hostname endpoints need the explicit, session-pinned bootstrap
            // resolution path that Linux has; not ported yet.
            guard peer.endpoint.first == "[" || peer.endpoint.first?.isNumber == true else {
                throw fail("Hostname endpoints are not supported on macOS yet.")
            }
        }
        guard Set(peers.map(\.publicKey)).count == peers.count else {
            throw fail("Peer public keys must be distinct.")
        }
        return WireGuardProfile(
            privateKey: privateKey, addresses: addresses, dns: dns, mtu: mtu,
            listenPort: listenPort, peers: peers)
    }

    /// Union of peer AllowedIPs, as WireGuardKit turns them into OS routes.
    public var allowedIPs: [String] { peers.flatMap(\.allowedIPs) }

    /// Whether the peers authorize every IPv4 and IPv6 destination.
    public var coversFullTunnel: Bool {
        allowedIPs.contains("0.0.0.0/0") && allowedIPs.contains("::/0")
    }
}
