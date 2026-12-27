# Compatibility

What runs where today. The [README protocol table](../README.md#protocols) is the short version.

## Platforms

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| WireGuard | Works (kernel WireGuard) | Works (WireGuardNT) | CI only (gotatun on utun) |
| OpenVPN | Works (OpenVPN 3 Core) | Works (OpenVPN 3 Core over Wintun) | CI only (OpenVPN 3 Core on utun) |
| IKEv2, L2TP, PPTP | Works ([details](remote-access.md)) | Works | IKEv2 and PPTP CI only; L2TP in development |
| SSTP | Works ([details](remote-access.md#sstp-client)) | Works. A server certificate whose revocation data Windows has not cached is refused | In development |
| AnyConnect (also ocserv) | Works ([details](remote-access.md#openconnect)) | Works | CI only |
| GlobalProtect, Fortinet SSL VPN | **Untested**: no free server exists for them. Username and password, or with a one-time code; no SAML | **Untested**, as on Linux | **Untested**, as on Linux |
| Traffic guard | nftables | WFP | pf anchor |
| Domain rules, split DNS | Yes | Yes | CI only |
| Beside another VPN | [See below](#other-vpn-software) | [See below](#other-vpn-software) | Not yet run |
| Apps with their own exit | cgroup v2, kernel 5.8 or later, systemd user session ([details](routing-map.md#apps)) | Not planned | Not planned |
| Block traffic without VPN | nftables, from boot | WFP, persistent | CI only (pf anchor, from daemon start) |
| Design | [Linux controller](linux-controller.md) | [Windows](windows.md) | [macOS](macos.md) |

- **Works:** connects and passes leak tests in Linux and Windows VMs.
- **In development:** compiled and unit-tested by CI; never connected to a server.
- **CI only:** a hosted Mac runs the smoke scripts in `scripts/macos` against test servers on the same machine. Never run on a real Mac.
- Apps with their own exit need a signed kernel driver on Windows, because WFP filters can block an app's traffic but not send it another way, and Apple's Network Extension entitlement on macOS.
- A routing map with hostnames is not offered on Connect when the controller lacks name rules. A map of networks only still is.

## Desktop features

| Feature | Behaviour |
| --- | --- |
| Import | WireGuard `.conf` ([subset](#wireguard-subset)), OpenVPN `.ovpn` ([accepted options](openvpn-import.md)), strongSwan `.sswan` and IKEv2/L2TP/PPTP/SSTP/OpenConnect profiles ([details](remote-access.md)). |
| Profile editing | Rename and edit settings. Keys, certificates, authentication and peer count need a new import ([profile settings](profile-settings.md)). |
| Storage | Secrets in the system keychain, or in memory for the session only. Metadata in SQLite. |
| Hostname servers | Looked up through the system resolver only after the user approves it on Connect, or once for the auto-connect profile. One address per server is pinned for the session; no re-resolution while connected. |
| Connect options | Saved [routing map](routing-map.md), all traffic (IPv4 and IPv6, or IPv4 only), or selected destinations. |
| Exclude mode | "Everything else through the tunnel, these direct" compiles to at most 256 tunnel prefixes. |
| OpenVPN authentication | Username/password, certificate, static challenge and dynamic (CRV1) challenge. Prompts expire and expired input is cleared. [Web sign-in](openvpn-import.md#web-sign-in) when the profile allows it; on macOS CI only. |
| AnyConnect authentication | Username/password, with a one-time code, client certificate, or [the system browser](remote-access.md#openconnect) (tested on Windows only, against a server of our own). |
| Tray / menu bar | Connection state, saved profiles, three recent connections, open window, quit. Linux needs AppIndicator support; the window works without it. |
| After a restart | Settings lists Block traffic without VPN, Open at login and Connect automatically in the order they act, with the traffic from each on. Choosing a profile to connect automatically turns on Open at login; a server name it looks up must be allowed once, or it does not connect. |
| Block traffic without VPN | One switch in Settings, on at once. With no connection, traffic is blocked (tag **Blocking**) except the local network unless turned off there; "Allow 5 min" in the window and tray pauses it. When a connection ends, one system notification, unless the window is in front. Hostname servers still work. Turn off from a terminal with `mastervpn-service lockdown off`; with the Windows service stopped, `windows-restore-networking` as administrator; on macOS, `sudo mastervpn-service macos-restore-networking`. |
| Close | Closing the window never disconnects. |
| Statistics | Totals, rates, connected time and a five-minute chart from engine counters. |
| Diagnostics | Readiness checks, controller log and a redacted JSON report ([diagnostics](diagnostics.md)). |

DNS and domain rules on Linux: [ARCHITECTURE.md, section 7](ARCHITECTURE.md#7-dns-and-domain-rules).

## Other VPN software

Each other VPN is an exit on the [routing map](routing-map.md#other-vpns), reachable while connected unless switched off.

| Software | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Tailscale | 1.60 to 1.106 (`tailscaled` as root, nftables or iptables mode). Tested: 1.106.6 in both modes (iptables-nft; nftables, its `ts-*` chains beside MasterVPN's own table) | Yes. Tested with MasterVPN over WireGuard; over other protocols in split mode only | As **Other VPN**, beside selected destinations only; not yet run |
| A WireGuard or TUN tunnel with its own routes | Yes, as **Other VPN**. Tested: kernel WireGuard | Yes, as **Other VPN**. Tested: WireGuard for Windows, as for Tailscale | Yes, as **Other VPN**; not yet run |
| Twingate | By its `sdwan` interface; untested | By its adapter's name; not yet run | As **Other VPN**; not yet run |
| PPP, RAS and other dialled connections | Not listed | Always blocked | Not listed |

- Tailscale's own packets leave outside MasterVPN's tunnel while it is kept reachable ([Linux](linux-controller.md#other-vpn-software), [Windows](windows.md#other-vpn-software)), but not on macOS, where a full tunnel silences it. Any other VPN's go through the tunnel, or are blocked if it binds to the physical adapter.
- Names a tailnet claims are resolved by Tailscale, which may ask its resolvers outside MasterVPN's tunnel. Names on the map or of the session's VPN never reach it.
- **Block traffic without VPN** blocks other VPN software too while MasterVPN is not connected.
- Connect is refused while a Tailscale exit node is on or its subnet routes add up to a large part of the Internet, or while other software answers all DNS. A local network that advertises itself for all DNS is ignored.
- Networks another VPN adds while connected, such as a newly approved Tailscale subnet route, stay blocked until the next connection. So does a Tailscale that was restarted. A VPN started after MasterVPN reaches only what MasterVPN leaves direct.
- On Linux, TAP, PPP, GRE, IP-in-IP and IPsec interfaces of other software are not listed. What MasterVPN protects never leaves through them.
- On macOS, Connect is refused beside a VPN that carries the Internet.
- Tailscale's rules on OpenWrt with mwan3 and on UBNT devices are not recognised, so Connect is refused there.

Results of [`other-vpn-matrix.py`](../scripts/linux/other-vpn-matrix.py) in the lab of [`lab-headscale.py`](../scripts/linux/lab-headscale.py). Ubuntu 24.04 (kernel 6.8, nft 1.0.9), headscale 0.29.8, over WireGuard. "First" is the VPN started first; one started after MasterVPN has no switch in that connection.

Tailscale:

| First | MasterVPN routing | Other DNS | Exit node | Reachable | Result |
| --- | --- | --- | --- | --- | --- |
| Other | full | on | off | on | both reachable |
| Other | full | on | off | off | other VPN blocked |
| Other | full | on | on | on | refused: tailscaleExitNode |
| Other | full | on | on | off | refused: tailscaleExitNode |
| Other | full | off | off | on | both reachable |
| Other | full | off | off | off | other VPN blocked |
| Other | full | off | on | on | refused: tailscaleExitNode |
| Other | full | off | on | off | refused: tailscaleExitNode |
| Other | split | on | off | on | both reachable |
| Other | split | on | off | off | other VPN blocked |
| Other | split | on | on | on | refused: tailscaleExitNode |
| Other | split | on | on | off | refused: tailscaleExitNode |
| Other | split | off | off | on | both reachable |
| Other | split | off | off | off | other VPN blocked |
| Other | split | off | on | on | refused: tailscaleExitNode |
| Other | split | off | on | off | refused: tailscaleExitNode |
| MasterVPN | full | on | off | - | other VPN blocked |
| MasterVPN | full | on | on | - | session stopped: tailscaleExitNode |
| MasterVPN | full | off | off | - | other VPN blocked |
| MasterVPN | full | off | on | - | session stopped: tailscaleExitNode |
| MasterVPN | split | on | off | - | other VPN is direct traffic |
| MasterVPN | split | on | on | - | session stopped: tailscaleExitNode |
| MasterVPN | split | off | off | - | other VPN is direct traffic |
| MasterVPN | split | off | on | - | session stopped: tailscaleExitNode |

A plain WireGuard interface:

| First | MasterVPN routing | Other DNS | Exit node | Reachable | Result |
| --- | --- | --- | --- | --- | --- |
| Other | full | on | - | on | both reachable |
| Other | full | on | - | off | other VPN blocked |
| Other | full | off | - | on | both reachable |
| Other | full | off | - | off | other VPN blocked |
| Other | split | on | - | on | both reachable |
| Other | split | on | - | off | other VPN blocked |
| Other | split | off | - | on | both reachable |
| Other | split | off | - | off | other VPN blocked |
| MasterVPN | full | on | - | - | other VPN blocked |
| MasterVPN | full | off | - | - | other VPN blocked |
| MasterVPN | split | on | - | - | other VPN is direct traffic |
| MasterVPN | split | off | - | - | other VPN is direct traffic |

## WireGuard subset

One `[Interface]` followed by 1–64 `[Peer]` sections, up to 256 KiB. Blank lines, `#` comments, CRLF and a leading UTF-8 BOM are allowed. Setting names are case-sensitive.

| Section | Settings | Rules |
| --- | --- | --- |
| `[Interface]` | `PrivateKey`, `Address`, `DNS`, `MTU`, `ListenPort` | `PrivateKey` and one `Address` with prefix are required. `MTU` 576–9000. Non-IP `DNS` entries are search domains (up to 64, no wildcards) looked up through the tunnel. Only `Address` and `DNS` may repeat. |
| `[Peer]` | `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive` | `PublicKey`, `Endpoint` and nonempty `AllowedIPs` are required. `Endpoint` is a hostname, IPv4 or bracketed IPv6 address with a nonzero port. Public keys must differ. Only `AllowedIPs` may repeat. |

- Key values are nonzero, base64-encoded 32-byte values.
- Everything else is rejected, including `Table`, `FwMark`, `SaveConfig` and `PreUp`/`PostUp`/`PreDown`/`PostDown`. The importer never reads files a profile names and never runs profile content.
- The preview classifies routes (dual-stack, IPv4-only, IPv6-only or selected destinations) and warns about missing DNS or partial default-route coverage.
- To connect, a profile needs 1–16 DNS servers, each inside the peers' `AllowedIPs` and of a family that has a tunnel address. Loopback, unspecified, multicast, link-local, IPv4-mapped IPv6 and broadcast resolvers are rejected. MasterVPN never picks a third-party resolver.
- Selected destinations must stay inside the peers' `AllowedIPs`. Two peers that authorize the same prefix are rejected. A route plan holds at most 256 destinations.
