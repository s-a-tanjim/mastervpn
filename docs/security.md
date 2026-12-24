# Security status

MasterVPN is in early development and has had no independent security review. Do not use it as a security control. What works on which system is in the [README](../README.md#protocols). The requirements are in the [security checklist](security-checklist.md); its item IDs are used below.

## Where it is described

| Area | Read |
| --- | --- |
| Who may control the service | [Linux](linux-controller.md#authorization-and-protocol), [Windows](windows.md#authorization), [macOS](macos.md#authorization) |
| Leak guard, routes, recovery | [Linux](ARCHITECTURE.md#3-what-the-controller-changes-in-order), [Windows](windows.md#traffic-guard-wfp), [macOS](macos.md#guard) |
| Edits of this computer's network | [host network](host-network.md) (HST) |
| DNS, split DNS, domain rules | [overview](ARCHITECTURE.md#7-dns-and-domain-rules), [rules and limits](linux-controller.md#domain-rules) |
| Connection states, retry, sign-in prompts | [states](ARCHITECTURE.md#5-connection-states), [health checks](linux-controller.md#health-checks) |
| What a profile may contain | [WireGuard](compatibility.md#wireguard-subset), [OpenVPN](openvpn-import.md#accepted-configuration), [IKEv2, L2TP, PPTP, SSTP](remote-access.md#profiles) |
| Profile storage and edits | [profile settings](profile-settings.md) |
| OpenVPN engine and server pushes | [OpenVPN engine](linux-controller.md#openvpn-engine) |
| `openconnect` as its own user, what it may send | [OpenConnect](remote-access.md#openconnect) |
| Diagnostics report | [diagnostics](diagnostics.md#privacy) |
| Packages, signing, install scripts | [Linux](../packaging/linux/README.md#release-builds-and-the-apt-repository), [Windows](windows.md#packaging), [macOS](macos.md#packaging) |
| Dependencies, licences, advisories | [dependencies](dependencies.md) |

Stated only here:

- Profile text, keys included, is kept only in the OS credential store: Secret Service on Linux, Keychain on macOS. On Windows each profile is a DPAPI-encrypted file in the app data `vault`, because Credential Manager holds at most 2560 bytes; remembered sign-ins use Credential Manager. There is no plaintext fallback.
- The WebView can call only named profile, connection and diagnostic commands, from the bundled main window. It has no shell, file access, external scripts, telemetry or public-IP lookup.

## Not protected against

- Root or an administrator on this computer, and other programs of the signed-in user: authorization separates OS users, not applications.
- Anything before Connect or after a restart of the computer. The guard does not survive a restart. Auto-connect needs the user to sign in and the app to run; only "Block traffic without VPN" covers the time before.

## Accepted risks

- **Status is public to local users** (IPC-2). Any local user, on Windows any interactive user, can read Status: controller version, protocols, features and readiness checks; the session and profile UUIDs and the profile revision; phase, protection, failure code, retry count and transition history; a count of network changes; traffic, handshake, latency and direct-traffic counters; routing mode, destination and domain-rule counts and local-network exclusion; the setting "Block traffic without VPN", whether it leaves local networks out, what is left of a pause and whether it is enforced; during a web sign-in the time left, the number of sites, whether the page's host needs approval and whether the page was opened; other VPNs' interfaces and programs, whether the user left each reachable, whether it changed since, and the names it answers; each exit's DNS servers with interface names and answer counts; whether a session sets apps apart, which way, and whether their slice was found; the VPN's and this computer's domain names. It holds no profile name, server address, key or credential.
- **Pushed DNS servers inside an excluded LAN** (SRV-1). An OpenVPN server's DNS servers, at most 16, are routed through the tunnel even when they lie in a local network left off it.
- **Tailscale's outer packets** (GRD-17). While Tailscale is reachable, on Linux any root process that sets its mark can send TCP or UDP outside the tunnel to any address, except to DNS ports. On Windows only the installed `tailscaled.exe` running as LocalSystem can, so also whatever it relays for its user. On macOS nothing can. That is how tailscaled reaches peers, relays and its control server, and asks the local gateway for port mappings. Names the tailnet claims are resolved by Tailscale, which may ask its resolvers outside the tunnel, by DNS over HTTPS; names the map or the session's VPN claims never reach it (DNS-6). A process that is root in a container on the host's network counts as root.
- **Programs that join the apps' slice** (GRD-20). While a session lets chosen apps go direct, any program of the same user can start in their slice, or set their mark if it holds `CAP_NET_RAW`, and leave the VPN unnoticed. Programs of other users cannot.
- **A tunnel-only app in a slice made anew** (LNX-4). If the slice was stopped and something other than MasterVPN starts a program in the new one, that program goes direct until the controller finds it, at the latest at the next 5 s check. MasterVPN asks for it before it starts an app.
- **Reused `utun` numbers** (MAC-3). If a reachable VPN stops on macOS and another takes its `utun`, `ipsec` or `ppp` number, that one can use the pinned networks, and root its DNS servers, until the session ends.
- **Names another VPN claims** (DNS-6). A reachable VPN's resolver sees and can forge every name its administrator claims, public ones included, unless the map or the session holds the name. While that VPN is blocked, those names fail. Only the usual registry forms (`co.uk`, `com.au`) are refused.
- **OS-chosen proposals** (CRY-2). Windows (IKEv2, L2TP) and macOS (L2TP) choose their own IKE and ESP algorithms, which may include 3DES, SHA-1 and MODP-1024. The legacy-crypto consent covers only the proposals MasterVPN writes ([profiles](remote-access.md#profiles)).
- **Permits without a program condition** (GRD-3). On Windows the permits for WireGuard endpoints, for IKEv2, L2TP and PPTP servers and for DHCP name no program; on macOS the passes for the endpoint, the server and DHCP name no user. Any local program can reach those addresses and ports outside the tunnel ([Windows](windows.md#traffic-guard-wfp), [macOS](macos.md#guard)).
- **No client code check** (IPC-3, MAC-1). Windows has no signing certificate, so the service decides by console session, user and integrity level. macOS checks the caller's code only when the build sets a requirement.
- **Shared OpenVPN CAs** (CRY-1). Without `verify-x509-name`, any server certificate the profile's CA issued is accepted, so another server of that CA can stand in for the chosen one.
- **Imitated trusted networks** (APP-7). Someone who can connect this computer to a wired network whose gateway has the hardware address of a trusted one, or who knows a trusted Wi-Fi network's password and copies that address, keeps automatic connections off and ends a running one.
- **An unlocked desktop** (HST-2). For up to 5 minutes the app's window can change this computer's routes and DNS without another password, so a compromised WebView could too, and keep the change. Another program of the same user that asks the controller right after the password was typed can take that one unlock; the app is then refused. An administrator can break their own network with a change they keep.
- **Web sign-in sites** (GRD-19). Until the sign-in ends, at most 5 minutes, any program on this computer can reach the page's host and the profile's sign-in sites on TCP 443 outside the tunnel, with whatever else shares their addresses. This network's DNS servers see those names and choose the public addresses. Any local user can read the page's host in Status (IPC-2).
- **OpenConnect's order of answers** (SRV-9). `openconnect` fills a server's form by order, not by field name. The proven server chooses the fields and need not refuse anything first: any text field not named like a user name, a second password field, or a list other than the group's takes the next line of input, which is the one-time code. So it can get the code in a field of its choice, with or before the password. A list sends only a choice the server itself offered. The password goes to the first password field, whatever its name, and the user name to every text field named like one. All three are meant for that server, and nothing more is there to take.
- **AnyConnect's DTLS** (CRY-2). Off unless the profile turns it on, with consent and a tag. `openconnect` then uses the DTLS cipher the proven server names, offered or not, so the tunnel's packets can be protected by AES-CBC with SHA-1. No setting of `openconnect` prevents that. Someone on the network path cannot choose it.
- **OpenConnect's own connections** (GRD-22). A flaw in `openconnect` that a VPN server can use gives it that user's rights: to send to the pinned server, and to read and forge the tunnel's packets. It cannot reach the rest of the network, the TUN or the controller's memory. To run it so, the controller may change user and signal every process; none of its helpers may (PRV-9).
- **Root helpers** (PRV-9). A flaw in charon, `pppd`, `xl2tpd` or `pptp` that a VPN server can use gives it a process of root's, inside the unit's sandbox and without the controller's other capabilities. It can still change routes and the guard (`CAP_NET_ADMIN`) and signal root's processes. charon, `pptp` and PPTP's `pppd` also need local sockets, so as root they can ask systemd over the system bus to start a program outside that sandbox.
- **Pinned OpenConnect keys** (CRY-1). A public key pin replaces the certificate's chain, name and dates, so an expired certificate with that key is accepted. Without a pin, a revoked certificate is accepted.
- **The browser sign-in's return address** (PRV-10). Any program on this computer can take port 29786 first, or send a forged answer, and so stop a sign-in. It cannot complete one or read its result.
- **The browser sign-in's address** (NEW-3). `openconnect` hands the page's full address to its relay as an argument, and the desktop hands it to the browser the same way. Any local user can read a command line in `/proc`: the relay's for the moment it runs, the browser's for as long as that process lives. The address holds none of the user's credentials and serves one attempt, whose result is encrypted for `openconnect`. Who opens it first could sign the VPN in under their own account, not the user's.
- **HTTP proxy sign-in** (CRY-2, CRY-3). The connection to a proxy is not encrypted. With Basic allowed, anyone on the path to the proxy can read its password; a forged reply can ask for Basic in place of Digest. Digest uses MD5, so a recorded sign-in can be guessed offline. The proxy and the path to it see the VPN server's name.
- **Resource limits** (IPC-5, DNS-3). One user can hold 8 of the 16 connection slots, each for up to a second, and delay other users' requests. A local flood of 16 TCP connections to the DNS forwarder delays TCP queries by up to 3 s each. Once the 4096 learned addresses hold no direct-ruled one to evict, a query that would learn a new tunnel-ruled address fails until the session ends.

## Not yet qualified

- The service's readers of helper reports (pppd and charon hooks, their logs, `wg` output) have malformed-input tests but no [fuzz target](development.md#fuzzing). CI fuzzes only the three C++ targets; the Rust targets' inputs are replayed there and fuzzed by hand.
- Per system: [Linux](linux-controller.md#system-qualification-on-2026-12-11), [Windows](windows.md#what-must-be-proven), [macOS](macos.md#must-still-be-proven-on-a-real-mac), [IKEv2, L2TP, PPTP and SSTP](remote-access.md).
