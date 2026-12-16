# IKEv2, L2TP and PPTP

MasterVPN connects to IKEv2/IPsec, L2TP/IPsec and PPTP servers through the same controller, guard, routing and DNS handling as WireGuard and OpenVPN. One engine serves the three protocols on each platform; each platform drives the operating system's or a bundled implementation.

| | Linux | Windows | macOS |
|---|---|---|---|
| IKEv2 | private strongSwan `charon-systemd` | RAS (built-in client) | bundled strongSwan |
| L2TP/IPsec | strongSwan + `xl2tpd` + `pppd` | RAS | SystemConfiguration |
| PPTP | `pppd` + `pptp` | RAS | not offered |

**Evidence.** Every engine on this page is **in development**. The profile format, the IPC command, the Linux guard rules, the recovery journal, the helpers' configuration, the Windows phonebook entry and the macOS charon configuration, VICI messages and L2TP service settings have unit tests. No engine has reached a server yet, on any platform. Each section below says what was checked.

## Profiles

A profile is a JSON document. The desktop writes one from **Add IKEv2, L2TP or PPTP** in the import dialog. It also reads strongSwan's Android `.sswan` files of type `ikev2-eap`.

```json
{ "format": "mastervpn-remote-access", "version": 1,
  "protocol": "IKEv2",
  "server": "vpn.example.com", "dnsServers": [], "mtu": null, "legacyCrypto": false,
  "ikev2": { "auth": "eapMschapv2", "remoteId": null, "localId": null,
             "caCertificates": [], "clientCertificate": null, "clientKey": null, "psk": null,
             "ikeProposals": [], "espProposals": [] } }
```

- `protocol` is `IKEv2`, `L2TP` or `PPTP`. L2TP adds `"l2tp": { "psk": "…" }`.
- Usernames and passwords are never stored in the profile. They are entered at Connect, and remembered only when the user asks, as for OpenVPN.
- IKEv2 authenticates the server by certificate (EAP-MSCHAPv2 or client certificate) or both sides by pre-shared key. The server's identity defaults to the server name. A `remoteId` starting with `%` (such as strongSwan's `%any`) or containing `*` is refused, since it would accept any certificate the authorities vouch for.
- Without `caCertificates`, the system's trusted authorities vouch for the server. With them, only those do.
- L2TP and PPTP servers must have IPv4 addresses. Their tunnels carry IPv4 only; selected IPv6 destinations are blocked, not sent directly.
- PPP authentication is MS-CHAPv2 only. PPTP always requires 128-bit MPPE and is tagged **Insecure**. MS-CHAPv2 with MPPE (RC4) is legacy crypto, so PPTP needs the same consent at import as `legacyCrypto`, and the controller refuses a PPTP profile without that stored consent.
- `legacyCrypto` adds 3DES and MODP-1024 proposals, after the user agrees at import (tag **Legacy crypto**). DES, MODP-768 and below, Blowfish, CAST and null ciphers are always refused. The consent covers only the strongSwan proposals MasterVPN writes (Linux, and IKEv2 on macOS); where the OS chooses the algorithms (Windows, and L2TP on macOS) it may use 3DES, SHA-1 and MODP-1024 whatever the profile says.

`remote_access::RemoteAccessProfile::unsupported_on` decides what each platform can run. The desktop tags a profile **Unavailable**, and the controller refuses it, from the same answer.

## Linux

In development: unit tests only (`cargo test -p mastervpn-service remote`, `firewall`, `journal`, `routing`). No server has been reached.

The controller offers each protocol whose helpers are installed: IKEv2 needs `charon-systemd`; L2TP needs it, `xl2tpd` and `pppd`; PPTP needs `pppd` and `pptp`. The package recommends `charon-systemd`, `libcharon-extauth-plugins`, `libcharon-extra-plugins`, `libstrongswan-extra-plugins`, `xl2tpd`, `ppp` and `pptp-linux`. The controller checks each helper as it does `wg` and `nft`: owned by root and not writable by others. Debian installs `pppd` set-user-ID root, which is accepted.

Each connection has a private directory, `/run/mastervpn/remote-access/s<session>`. It holds charon's configuration and VICI socket, `xl2tpd.conf`, pppd's options (mode 0600, deleted once the link is up), and the reports of `/usr/lib/mastervpn/remote-hook`.

### IKEv2

The controller creates an xfrm interface `mvpi<11 hex digits>` with interface ID *M*, then starts a private `charon-systemd` whose `strongswan.conf` sets:

- its own VICI socket in the session directory;
- `port = 0` and `port_nat_t = 0`, so a system strongSwan can run alongside;
- no routes, routing table or virtual addresses of its own (`install_routes = no`, `routing_table = 0`, `install_virtual_ip = no`);
- an explicit plugin list without `resolve`, which would rewrite the system's resolver configuration;
- socket mark *M* (`socket-default`), so IKE and ESP-in-UDP leave through the physical network.

Credentials and the connection are loaded over VICI, never written to disk. The connection asks for an IPv4 and an IPv6 virtual address and proposes `0.0.0.0/0, ::/0`, with UDP encapsulation forced and MOBIKE off. Its CHILD_SA is bound to the xfrm interface (`if_id_in/out = M`), uses request ID *M*, and marks its ESP packets *M*. charon runs the hook as its updown script. The hook reports the virtual addresses and DNS servers; the controller assigns the addresses, routes the selection into table *M*, applies DNS and only then permits the link in the guard.

### L2TP/IPsec

charon negotiates an IKEv1 transport-mode SA for UDP 1701 between this computer and the server, with the pre-shared key. Once it is up, the controller dials a private `xl2tpd` (userspace mode, so the SA's policy sees its packets) through its control FIFO. Its configuration sets `access control = yes` with no `[lns]` section, so it accepts no incoming tunnel. `xl2tpd` runs `pppd`, which names its link `mvpp<11 hex digits>` and runs the hook as ip-up and ip-down.

### PPTP

The controller runs `pppd` with `pty "pptp <server> --nolaunchpppd"`, MS-CHAPv2 and `require-mppe-128`.

### Guard

The guard is the one described in [Linux controller](linux-controller.md), with three additions for these protocols (`GuardPolicy.remote`):

- **Marking.** `xl2tpd` and `pptp` cannot mark their own sockets. A `route`-type output chain at priority −150 marks the session's packets to the server: UDP 1701 for L2TP; TCP 1723 and GRE for PPTP. The marked packets then route outside the tunnel.
- **What is accepted.** Marked IKE traffic (UDP 500 and 4500 to the server) is accepted. So is PPTP's marked control and GRE traffic, and only from root sockets. L2TP's UDP 1701 is marked but never accepted by the mark: it leaves only once encrypted, through the `ipsec out reqid M` rule. That rule comes before the DNS drops. Right after it, an `l2tp-clear` rule drops any other UDP 1701 to the server, so if the SA or its policy is gone L2TP cannot leave in cleartext through a later accept (a tunnel or local-network rule).
- **The tunnel rule** checks the link's name as well as its index.

DNS outside the tunnel is blocked from the moment the guard is armed, as for OpenVPN.

`strongswan.service` adds a routing rule `220: from all lookup 220`. The routing check accepts that rule only while table 220 is empty, so a running system strongSwan with no tunnels does not stop connections.

### Recovery

The journal (`/run/mastervpn/remote-access/device.json`, versions 9 and 10) records the guard, the link's name and the helpers' PIDs with their start times. After a crash, Disconnect stops a recorded helper only if its PID still has the recorded start time. It then removes the link, the routes, DNS and the IPsec state of request ID *M* (`ip xfrm state deleteall reqid M`, and for L2TP the UDP 1701 policies to and from the server whose template carries `reqid M`, each deleted by its selector, so another program's policies for the same server stay), and releases the guard. Package maintenance treats `/run/mastervpn/remote-access` as idle when it holds only `device.lock` and session directories (`s` and 32 hex digits) without a `device.json` record.

### Not built or not checked

- No local-address pinning: charon, `xl2tpd` and `pptp` pick their source address.
- Failures are classified from charon's `control-log` lines and pppd's log and exit code; the texts are those of strongSwan 5.9 and pppd 2.4/2.5 and have not been matched against live failures.
- Leftover IKEv2 policies after a crash are not removed: they name the deleted interface's ID and match nothing.
- AppArmor: charon is started with `exec unconfined` requested, because the distribution's profile excludes the session directory. Whether the transition is allowed under the unit's `NoNewPrivileges=yes` is untested.
- PPTP through a stateful firewall needs the PPTP conntrack helper; it is not loaded.

## Windows

In development: type-checked for `x86_64-pc-windows-gnu`; the pure parts (`crates/service/src/remote_access_windows.rs`) have unit tests that run on every host. Nothing has been dialled. Code: `windows/remote.rs` (the engine), `windows/ras.rs` (RAS calls and the hosts file).

Windows' own client, the Remote Access Service (RAS), runs all three protocols, so the service offers them on every Windows. The service writes a private phonebook, `%ProgramData%\MasterVPN\ras\session.pbk`, with one entry, `MasterVPN`, afresh for each attempt (`RasSetEntryPropertiesW`), and dials it with `RasDialW`.

The entry:

- VPN type, PPP framing, one protocol only (`VS_Ikev2Only`, `VS_L2tpOnly` or `VS_PptpOnly`), maximum encryption required (`ET_RequireMax`, `RASEO_RequireDataEncryption`).
- IKEv2: EAP-MSCHAPv2 (`RASEO_RequireEAP`, EAP type 26), IPv4 and IPv6, MOBIKE off. L2TP and PPTP: MS-CHAPv2 only, IPv4 only. L2TP's pre-shared key is stored with the entry (`RasSetCredentialsW`, `RASCM_PreSharedKey`) and cleared at cleanup.
- Never the remote default gateway, for IPv4 or IPv6, and never the class-based route; the service routes the selection itself. Never skips the IKEv2 server name check.
- No multilink, no NetBIOS over TCP/IP, no stored Windows credentials, no idle hang-up. Interface metric 1.

Windows checks an IKEv2 server's certificate against the name or address it dials. The service dials the server's identity: the profile's server ID, else the server as written. The server ID must be the profile's own server name (case and a trailing dot ignored, at most 128 characters) or the server's address (for a server name, the address it resolves to); any other is refused, so the hosts pin only ever names the profile's own server. A name is pinned to the looked-up address in the system hosts file for the session (`<address> <name> # MasterVPN session`), so Windows reaches the address the guard admits without DNS. The pin is journaled (`hostsPin` in `session.json`). Cleanup removes every line ending in that marker, and nothing else. L2TP and PPTP dial the server's IPv4 address.

Windows does not offer IKEv2 certificate or pre-shared-key sign-in, own CAs, chosen proposals, legacy crypto or a local ID through this path; such profiles are tagged **Unavailable**. Name rules, split DNS, blocking app DNS and replacement DNS servers are refused, as for the other Windows engines.

### Connecting

1. **Prepare.** One approved lookup of a server name, before any guard (L2TP and PPTP take IPv4 answers only). Journal the session with its protocol.
2. **Arm.** The WFP guard (see [Windows controller](windows.md)), with server permits for UDP 500 and 4500; L2TP adds UDP 1701; PPTP has TCP 1723 and GRE (IP protocol 47). These sockets belong to Windows services and drivers, so the permits name no program.
3. **Start.** Hang up and delete anything left from an earlier attempt, pin the hosts entry, write the phonebook and dial.
4. **Verify**, every 250 ms for up to 45 seconds: `RasGetConnectStatusW` until `RASCS_Connected`. Then `RasGetProjectionInfoEx` gives the negotiated addresses, and `GetAdaptersAddresses` the one PPP interface named `MasterVPN` that holds them. DNS is the profile's servers (set with `SetInterfaceDnsSettings`), else those the server assigned; none the tunnel carries fails as `dnsMissing`. The selection is routed on that interface with the server's own address carved out, so RAS traffic to the server always uses the physical network. IPv6 destinations are blocked when the tunnel has no IPv6. The interface is then permitted in the guard.
5. **Connected.** Each check reads `RasGetConnectStatusW` and the byte counters (`RasGetConnectionStatistics`, widened from 32 bits); the full check also verifies the guard and the routes.
6. **Cleanup.** `RasHangUpW`, wait up to 5 seconds until RAS releases the connection, delete the entry's key, the entry and the phonebook, remove the hosts pin, withdraw the tunnel permit. Only Disconnect releases the guard.

RAS errors: 691 and 789 → `authenticationRejected`; 13801 and 13806 → `certificateRejected`; 809, 718 and 792 → `peerUnreachable`; 619, 628 and 629 → `transport`; 734, 741, 742 and 13868 → `unsupportedConfiguration`; 800 and 868 → `endpointResolutionFailed`; anything else → `engineFailed`. A dial that pauses for input fails (`authenticationRejected` for a retry or an expired password).

### Recovery

A RAS connection lives in Windows' connection manager and outlives the service. At start the service looks for connections dialled from its phonebook (`RasEnumConnectionsW`); one found is recovered like retained filters, by the IKEv2, L2TP and PPTP executor, and Disconnect hangs it up and removes the phonebook, key and hosts pin. With no session to recover, the service deletes any leftover phonebook and hosts pin. "Restore networking" does the same, but leaves the phonebook alone when the data directory is missing or untrusted.

### Not built or not checked

- Whether RAS dials from the service account with a private phonebook, and whether the IKEv2 entry needs an explicit EAP-MSCHAPv2 configuration blob (none is set).
- Whether the IKE, L2TP, PPTP and GRE traffic of Windows' services and drivers is classified at the ALE layers as the permits assume, and whether ESP without NAT needs a permit.
- The device is chosen by the protocol in the WAN Miniport's name; if none matches, RAS chooses.
- Microsoft Defender may report changes to the hosts file.
- Windows chooses IKEv2 and L2TP algorithms itself; its defaults may include 3DES, SHA-1 and MODP-1024, which the Linux engine proposes only with `legacyCrypto`.

## macOS

In development: type-checked for `aarch64-apple-darwin`; the pure parts (`crates/service/src/remote_access_macos.rs`) have unit tests that run on every Unix host. Nothing has been dialled, the bundled charon has never been built, and [`build-strongswan.sh`](../packaging/macos/build-strongswan.sh) has never run. Code: `macos/remote.rs` (the engine), `macos/remote/charon.rs`, `macos/remote/l2tp.rs`.

The controller offers L2TP on every Mac and IKEv2 only when the bundled charon and its hook are installed, owned by root and writable by no one else. PPTP is not offered: macOS has no PPTP. Name rules, split DNS, blocking app DNS and replacement DNS servers are refused, as for WireGuard on macOS.

### IKEv2

The package's optional component `com.mastervpn.strongswan` (build with `MASTERVPN_BUNDLE_STRONGSWAN=1`) installs strongSwan 5.9.14's charon as `/Library/PrivilegedHelperTools/mastervpn-charon`, its libraries under `mastervpn-strongswan/`, and the hook `mastervpn-remote-hook`. It is built with `kernel-libipsec`, `kernel-pfroute`, `vici`, `updown`, `eap-identity`, `eap-mschapv2` and `openssl` (OpenSSL 3.0.15, static), without `stroke` or `kernel-netlink`. MD4 and DES for MS-CHAPv2 come from strongSwan's own plugins. charon (GPLv2 or later) is a separate program the controller starts; the component carries strongSwan's and OpenSSL's licences, the strongSwan source tarball and a source record.

Each connection has a directory, `/var/run/mastervpn/remote-access/s<session>`, with charon's `strongswan.conf`, its VICI socket and the hook's reports. The configuration sets its own VICI socket, random local ports, `install_virtual_ip = yes`, `install_routes = no` and the utun MTU (the profile's `mtu`, else 1400), and loads neither `resolve` nor `osx-attr`. Credentials and the connection are loaded over VICI with the Linux engine's client (`strongswan_vici.rs`). The connection is the Linux one without the xfrm interface, mark and request ID. Without `caCertificates`, the authorities in `/etc/ssl/cert.pem` vouch for the server.

kernel-pfroute puts each virtual address on a utun of its own; kernel-libipsec carries ESP, always in UDP, through it. kernel-libipsec routes the negotiated remote traffic selectors into that utun whatever `install_routes` says, with a host route that keeps the server off it (strongSwan 5.9.14 source). So the CHILD_SA proposes the selection, plus the profile's DNS servers the selection does not cover; it proposes `0.0.0.0/0, ::/0` only when everything is selected. The controller:

1. routes the server through the physical default route before charon starts;
2. finds each utun by its virtual address, from the hook's report;
3. publishes DNS: the profile's servers, else those the server assigned. A server outside what was proposed fails as `dnsMissing`;
4. permits the utuns in the guard and checks that charon's routes carry the selection.

### L2TP/IPsec

The controller creates a System Configuration service named `MasterVPN L2TP` (L2TP over IPv4, PPP on top) in the current set:

- the server's address, MS-CHAPv2 only, LCP MTU and MRU from the profile's `mtu` when set, LCP echo every 10 seconds, no dial on demand, no VJ or CCP compression, IPv6 off;
- `OverridePrimary = 0`, so the service never becomes primary;
- a shared secret for IPsec.

The username, password and shared secret go only into `SCNetworkConnectionStart`'s user options, never into the preferences file. The connection is started without `linger`, so macOS stops it if the controller dies. Once it is connected, the link (`pppN`), its address and DNS servers are read from `State:/Network/Service/<id>/IPv4` and `/DNS`. The controller routes the server through the physical network and the selection into `pppN`, and publishes DNS as for IKEv2. When the service falls back to disconnected, pppd's exit code (`LastCause`) maps 19 and 11 to `authenticationRejected`, 15, 16 and 8 to `peerUnreachable` and 10 to `unsupportedConfiguration`; any other layer's cause is `peerUnreachable`; no cause is `engineFailed`.

### Guard

The pf anchor of the [macOS controller](macos.md) passes UDP 500 and 4500 to the server. L2TP adds UDP 1701 and ESP (`pass out quick inet proto esp to <server>`). Once up, each utun of the session, or `pppN`, is passed. DNS outside the tunnel is blocked from the moment the guard is armed.

### Recovery

The journal (`session.json`) records the protocol; a restarted controller hands a retained session to the IKEv2 and L2TP executor. `remote-access.json` in the data directory records charon's PID and start time, the session directory and the L2TP service ID, each before it exists. Disconnect, a start without a retained guard, and `macos-restore-networking` stop that charon only if the PID still runs `mastervpn-charon` with the recorded start time. They remove the directory, and stop and remove the recorded service and any service named `MasterVPN L2TP`. `macos-session-active` reports a session while that record lists anything.

### Not built or not checked

- macOS's L2TP client chooses its own IKEv1 proposals, which may include 3DES, SHA-1 and MODP-1024. `legacyCrypto` neither narrows nor widens them.
- Whether the user options carry the password and shared secret as assumed, and what the extended status's device causes mean. A wrong shared secret may read as `peerUnreachable` and be retried.
- Whether ESP from macOS's IPsec needs more than the ESP pass, for example when NAT moves it to UDP 4500.
- charon's `control-log` texts are classified as on Linux (strongSwan 5.9).
- Sleep and wake, and network changes beyond re-pointing the server route.
