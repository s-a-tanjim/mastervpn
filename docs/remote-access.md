# IKEv2, L2TP and PPTP

One engine per platform runs the three protocols under the same controller, guard, routing and DNS handling as WireGuard and OpenVPN ([ARCHITECTURE.md](ARCHITECTURE.md)). No engine has reached a server yet; open questions are listed per platform.

| | Linux | Windows | macOS |
|---|---|---|---|
| IKEv2 | private strongSwan `charon-systemd` | RAS | bundled strongSwan charon |
| L2TP/IPsec | strongSwan + `xl2tpd` + `pppd` | RAS | System Configuration |
| PPTP | `pppd` + `pptp` | RAS | not offered |

Tests: `cargo test -p mastervpn-service remote`; pure parts in `crates/service/src/remote_access_{windows,macos}.rs`.

## Profiles

A JSON document, written by **Add IKEv2, L2TP or PPTP** in the import dialog; strongSwan `.sswan` files of type `ikev2-eap` are also read.

```json
{ "format": "mastervpn-remote-access", "version": 1,
  "protocol": "IKEv2",
  "server": "vpn.example.com", "dnsServers": [], "mtu": null, "legacyCrypto": false,
  "ikev2": { "auth": "eapMschapv2", "remoteId": null, "localId": null,
             "caCertificates": [], "clientCertificate": null, "clientKey": null, "psk": null,
             "ikeProposals": [], "espProposals": [] } }
```

- `protocol` is `IKEv2`, `L2TP` (adds `"l2tp": { "psk": "…" }`) or `PPTP`. Usernames and passwords are entered at Connect, never stored here.
- IKEv2 authenticates the server by certificate (with EAP-MSCHAPv2 or a client certificate), or both sides by pre-shared key. `remoteId` defaults to the server name; one starting with `%` or containing `*` is refused. With `caCertificates`, only those authorities vouch; without, the system's.
- L2TP and PPTP need an IPv4 server and carry IPv4 only; selected IPv6 is blocked. PPP uses MS-CHAPv2 only. PPTP requires 128-bit MPPE, is tagged **Insecure**, and needs the legacy-crypto consent.
- `legacyCrypto` (consent at import) adds 3DES and MODP-1024. DES, MODP-768 and below, Blowfish, CAST and null are always refused. It covers only proposals MasterVPN writes (Linux, IKEv2 on macOS); Windows and macOS L2TP choose their own and may use 3DES, SHA-1 and MODP-1024.

`RemoteAccessProfile::unsupported_on` (`crates/core/src/remote_access/mod.rs`) decides what each platform runs; the desktop tags the rest **Unavailable** and the controller refuses them.

## Linux

A protocol is offered when its helpers are installed and root-owned: `charon-systemd`; for L2TP also `xl2tpd` and `pppd`; for PPTP `pppd` and `pptp`. Session files live in `/run/mastervpn/remote-access/s<session>`; `/usr/lib/mastervpn/remote-hook` reports addresses and DNS.

- **IKEv2.** xfrm interface `mvpi…` with ID *M*; a private charon with its own VICI socket and ports, no routes, virtual IPs or `resolve` plugin, socket mark *M*. Credentials load over VICI only.
- **L2TP.** charon's IKEv1 transport SA for UDP 1701; private `xl2tpd` (accepts no incoming tunnel) runs `pppd` on `mvpp…`.
- **PPTP.** `pppd` with `pty "pptp <server> --nolaunchpppd"` and `require-mppe-128`.
- **Guard** additions to the [Linux guard](linux-controller.md): L2TP and PPTP packets to the server are marked to route off-tunnel; L2TP UDP 1701 leaves only through `ipsec out reqid M`, and `l2tp-clear` drops it otherwise.
- **Recovery.** Helpers are stopped only if PID and start time match the journal; IPsec state and L2TP policies for request ID *M* are removed.

Open: no local-address pinning; failure texts unmatched against live logs; leftover IKEv2 policies after a crash; AppArmor under `NoNewPrivileges=yes`; PPTP conntrack helper not loaded.

## Windows

RAS runs all three, so they are always offered. Code: `windows/remote.rs`, `windows/ras.rs`.

- Each attempt writes `%ProgramData%\MasterVPN\ras\session.pbk` with one entry and dials it with `RasDialW`: one protocol, maximum encryption, never the remote default gateway, no stored credentials.
- IKEv2 dials the server identity, which must be the profile's server name or address; a name is pinned in the hosts file (`# MasterVPN session`) for the session. L2TP and PPTP dial the IPv4 address.
- Not available: IKEv2 certificate or PSK sign-in, own CAs, chosen proposals, legacy crypto, local ID.
- Connect arms the [WFP guard](windows.md#traffic-guard-wfp), dials, polls for up to 45 s, finds the PPP interface, sets DNS (none fails as `dnsMissing`), routes the selection with the server carved out, then permits it. RAS errors map to failure codes in `remote_access_windows.rs`.
- A RAS connection outlives the service; at start one from the phonebook is recovered.

Open: dialling a private phonebook from LocalSystem; whether IKEv2 needs an EAP configuration blob; whether ALE sees the IKE, L2TP, PPTP and GRE traffic as the permits assume; Defender reports on hosts-file changes.

## macOS

L2TP is offered on every Mac; IKEv2 only with the bundled charon installed. Code: `macos/remote.rs`, `macos/remote/`.

- **IKEv2.** Package component `com.mastervpn.strongswan` (strongSwan 5.9.14 with `kernel-libipsec`, `kernel-pfroute`, `vici`, `eap-mschapv2`, static OpenSSL 3.0.15) at `/Library/PrivilegedHelperTools/mastervpn-charon`. Utun MTU from the profile or 1400. kernel-libipsec routes the traffic selectors itself, so the CHILD_SA proposes only the selection; the server is routed via the physical default route first.
- **L2TP.** A System Configuration service `MasterVPN L2TP`, MS-CHAPv2, `OverridePrimary = 0`. Secrets go only into `SCNetworkConnectionStart` options; without `linger`, it stops if the controller dies.
- **Guard.** The [macOS anchor](macos.md#guard) passes UDP 500 and 4500 to the server; L2TP adds UDP 1701 and ESP.
- **Recovery.** `remote-access.json` records charon's PID and start time, the session directory and the L2TP service ID; Disconnect and `macos-restore-networking` remove them.

Open: `build-strongswan.sh` has never run; macOS L2TP picks its own IKEv1 proposals; whether the start options carry the secrets (a wrong shared secret may read as `peerUnreachable`); ESP behind NAT; sleep and wake.
