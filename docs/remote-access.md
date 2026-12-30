# IKEv2, L2TP, PPTP, SSTP and OpenConnect

One engine per platform runs these protocols under the same controller, guard, routing and DNS handling as WireGuard and OpenVPN ([ARCHITECTURE.md](ARCHITECTURE.md)). Linux and Windows are qualified against a lab server ([below](#qualification)). On macOS, CI connects IKEv2, PPTP and AnyConnect to test servers on the same machine; L2TP and SSTP have never reached a server there. Phones have never reached a server.

| | Linux | Windows | macOS | Android | iOS |
|---|---|---|---|---|---|
| IKEv2 | private strongSwan `charon-systemd` | RAS | bundled strongSwan charon | [Android's client](android.md#ikev2), from Android 14 | – |
| L2TP/IPsec | strongSwan + `xl2tpd` + `pppd` | RAS | System Configuration | – | – |
| PPTP | `pppd` + `pptp` | RAS | `crates/pptp` on a utun | – | – |
| SSTP | [`crates/sstp`](#sstp-client) on a TUN | RAS | [`crates/sstp`](#sstp-client) on a utun | [`crates/sstp`](android.md#sstp) | [`crates/sstp`](ios.md#trust) |
| AnyConnect (also ocserv), GlobalProtect, Fortinet SSL VPN | [`openconnect`](#openconnect) as its own user | [Bundled helper](#helper-on-windows-and-macos) over Wintun | [Bundled helper](#helper-on-windows-and-macos) on a utun | – | – |

Tests: `cargo test -p mastervpn-service remote`; pure parts in `crates/service/src/remote_access_{windows,macos}.rs`.

## Qualification

`scripts/linux/remote-access-peer.sh up` starts IKEv2 (EAP-MSCHAPv2, certificate, PSK), L2TP/IPsec, PPTP, SSTP (`sstp-peer.py`) and AnyConnect (`ocserv`, and `anyconnect-sso-peer.py` for the browser sign-in and for what ocserv cannot be made to do) servers with an "inside" page, large file and DNS, and an "internet" page that echoes the client's source address. WireGuard and OpenVPN servers run beside them. In VM mode a second OpenVPN server (UDP 1195, `openvpn-sign-in-peer.py`) holds each client for a web sign-in; its page is `sign-in.lab.test`, 203.0.113.20. Namespace mode (default) is for a Linux client VM; `RA_MODE=vm` runs the servers on a second VM, for a Windows client. Its other commands serve the cases: `outage on|off` drops only the VPN carriers, `nat on|off` makes the servers see the client as behind a NAT router (needs `conntrack`), `rekey NAME`, `spis`, `ocserv NAME restart`; in namespace mode `router on|off` puts a NAT router with two uplinks before the client, `uplink a|b v4|v6|dual|none [HOST]` chooses one, and `wg-peer` makes the WireGuard server forget the client; `mppe 128|40|none` sets what the PPTP server takes; `sign-in expect SECONDS|hold SECONDS|approve|refuse|state` (VM mode) drives the web sign-in; `compression cstp|dtls|off` makes the AnyConnect server on 4452 force compression, and `hang-up` drops its connection. `files` lists what a server VM needs; for AnyConnect it also needs `ocserv python3-cryptography`, with `ocserv.service`, `ocserv.socket` and `dnsmasq.service` disabled. `name ADDRESS` sets what its DNS servers answer for `vpn.lab.test`; on Linux the harness points systemd-resolved at them for `lab.test` while a case connects by name. Run only in disposable VMs.

- Linux: `scripts/linux/remote-access-smoke.py`, as root.
- Windows: `scripts/windows/remote-access-smoke.py`, as LocalSystem (it imports the lab CA into the machine's roots and a hosts line for the server name, and reaches the server VM over SSH).

Cases per protocol, each ending with a check that nothing of the session remains. On Linux a failed one leaves the addresses, routes, SAs, guard, counters, logs and some packets of both ends in `/var/tmp/mastervpn-lab/logs`:

- `connect`, `full`: split and full tunnel. The inside page arrives through the tunnel, the internet page shows the expected exit, and a capture shows name lookups only at the tunnel's resolver (Linux: port 53 and 853 on the underlay links; Windows: 53, 853, 5353 and 5355 on every adapter, and at the server).
- `wrong-secret`, `wrong-psk`, `untrusted-ca`: `authenticationRejected` or `certificateRejected`.
- `other-name` (SSTP, AnyConnect): a trusted certificate for another name is `certificateRejected`. `revocation` (Windows): so is one whose revocation list cannot be fetched.
- `pin`, `sha1-only` (SSTP on Linux): a pinned certificate connects without a CA and another one is refused; a server with only the SHA-1 crypto binding is `unsupportedConfiguration`.
- `relay` (SSTP): a relay with its own valid certificate for the server's name gets no tunnel: it rewrites the crypto binding for the real server, which refuses its MAC.
- `permit` (Windows), `leak` (Linux) (SSTP, AnyConnect): another program cannot reach the server's ports outside a full tunnel without local network access; on Linux a capture shows only packets from the ports of the VPN's own connections leaving: for AnyConnect one TLS connection, and with `anyconnect-dtls` also one DTLS flow to UDP 443, which may leave TLS silent.
- `server-down`: full tunnel, then the server stops answering while the direct path stays open. Nothing leaves outside the tunnel, protection stays on, traffic returns.
- `disconnect-while-connecting`.
- `controller-crash` (Windows `service-crash`): full tunnel, then the controller is killed. Nothing leaves outside the tunnel while it is down or recovering; Disconnect cleans up.
- `ipv6-block`: selected IPv6 is blocked while connected and works again after Disconnect.
- `transfer`: an 8 MiB download arrives whole.
- `rekey` (IKEv2, L2TP): the server rekeys; the session stays connected and traffic continues.
- `--nat` repeats connect, full, server-down, transfer and rekey for the IPsec protocols and requires ESP in UDP 4500.
- `far-server` (Windows, and SSTP and AnyConnect on Linux; `far-server-v6` for WireGuard and OpenVPN): full tunnel to the servers on an address behind the lab gateway (198.18.0.2, 2001:db8:98::2), which the tunnel's own routes cover, so the carriers pass only through the guard's server permit. Each server answers on that address too.
- `attached-server` (Windows): full tunnel without local network access to the server on this computer's own network. The inside and internet pages and names arrive through the tunnel, this computer's address has no route on it, and only packets to the server leave on the lab card.
- `neighbour`: a host of the attached network sends packets to the tunnel's address through this computer's own. Linux: echo requests, TCP and ARP or neighbour solicitations, IPv4 and IPv6, on a split and a full tunnel; none is answered, to it or into the tunnel, while the link still learns who has this computer's own address. Windows: no interface has `WeakHostReceive` on, and a listening program is reached at the lab card's address only, also after both interfaces are set to weak-host receive and send.
- `uplink-source` (Linux): with a full tunnel, a TCP connection and a UDP socket on the uplink's address from before the session, and a connection made from it during the session, are refused within two seconds; a capture on the tunnel's link shows no packet with that address, IPv4 and IPv6. A neighbour that connects to a container's published port from an address routed into the tunnel gets no answer: the capture shows none from the uplink's address, `sources_dropped` counts it, and what the container sends from its own address does enter the tunnel. In split mode, what a TCP and a UDP socket on the tunnel's address send to a host of the attached network does not reach the link, not even as an ARP or neighbour request, and `addresses_dropped` counts it.
- `router-advertisement`, `inbound`, `probe-during-connect` (Linux): the server's advertisements change no address or route; nothing it opens reaches this computer; packets for the tunnel's address from the attached network are dropped while it connects.
- `router-advertisement-allowed`, `inbound-allowed`, `inbound-shared-address` (Linux): with `allowIncoming` the server reaches a listening program over TCP and UDP and its pings are answered, but not a container's port that NAT publishes on the tunnel's address; an ICMP error about an answer arrives, and a session whose address another link has too ends; its advertisements still change nothing.
- `path-mtu-hints` (Linux, WireGuard and IKEv2): with 256 selected networks that do not join into fewer routes, ICMP from the server reports a smaller path MTU for 40 destinations, which the kernel lists as 10240 route exceptions, more than the 8192 routes a check reads. The session stays, and Disconnect leaves nothing.
- `ipv6-only` (WireGuard, OpenVPN on Linux): everything selected, a tunnel that carries only IPv6, an IPv4 uplink and `rp_filter=2`. It connects and the kernel's source check drops nothing; IPv4 TCP and UDP fail within a second; a ping bound to the uplink and packets forwarded for a neighbour reach neither the uplink nor the tunnel. WireGuard with `rp_filter=1` is refused.
- `split-dns`, `split-dns-full`, `split-dns-v6`, `split-dns-map` (Linux): the VPN's names are asked only at its resolver, the network's only there and the rest as the map says, with a resolver inside the tunnel's network, behind a host route, or on IPv6. Captures on both exits, and DNS that programs send themselves is blocked. `network-resolver`: a full tunnel without split DNS, whose routes lead to the network's resolver through the tunnel; no link carries a packet to it, nor loopback one to this computer's own address, which the network names too, the VPN's resolver answers, and a name that does not exist fails within a second. `resolver-restart`: a full and a split-DNS session outlive a restart of systemd-resolved, and names resolve again within 20 s without a packet to the network's resolver in a full tunnel; one frozen for 15 s ends no session; with it stopped the session ends blocked and Disconnect leaves nothing, as it does in a controller killed before the restart, and within 40 s while resolved is frozen. `plain-resolv-conf`: without systemd-resolved the session refuses and blocks.
- `router-full`, `router-full-v6` (Linux): full tunnel through a NAT router to a server on a far network, IPv6 inside too. Only the carrier leaves, IPsec in UDP 4500; packets of the full MTU, or of the smaller one the engine names, and fragments arrive; neither that answer nor a rekey interrupts.
- `roam-uplink`, `roam-same-link`, `roam-to-v6`, `roam-out-of-reach`, `link-down-3s`, `-30s`, `-75s` (Linux): another uplink, families, gateway or address, or none for a while. WireGuard stays connected through up to 30 s; the others may reconnect; out of retries, the session blocks. Nothing leaves either uplink meanwhile.
- `resume`, `resume-changed`, `resume-lockdown`, `clock-jump` (Linux): the controller is frozen, or the clock jumps 8 h. That stands in for sleep as the controller sees it, not for what the kernel does. `suspend` (needs `--suspend`) puts the VM to sleep, if its clock wakes it in the kernel's own suspend test.
- `gateway-change` (Windows): learned direct routes follow the network's new gateway. `os-doh`, `os-doh-split`, `os-doh-lan` (full tunnel with local network access), `os-doh-tunnel`: Windows' own DNS over HTTPS leaves only through the tunnel.
- `no-encryption`, `weak-encryption` (PPTP on Linux): a server without MPPE, or with 40 bits only, is `unsupportedConfiguration`.
- AnyConnect on Linux ([`openconnect_cases.py`](../scripts/linux/openconnect_cases.py)):
  - `one-time-code`: a wrong code is refused, a right one connects and is never sent again. `group`: the profile's group is used, and one the user is not in is refused.
  - `pushed-routes`, `hostile-pushes`: routes the server adds or leaves out, hundreds of them, an overlong domain and a banner change nothing; a DTLS port other than 443 stays closed.
  - `refused-once`: a server that refuses the password in the words of a lost connection, falls silent or hangs up sees one sign-in. `extra-field`: a text field of the server's own gets the one-time code or ends the attempt, never the password.
  - `system-trust`, `public-key-pin`, `tls-floor`: an untrusted certificate is refused without a question; a pinned key connects without a CA and another is refused; only TLS 1.2 and 1.3 with AEAD ciphers, forward secrecy and no SHA-1 are offered, and a server with only TLS_RSA suites or SHA-1 signatures is refused.
  - `helper`: `openconnect` and its relay run as their own user with no capability, hold no TUN and show no credential in their command lines.
  - `confinement`: with split routing, connected and while reconnecting, a program of the helper's user reaches nothing outside the tunnel, inside it or on loopback, and its packets are counted; another user's pass.
  - `server-silent` (also DTLS): an idle session stays connected; a silent server shows as reconnecting within 90 s, nothing leaks, and the same `openconnect` comes back without a sign-in.
  - `server-restart`: the server forgets its sessions; nothing leaks and a password signs in again.
  - `browser-sign-in`: the page is out of reach until the user opens it, a stray request and another attempt's token do not sign in, the right one does, and the window closes.
  - `terms-shown`: what the server set for the session is shown. `compression-forced`: a server that switches compression on at the first connection, at a reconnect or for DTLS ends the session. `compressing-server`: an ocserv set to compress connects without it.
- AnyConnect on Windows ([`anyconnect_cases.py`](../scripts/windows/anyconnect_cases.py)): `helper` (account, filters, mitigations, nothing left), `confinement` (a program with the helper's token reaches loopback alone, and the server's port only from the helper's path), `mtu`, `group`, `tls-only`, `hostile-pushes`, `system-trust`, `refused-once`, `server-silent` (as on Linux), `server-restart`, `compression-forced`, `helper-crash`, `altered-install`, `browser-sign-in`. Skipped while the service does not offer AnyConnect.
- `sign-in-*` (Windows, OpenVPN; [`sign_in_cases.py`](../scripts/windows/sign_in_cases.py)): the page is out of reach until the user opens it, then it alone is reachable. The window closes on success, refusal, deadline, Disconnect and a killed service, also with lockdown on. `sign-in-resume` prints whether a suspended service leaves the page reachable after the deadline. Skipped while the service does not report `webSignIn`.

Windows passes every case, `--nat` included; IKEv2 certificate and PSK are refused up front. Linux passes every case too, but `suspend`, which has [not yet run](development.md#privileged-tests-in-a-disposable-vm), and OpenVPN over TCP, which the lab peer does not serve. Not covered: GlobalProtect and Fortinet, which have no free server; a hardware NAT router, the installer and the desktop app (the harnesses drive the controller).

### Independent servers

What answers in the lab, and what does not come from this repository:

| Protocol | `remote-access-peer.sh` | Beside it |
| --- | --- | --- |
| IKEv2, L2TP/IPsec | strongSwan, xl2tpd, pppd: also the client's own on Linux | MikroTik CHR |
| PPTP | pptpd and pppd | MikroTik CHR |
| SSTP | `sstp-peer.py`, ours | MikroTik CHR |
| AnyConnect | ocserv; the browser sign-in and forced compression, ours | |
| WireGuard | The Linux kernel, also the client's own on Linux | MikroTik CHR |
| OpenVPN | OpenVPN 2 over UDP | MikroTik CHR, over UDP and TCP |
| Router | A Linux namespace with the PPTP helper | OpenWrt with its default firewall, without that helper |

[`independent-peer.py`](../scripts/linux/independent-peer.py) starts CHR (`--server chr`) and OpenWrt (`--router openwrt`) in the lab's place: under QEMU for a Linux client, as VirtualBox VMs ([`router-vms.py`](../scripts/windows/router-vms.py)) for a Windows one. Both `remote-access-smoke.py` take the same two options and run the same cases. Images are pinned by version and by the vendor's SHA-256, and another file is refused. Not yet run.

- What RouterOS or OpenWrt cannot do is one table, `LIMITS` in [`independent_servers.py`](../scripts/linux/independent_servers.py); those cases print SKIP with the reason.
- CHR's free licence sends at most 1 Mbit/s per card, so `transfer` takes 1 MiB there and says nothing about speed.
- RouterOS signs EAP users in through RADIUS only; FreeRADIUS runs on the inside for it. It has no command to rekey: for `rekey` phase 2 lives 3 minutes.
- RouterOS refuses SSH logins for minutes after some 20 close together, with `Permission denied`. All commands of `independent-peer.py` therefore share one connection, which `down` ends.
- `tls-versions` (SSTP): TLS 1.2 alone, then 1.3 alone; needs a RouterOS with TLS 1.3, which the pinned one is not. Its SSTP and OpenVPN servers take TLS 1.2 alone. It gives IKEv2 clients IPv4 only. RouterOS's log of every case is kept; for SSTP the run prints its lines on TLS and the crypto binding.
- With OpenWrt: `gre-through-nat` (PPTP) records whether a session comes up and that nothing leaks; `hairpin`: the server is on the client's own network behind OpenWrt's outer address; `small-path`: a 1400-byte line, with MSS clamping and without; `nat-rebind`: OpenWrt forgets a UDP flow after 10 s and gives it another port. Its IPv6 prefixes are routed to it statically, not delegated by DHCPv6.

Windows Server RRAS is not available in this lab. It would add what CHR cannot: Microsoft's own SSTP and IKEv2 servers, the reference for the crypto binding and for Windows' proposals, and EAP through NPS. An evaluation VM needs 32 GB of disk at least, besides its ISO.

## Profiles

A JSON document, written by **Add server** in the import dialog; strongSwan `.sswan` files of type `ikev2-eap` are also read. Their routing, app, proxy and keepalive settings, `certreq`, the EAP sign-in and a revocation check turned off are listed as ignored in the import; `remote.revocation.crl`, `ocsp` or `strict` set to true and any unknown setting are refused by name.

```json
{ "format": "mastervpn-remote-access", "version": 1,
  "protocol": "IKEv2",
  "server": "vpn.example.com", "dnsServers": [], "mtu": null, "legacyCrypto": false,
  "ikev2": { "auth": "eapMschapv2", "remoteId": null, "localId": null,
             "caCertificates": [], "clientCertificate": null, "clientKey": null, "psk": null,
             "ikeProposals": [], "espProposals": [] } }
```

- `protocol` is `IKEv2`, `L2TP` (adds `"l2tp": { "psk": "…" }`), `PPTP` or `SSTP` (may add `"sstp": { "port": 443, "caCertificates": [], "certificateSha256": null }`), or `AnyConnect`, `GlobalProtect` or `Fortinet` with the [`openconnect` section](#openconnect-profiles). Usernames and passwords are entered at Connect, never stored here.
- IKEv2 authenticates the server by certificate (with EAP-MSCHAPv2 or a client certificate), or both sides by pre-shared key. `remoteId` defaults to the server name; `%any`, wildcards, address networks and ranges, and typed or hexadecimal forms that can hide one (`{1}:`, `fqdn:#…`) are refused. With `caCertificates`, only those authorities vouch; without, the system's. Revocation is not checked: strongSwan (Linux, macOS) runs without a plugin that fetches revocation lists or OCSP answers.
- L2TP, PPTP and SSTP need an IPv4 server and carry IPv4 only; selected IPv6 is blocked. PPP uses MS-CHAPv2 only. PPTP requires 128-bit MPPE, is tagged **Insecure**, and needs the legacy-crypto consent.
- SSTP proves the server by a certificate for its name, or address when it has no name, against the system's trusted roots. `caCertificates` replaces those roots. `certificateSha256`, the SHA-256 of the whole certificate, replaces the chain and the dates: only that certificate is accepted, and it must still name the server. Both together are refused, and Windows refuses either (**Windows roots only**). No setting names a proxy or turns a check off.
- `legacyCrypto` (consent at import) adds 3DES and MODP-1024. DES, MODP-768 and below, Blowfish, CAST, MD5, null and any algorithm the app does not list are always refused, and so is a proposal without both encryption and integrity, for IKE and ESP alike. It covers only proposals MasterVPN writes (Linux, IKEv2 on macOS); Windows and macOS L2TP choose their own and may use 3DES, SHA-1 and MODP-1024.

### OpenConnect profiles

```json
"openconnect": { "port": 443, "path": "staff", "authGroup": "Employees",
                 "signIn": "password", "clientCertificate": null, "clientKey": null,
                 "caCertificates": [], "publicKeyPin": null, "signInSites": [], "dtls": false }
```

- `signIn` is `password`, `passwordAndCode`, or for AnyConnect also `certificate` or `browser`. The one-time code is typed at Connect and sent once.
- `path` and `authGroup` are AnyConnect's: the path of the address, which some servers use to choose a group, and the choice in the server's list. A server with several groups needs `authGroup`.
- The server is proven by a certificate for its name against the system's authorities, or the profile's `caCertificates` in their place. `publicKeyPin` (`pin-sha256:` and the base64 SHA-256 of the public key) replaces chain, name and dates: only that key is accepted. Both together are refused.
- `dtls` (AnyConnect) lets the tunnel use DTLS on UDP 443 too. It needs the legacy-crypto consent, given at import or by turning it on in an edit, because the server alone chooses the DTLS cipher ([accepted risk](security.md#accepted-risks)). GlobalProtect and Fortinet run over TLS alone, and so does AnyConnect on Windows and macOS, whatever the profile says; the controller logs that, and the app offers DTLS on Linux only.
- GlobalProtect connects to a gateway, not a portal. It and Fortinet are tagged **Untested**, as is the browser sign-in.
- AnyConnect `.xml` and NetworkManager files are not read.

`RemoteAccessProfile::unsupported_on` (`crates/core/src/remote_access/mod.rs`) decides what each platform runs; the desktop tags the rest **Unavailable** and the controller refuses them.

## Linux

A protocol is offered when its helpers are installed and root-owned, checked again for each status request:

| Protocol | Helpers | Packages |
| --- | --- | --- |
| IKEv2 | `charon-systemd`, EAP plugins `eap-mschapv2` and `eap-identity` | `charon-systemd libstrongswan-standard-plugins libstrongswan-extra-plugins libcharon-extauth-plugins libcharon-extra-plugins` |
| L2TP | `charon-systemd`, `xl2tpd`, `pppd` | `charon-systemd libstrongswan-standard-plugins libstrongswan-extra-plugins xl2tpd ppp` |
| PPTP | `pppd`, `pptp` | `ppp pptp-linux` |
| SSTP | none | none |
| AnyConnect, GlobalProtect, Fortinet | `openconnect` 9.1 or newer built with GnuTLS, and the user `mastervpn-openconnect`, which the package creates | `openconnect` |

The package only suggests them. For a protocol whose packages are missing, the app shows a command that installs them, then stops and disables the `strongswan` and `xl2tpd` services, which those packages start and MasterVPN does not use (and clears the `failed` state xl2tpd leaves when stopped). A helper that is installed but fails the ownership check is named by its path, and so is an `openconnect` that is too old or built without GnuTLS.

Session files live in `/run/mastervpn/remote-access/s<session>`; `/usr/lib/mastervpn/remote-hook` reports addresses and DNS.

- **IKEv2.** xfrm interface `mvpi…` with ID *M*; a private charon with its own VICI socket and ports, no routes, virtual IPs or `resolve` plugin, socket mark *M*. It ignores network events (`roam_events = no`), because it would look for a new path through the tunnel; a lost path is found by dead peer detection: a check after 10 s of silence, given up after about 24 s, then a reconnect. Credentials load over VICI only.
- **L2TP.** charon's IKEv1 transport SA for UDP 1701; private `xl2tpd` (accepts no incoming tunnel, and tells the server the name `localhost`) runs `pppd` on `mvpp…`.
- **PPTP.** `pppd` with `pty "pptp <server> --nolaunchpppd"` and `require-mppe-128`.
- **SSTP.** The [client](#sstp-client) runs as a thread of the controller on TUN `mvpp…`, which goes with the controller and stays until it stops the attempt, also after the call has ended. It trusts `/etc/ssl/certs/ca-certificates.crt` unless the profile says otherwise. Its socket carries mark *M*.
- **Guard** additions to the [Linux guard](linux-controller.md): L2TP and PPTP packets to the server are marked to route off-tunnel; L2TP UDP 1701 leaves only through `ipsec out reqid M`, and `l2tp-clear` drops it otherwise. SSTP adds only an accept for root's marked TCP to the server's address and port, so other programs' connections there stay in the tunnel. OpenConnect: [below](#openconnect).
- **Recovery.** Helpers are stopped only if PID and start time match the journal; IPsec state and policies for request ID *M* are removed.

A wrong L2TP pre-shared key looks like an unreachable server (IKEv1 gives no reason), so it is retried and never connects. After a controller crash the restarted controller keeps protection on and shows `cleanupIncomplete` until the user presses Disconnect.

Open: AppArmor under `NoNewPrivileges=yes`; PPTP conntrack helper not loaded.

## OpenConnect

This is the Linux engine; [Windows and macOS](#helper-on-windows-and-macos) run a helper of ours on the same library.

`openconnect` parses everything these servers send, so it runs apart from the controller, one process per attempt, as the user `mastervpn-openconnect` with no capability, no supplementary group and `no_new_privs`. Code: `wireguard/remote/openconnect.rs`, `openconnect_report.rs`; what is read from it: `crates/core/src/remote_access/openconnect.rs`.

- **Started with** options in a sealed memory file, and the certificate, key and authorities in others; the password and code go through its standard input. Its command line holds only the server's address and path. `--non-inter` makes it fail where it would ask, an untrusted certificate included. `--resolve` pins the approved address.
- **TUN.** The controller creates it (`mvpp…`) and keeps it until it stops the attempt, also after `openconnect` has ended. With `--script-tun`, `openconnect` hands packets to `/usr/lib/mastervpn/openconnect-report`, the controller's own binary under another name and the same user, which relays them over a socket the controller opened. Neither ever holds the TUN or changes the network.
- **Report.** The relay's first message says what the server assigned: at most 16 KiB, addresses, MTU, at most 8 DNS servers and the usual number of domains. The controller checks it as untrusted. Pushed routes are counted, never applied: the user's selection decides, and a family the server gives no route for is blocked. A proxy script is ignored, and of a banner only the length is logged.
- **Guard and routing.** Accepts only that user's packets to the pinned address, on the profile's TCP port, and on UDP 443 when the profile turns DTLS on. A policy rule for that user and address routes them outside the tunnel. A server that names another DTLS port, or another host, is not followed.
- **TLS** 1.2 or 1.3 with AEAD ciphers, forward secrecy and RSA and DH of at least 2048 bits, and no SHA-1 signature, set by a GnuTLS priority string. It does not bind DTLS, where `openconnect` takes the cipher the server names; so DTLS is off by default. Revocation is not checked.
- **Compression and HTTP sign-in.** Neither is offered. A server that switches compression on anyway ends the session as `unsupportedConfiguration` when the controller next reads the program's output, so a few packets may have passed. The controller sees it in the server's `X-CSTP-` and `X-DTLS-` terms, which `verbose` shows; an AnyConnect connection that shows no terms ends the same way. A later `openconnect` that still shows terms but words the compression ones differently would not be noticed.
- **Sign-in.** Forms get the user name, the password, one code, then nothing: a server that asks for more ends the attempt as `authenticationRejected`. The program answers by order, not by field name, so a server can receive the code in a field of its choice. Answers bound to field names (`--form-entry`) would be sent again each time a form comes back. A server that wants to inspect this computer (host scan) is refused.
- **Sessions.** One ends after 23 hours, for new keys, and connects again with the guard kept; after a one-time code or browser sign-in the user signs in again. SSTP does the same. The cookie stays in the process, which uses it to reconnect to a lost server by itself. A server is lost 60 to 75 s after its last packet, which dead peer detection asks for every 30 s, or when a new connection to it fails. The controller learns this from `openconnect`'s fixed messages and shows `reconnecting`, with the guard and the checks unchanged, until `openconnect` says it is back. It gives up after three attempts with pauses of 30 s in all; an attempt that gets no answer lasts as long as the system tries to connect. After that a password or certificate signs in again as an ordinary retry; a code or a browser sign-in ends the session, with protection kept. Those two never connect automatically.
- **Errors.** Its output is read with fixed bounds, matched to fixed phrases and dropped. Its standard error also holds text of the server's, so the phrases for an unreachable server or a failed handshake count only while its standard output shows no completed TLS handshake. After one, an attempt that ends or stays silent for 45 s without a tunnel is final: `authenticationRejected`, or another cause that is not retried. Once the tunnel was up, its end is `transport`.

**Browser sign-in** is AnyConnect's external-browser form. The page follows the rules of OpenVPN's [web sign-in](openvpn-import.md#web-sign-in) and uses the same [window](linux-controller.md#web-sign-in), at most 5 minutes. The browser returns the result to `openconnect` on `[::1]:29786`. It is encrypted to a key made for that attempt, so another program can neither read it nor use it elsewhere; a forged one ends the attempt. A sign-in that only works in an embedded browser is refused as `signInUnsupported`, as are GlobalProtect's and Fortinet's SAML.

Before the tunnel is up the network sees the server's name in the TLS handshake. The proven server also learns the version of `openconnect` and that this is Linux and on which kind of processor (32 or 64 bits). Where the protocol has a field for this computer's name, it gets `localhost`; no hardware address, serial number or local address is sent.

Open: GlobalProtect and Fortinet.

### Helper on Windows and macOS

[`helpers/openconnect`](../helpers/openconnect/README.md) links a patched libopenconnect 9.21 ([source](dependencies.md#openconnect-helper-windows-macos)). It runs one attempt, without privileges, and never holds the tunnel's device: the controller owns that and passes packets on after a check. Code: `crates/core/src/remote_access/openconnect/channel.rs` and `openconnect_session.rs` for both, `windows/openconnect.rs`, `macos/remote/openconnect.rs`.

- **Confinement.** Windows: the service `MasterVPNOpenConnect` under its own virtual account, in a job of one process and 256 MiB ([packaging](windows.md#packaging)). macOS: the user `_mastervpnoc` ([packaging](macos.md#packaging)). Neither has a system-call filter ([accepted risk](security.md#accepted-risks)).
- **Channel.** Two pipes on Windows, socket pairs on macOS; `channel.h` is the specification. The controller sends options and secrets once. The helper reports that the server is proven, then what it assigned, when it loses the server and has it back, and at the end why it ended.
- **Checks.** Both ways a packet must be whole, of a family the tunnel carries, within the MTU (at most 1400; IPv6 needs 1280), and carry the tunnel's own address on this side. A second report ends the session.
- **Server.** As on Linux, and with a CA or the system's authorities the certificate must allow server use. The system's authorities are the machine's root store on Windows, `/etc/ssl/cert.pem` on macOS and not the Keychain. TLS only.
- **Sign-in.** The helper answers fields by name and type; a form with a field it does not know is refused before anything is sent. A group must match a whole label or an exact name. Without port 29786 a browser sign-in ends as `signInUnsupported`.
- **Compression** that the server switches on unasked ends the session in the helper, also at a reconnect, as `unsupportedConfiguration`.
- **End.** Disconnect gives the helper 3 s to log out, then it is killed. After a server was reached, an attempt without a tunnel is final, as on Linux.

## SSTP client

`crates/sstp` is a sans-IO client for [MS-SSTP] revision 21.0 on the PPP of `crates/pptp`; `crates/service/src/sstp.rs` drives it on Linux, macOS and phones. Its tests run the whole client on loopback against its own server role, without privileges.

- **TLS** 1.2 or 1.3 with rustls' default suites, to the pinned address. The certificate must carry the server name entered (a DNS or IP subject alternative name; a common name alone is refused) and allow server use. Revocation is not checked. No session is resumed.
- **Call.** The HTTPS request must be answered with status 200 (no redirect, no sign-in), then Call Connect with SHA-256; a server that offers only SHA-1 is refused before the sign-in.
- **Before the tunnel is up** the network sees the server's name in the TLS handshake (none when the profile has an address), and the proven server gets one HTTP request: the fixed SSTP path, its own name, a fixed length and a random call ID.
- **PPP** inside TLS: MS-CHAPv2 only, with the server's proof checked; CCP and MPPE are refused.
- **Crypto binding.** The MPPE keys of the sign-in sign the certificate this side saw, right after the sign-in and before any address. A server that saw another certificate refuses the call, reported as `certificateRejected`.
- **Bounds.** 8 KiB and 64 lines of HTTP reply, 4095 bytes a packet; unknown, repeated or out-of-order messages end the call. 10 s to connect, 15 s for TLS, 20 s for each answer; a silent server is dropped after three unanswered PPP echoes, 10 s apart.

## Windows

RAS runs IKEv2, L2TP, PPTP and SSTP, so they are always offered; the others need the [helper](#helper-on-windows-and-macos). Code: `windows/remote.rs`, `windows/ras.rs`.

- Each attempt writes `%ProgramData%\MasterVPN\ras\session.pbk` with one entry and dials it with `RasDialW`: one protocol, maximum encryption, never the remote default gateway, no stored credentials.
- IKEv2 dials the server identity, which must be the profile's server name (the certificate's) and needs the lookup approval; the name is pinned in the hosts file (`# MasterVPN session`) for the session. L2TP and PPTP dial the IPv4 address.
- SSTP dials the server as written, with its port unless that is 443. A name is looked up once with approval and pinned in the hosts file as for IKEv2, so Windows connects to the pinned address and checks the certificate against the name. Before the tunnel is up the network sees that name in the TLS handshake; the MS-CHAPv2 sign-in is inside TLS, and its keys sign the certificate Windows saw (crypto binding), which lets the server refuse a relayed call.
- Windows also requires SSTP certificates to pass a revocation check, and MasterVPN never sets `NoCertRevocationCheck`. The guard blocks DNS and, in a full tunnel, the fetch of a revocation list, so a server certificate whose revocation data Windows has not cached is refused as `certificateRejected` (`0x80092013` in the log).
- Not available: IKEv2 certificate or PSK sign-in, own CAs for IKEv2 or SSTP (the server certificate must chain to a root in Windows' machine store), chosen proposals, legacy crypto, local ID. Windows' IKEv2 offers only 3DES or AES-256 with SHA-1 or SHA-2 and MODP-1024, so the server must accept those.
- Connect arms the [WFP guard](windows.md#traffic-guard-wfp), dials, polls for up to 45 s, finds the PPP interface, sets DNS (none fails as `dnsMissing`), routes the selection with the server carved out, then permits it. RAS errors map to failure codes in `remote_access_windows.rs`.
- A RAS connection outlives the service; at start one from the phonebook is recovered as a failed session: its traffic is blocked, and Disconnect hangs it up.

RAS answers `ERROR_INVALID_HANDLE` for a moment after an asynchronous dial starts, so that answer counts as a failure only after 3 s. A failed EAP-MSCHAPv2 login ends as RAS error 645, reported as `authenticationRejected` for IKEv2 only. When a server vanishes, Windows can remove the connection's routes before RAS reports the drop: a check that finds them missing watches the connection for 6 s and reports `transport` (retried) if it drops, `policyVerificationFailed` if it stays. Windows notices a dead L2TP or PPTP peer slowly: a short outage can pass with the session still `connected`, with protection on and no leak.

Open: Defender reports on hosts-file changes; IKEv2 servers that refuse Windows' algorithms cannot be reached. SSTP: which certificates pass the revocation check; Windows chooses the TLS version (the lab server refuses less than 1.2 and logs the one agreed); a system-wide proxy, which the guard blocks.

## macOS

L2TP, PPTP and SSTP are offered on every Mac; IKEv2 only with the bundled charon installed, AnyConnect, GlobalProtect and Fortinet only with the [helper](#helper-on-windows-and-macos). Code: `macos/remote.rs`, `macos/remote/`.

- **IKEv2.** Package component `com.mastervpn.strongswan` (strongSwan 6.2.0 with `kernel-libipsec`, `kernel-pfroute`, `vici`, `eap-mschapv2`, static OpenSSL 3.5.10) at `/Library/PrivilegedHelperTools/mastervpn-charon`. Utun MTU from the profile or 1400. kernel-libipsec routes the traffic selectors itself, so the CHILD_SA proposes only the selection; the server is routed via the physical default route first.
- **L2TP.** A System Configuration service `MasterVPN L2TP`, MS-CHAPv2, `OverridePrimary = 0`. Secrets go only into `SCNetworkConnectionStart` options; without `linger`, it stops if the controller dies.
- **PPTP.** macOS dropped PPTP, so `crates/pptp` implements the client: the RFC 2637 control connection and GRE, LCP, MS-CHAPv2 with the server's proof checked, stateless MPPE-128 only, and IPCP with DNS. It is sans-IO and tested against RFC 2759 and 3079 vectors and its own server role. One thread in the controller (`macos/remote/pptp.rs`) drives it over TCP 1723, a raw GRE socket and a utun it creates, which stays until the controller stops the attempt. The server is routed via the physical default route first; IPv4 only.
- **SSTP.** macOS never had SSTP. The [client](#sstp-client) runs as a thread of the controller on a utun, trusts `/etc/ssl/cert.pem` unless the profile says otherwise, and routes the server as PPTP does.
- **Guard.** The [macOS anchor](macos.md#guard) passes UDP 500 and 4500 to the server; L2TP adds UDP 1701 and ESP; PPTP passes only TCP 1723 and GRE; SSTP only its TCP port, as do the helper's protocols, for its user alone.
- **Names.** Name rules, split DNS and Block app DNS run the [shared forwarder](macos.md#names) on the link. IKEv2 carries only its selectors, so a tunnel-ruled address outside the selection is held, and a map of names only is refused.
- **Recovery.** `remote-access.json` records charon's PID and start time, the session directory and the L2TP service ID; Disconnect and `macos-restore-networking` remove them. A left OpenConnect helper is found by its user.

Open: IKEv2 against a server on another host; PPTP on a Mac against a real server (pptpd, Windows RRAS, MikroTik) and through NAT, where GRE often fails; SSTP, which has not run on a Mac at all; macOS L2TP picks its own IKEv1 proposals; whether the start options carry the secrets (a wrong shared secret may read as `peerUnreachable`); ESP behind NAT; sleep and wake.
