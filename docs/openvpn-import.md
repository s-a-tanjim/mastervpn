# OpenVPN import

Import takes `.ovpn` and `.conf` files; a file whose first non-comment line starts with `[` is read as WireGuard instead. Code and tests: `crates/core/src/openvpn/profile_*.rs`.

Import does no file access, DNS lookup or network activity. It stores a canonical form: comments removed, directives sorted and quoted, remote ports and transports explicit, `tls-version-min 1.2` added when missing, material inline. Errors name the line, the option if it is a known one, and a fixed reason, never the value. Certificates are checked locally, RSA keys below 2048 bits refused; trust path and server identity are checked by OpenVPN 3 Core when connecting. Revocation is checked only against an inline `<crl-verify>` list.

## Accepted configuration

A profile needs `client`, `dev tun`, at least one `remote`, CA material and a server certificate check (`remote-cert-tls server` or a server `remote-cert-eku`). A profile with no server check gets `remote-cert-tls server` added; the review marks it as added. Authentication is `auth-user-pass`, a certificate and key, or both. `static-challenge` needs `auth-user-pass`.

| Directive | Accepted form |
| --- | --- |
| `client`, `nobind`, `persist-key`, `persist-tun`, `auth-user-pass` | No arguments. |
| `dev` | `tun` only. |
| `proto` | `udp`, `udp4`, `udp6`, `tcp`, `tcp4`, `tcp6` or `tcp*-client`. Default UDP. |
| `remote` | Host (ASCII name, IPv4 or unbracketed IPv6), optional port (default 1194), optional transport. One to eight. |
| `remote-cert-tls` | `server` only. |
| `remote-cert-eku` | `"TLS Web Server Authentication"` or `1.3.6.1.5.5.7.3.1`. |
| `verify-x509-name` | 1–256 bytes, optional type `subject` (default), `name` (exact CN) or `name-prefix`. No wildcards. |
| `cipher` | `AES-128-GCM`, `AES-256-GCM`, `CHACHA20-POLY1305`. Legacy: also `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`. |
| `data-ciphers` | 1–3 distinct accepted ciphers separated by `:` (up to 6 with legacy). |
| `auth` | `SHA256`, `SHA384`, `SHA512`. Legacy: also `SHA1`, which `tls-auth` and AES-CBC use without `auth`. |
| `tls-version-min` | `1.2` or `1.3`. |
| `static-challenge` | Prompt of at most 1024 bytes, no control characters, then echo flag `0` or `1`. |
| `key-direction` | `0` or `1`, only with `tls-auth`. |
| `tun-mtu` | 1280–1500. A pushed `tun-mtu` replaces it, and servers from 2.6 always push theirs: 576 (1280 with IPv6) to 1600, with up to 9000 lowered to 1600. Others end the session. |
| `mssfix` | 576–1500, optionally followed by `mtu` or `fixed`. |
| `reneg-sec` | 300–43200 seconds. `0` and up to 86400 are read as 43200: Core drops a key at twice this age. |
| `server-poll-timeout` | 5–120 seconds for a whole connection attempt. |
| `ping-restart` | 20–600 seconds of silence before reconnecting. Replaces the server's value. |
| `remote-random`, `remote-random-hostname` | No arguments. The controller picks one server per session, and puts a random label before its name for the lookup. |
| `push-peer-info` | No arguments. See [client details](#client-details). |
| `comp-lzo no`, `compress`, `compress stub`, `compress stub-v2` | Framing without compression; one of them. |
| `http-proxy` | Host and port, optional sign-in. See [HTTP proxy](#http-proxy). |

- Every directive except `remote`, and every inline block, may appear once.
- Hostname remotes are stored unresolved and looked up only after approval on Connect or, for the auto-connect profile, in Settings.
- `#`/`;` comments, CRLF and a leading BOM are allowed. Arguments may be wholly single- or double-quoted; escapes are backslash, quotes, space, tab, `#`, `;`. Line continuations are rejected.
- Limits: 256 KiB per profile, 16 KiB per line, 8 tokens per line, 4096 bytes per token, 16 KiB per inline block.
- Everything else is rejected: scripts, plugins, nested configs, password files, external PKI, TAP, compression, SOCKS proxies, `fragment`, `ns-cert-type`, route and DNS directives, and unknown options.

### Ignored options

`verb`, `mute`, `float`, `route-method`, `explicit-exit-notify`, `ping`, `redirect-gateway` and `resolv-retry` are accepted with any arguments and dropped; routing is chosen in the app. Bare `mssfix` and `mssfix 0` are dropped too, keeping Core's default clamp, and so are `reneg-sec`, `server-poll-timeout` and `ping-restart` outside their ranges. The review lists what was dropped.

### HTTP proxy

`http-proxy host port [auto|auto-nct|file] [none|basic|digest]`, with TCP servers only.

- **Lookup**: the controller looks up and pins the proxy alone, and the guard permits nothing else. The server's name goes to the proxy in `CONNECT`; it is never looked up here. The server is still proven by its certificate.
- **Sign-in**: Digest. Basic needs the profile's consent (**Allow Basic proxy auth**) and is used only when the proxy does not offer Digest. NTLM is refused: it needs MD4 and DES.
- **Credentials**: entered at Connect, never read from the profile or a file it names. They have their own keychain entry, tied to the proxy's address, and are sent only after the pinned proxy asks.
- **Replies**: at most 64 KiB, 1024 header lines and two requests per attempt, within the connection timeout. Redirects are not followed.
- Refused: a proxy at a loopback address, `http-proxy-option`, `http-proxy-user-pass`, and `remote-random-hostname` with a proxy.

### Client details

OpenVPN always sends the server its protocol capabilities (`IV_*`), the client version and the platform. `push-peer-info` adds the TLS library version (`IV_SSL`). The network card's hardware address is never sent.

## Inline material

Blocks: `<ca>`, `<cert>`, `<key>`, `<extra-certs>`, `<crl-verify>`, `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`. The three `tls-` blocks exclude each other. `<cert>` and `<key>` come together.

| Block | Rules |
| --- | --- |
| `<ca>` | Up to 16 PEM certificates. Each must be a CA allowed for TLS server authentication. |
| `<cert>` | Up to 16 PEM certificates. The first is an end-entity certificate allowed for TLS client authentication; the rest are CAs allowed for client authentication. |
| `<key>` | One unencrypted PKCS#8, PKCS#1 or SEC1 key: RSA 2048–8192, ECDSA P-256/P-384/P-521 or Ed25519. Its public key must match the first `<cert>` exactly. |
| `<extra-certs>` | CA certificates, stored at the end of `<cert>`, whose limits apply. |
| `<crl-verify>` | Current X.509 revocation lists, version 1 or 2: one for every CA in the server's chain, root and intermediates, signed by that CA. A revoked certificate, or a list that is missing, wrongly signed or out of date, fails with `certificateRejected`, also at a key renewal. |
| `<tls-auth>`, `<tls-crypt>` | OpenVPN Static key V1, exactly 512 hex characters. |
| `<tls-crypt-v2>` | One OpenVPN tls-crypt-v2 client key. |

- Certificates must parse fully as X.509. Unknown critical extensions are rejected. Key usage, when present, must allow certificate signing (CAs) or digital signatures (client). X.509 v1 client certificates (older SoftEther and VPN Gate servers) are accepted.
- Dates are checked at preview and at save. An expired saved profile can still be viewed, renamed and deleted.

## Separate certificate and key files

A profile may name `ca`, `cert`, `key`, `tls-auth [0|1]`, `tls-crypt` and `tls-crypt-v2` files. `crl-verify` and `extra-certs` must be inline. The app never opens those paths; it asks the user to select the files and stores the material inline.

- References with `://`, network-share prefixes, `..`, a trailing separator or `[inline]` are refused. A role may not be both inline and a reference.
- Several files can be picked with the profile. Up to 8 are matched to roles by content: PEM label for keys, basic constraints (or self-issued) for CA versus client certificate. Unrequested files are dropped; duplicates, unknown files and missing roles are refused.
- Each file is UTF-8, nonempty, at most 16 KiB. File names and paths are never sent or stored. The pending import expires after ten minutes.

## Legacy encryption

Older OpenVPN and SoftEther servers (many VPN Gate relays) offer only AES-CBC with an HMAC. Such a profile needs the user's consent for that profile.

- When legacy algorithms are the only problem, the preview returns `needsLegacyCrypto`; the dialog warns and rechecks with `allowLegacyCrypto`.
- Consent widens only `cipher`/`data-ciphers` to AES-CBC and `auth` to `SHA1`. `BF-CBC`, other 64-bit ciphers, `MD5` and `none` stay refused.
- Core uses SHA1 for `tls-auth` and AES-CBC packets when the file has no `auth`, so an import asks then too. A profile stored before that rule keeps working.
- Such a profile stores `legacyCrypto: true`, which is the consent record; Connect repeats the warning. A stored source that gains a legacy algorithm without the flag no longer loads.
- The controller enables Core's CBC data channels only for that session. Server pushes stay AEAD-only.

## Web sign-in

Some servers accept the password or certificate, then hold the connection until the user signs in at a web page. A file cannot say so; **Web sign-in** in the profile's advanced settings allows it, off by default.

- **Page:** `WEB_AUTH` with no flags or `external`, or `OPEN_URL`. The address must be `https` on port 443 of a public DNS name, at most 2048 bytes, with no user part, IP address or control characters. Anything else ends the attempt.
- **Flow:** Overview shows the page's host and the time left. **Open sign-in** opens it in the system browser; nothing opens by itself, also after a retry. The server learns the result from its provider, and the tunnel comes up.
- **Sites:** the page's host and the profile's *Sign-in sites* (up to 16; `example.com` is that host alone, `*.example.com` the names under it) are reachable outside the VPN until the sign-in ends. Other sites the page loads stay blocked. A host the list does not cover is added to it, alone, by pressing **Open sign-in**.
- **Time:** what the server allows, at most 5 minutes and at most half of *Renew keys*.
- A profile that allows it does not connect automatically. With an HTTP proxy, only the VPN connection uses the proxy.

## Storage and editing

The source goes to the system keychain or session memory, metadata to SQLite ([profile settings](profile-settings.md)). Addresses, DNS and routes come from the server; the controller checks every push against the routing the user chose. Editing changes the servers and the [advanced settings](profile-settings.md#openvpn-advanced-settings), which pass the same checks as an import. The sign-in method, certificates and keys need a new import.
