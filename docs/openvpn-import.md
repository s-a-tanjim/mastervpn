# OpenVPN import

Import takes `.ovpn` and `.conf` files; a file whose first non-comment line starts with `[` is read as WireGuard instead. Code and tests: `crates/core/src/openvpn/profile_*.rs`.

Import does no file access, DNS lookup or network activity. It stores a canonical form: comments removed, directives sorted and quoted, remote ports and transports explicit, `tls-version-min 1.2` added when missing, material inline. Errors name a line and a fixed reason, never the value. Certificates are checked locally; trust path and server identity are checked by OpenVPN 3 Core when connecting, and revocation is not checked.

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
| `auth` | `SHA256`, `SHA384`, `SHA512`. Legacy: also `SHA1`. |
| `tls-version-min` | `1.2` or `1.3`. |
| `static-challenge` | Prompt of at most 1024 bytes, no control characters, then echo flag `0` or `1`. |
| `key-direction` | `0` or `1`, only with `tls-auth`. |
| `tun-mtu` | 1280–1500. A pushed `tun-mtu` still overrides it. |
| `mssfix` | 576–1500, optionally followed by `mtu` or `fixed`. |

- Every directive except `remote`, and every inline block, may appear once.
- Hostname remotes are stored unresolved and looked up only after approval on Connect or, for the auto-connect profile, in Settings.
- `#`/`;` comments, CRLF and a leading BOM are allowed. Arguments may be wholly single- or double-quoted; escapes are backslash, quotes, space, tab, `#`, `;`. Line continuations are rejected.
- Limits: 256 KiB per profile, 16 KiB per line, 8 tokens per line, 4096 bytes per token, 16 KiB per inline block.
- Everything else is rejected: scripts, plugins, nested configs, password files, external PKI, TAP, compression, route and DNS directives, and unknown options.

### Ignored options

`verb`, `mute`, `float`, `route-method`, `explicit-exit-notify`, `reneg-sec`, `redirect-gateway` and `resolv-retry` are accepted with any arguments and dropped; routing is chosen in the app. Bare `mssfix` and `mssfix 0` are dropped too, keeping Core's default clamp. The review lists what was dropped.

## Inline material

Blocks: `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`. `tls-auth` and `tls-crypt` exclude each other. `<cert>` and `<key>` come together.

| Block | Rules |
| --- | --- |
| `<ca>` | Up to 16 PEM certificates. Each must be a CA allowed for TLS server authentication. |
| `<cert>` | Up to 16 PEM certificates. The first is an end-entity certificate allowed for TLS client authentication; the rest are CAs allowed for client authentication. |
| `<key>` | One unencrypted PKCS#8, PKCS#1 or SEC1 key: RSA 2048–8192, ECDSA P-256/P-384/P-521 or Ed25519. Its public key must match the first `<cert>` exactly. |
| `<tls-auth>`, `<tls-crypt>` | OpenVPN Static key V1, exactly 512 hex characters. |

- Certificates must parse fully as X.509. Unknown critical extensions are rejected. Key usage, when present, must allow certificate signing (CAs) or digital signatures (client). X.509 v1 client certificates (older SoftEther and VPN Gate servers) are accepted.
- Dates are checked at preview and at save. An expired saved profile can still be viewed, renamed and deleted.

## Separate certificate and key files

A profile may name `ca`, `cert`, `key`, `tls-auth [0|1]` and `tls-crypt` files. The app never opens those paths; it asks the user to select the files and stores the material inline.

- References with `://`, network-share prefixes, `..`, a trailing separator or `[inline]` are refused. A role may not be both inline and a reference.
- Several files can be picked with the profile. Up to 8 are matched to roles by content: PEM label for keys, basic constraints (or self-issued) for CA versus client certificate. Unrequested files are dropped; duplicates, unknown files and missing roles are refused.
- Each file is UTF-8, nonempty, at most 16 KiB. File names and paths are never sent or stored. The pending import expires after ten minutes.

## Legacy encryption

Older OpenVPN and SoftEther servers (many VPN Gate relays) offer only AES-CBC with an HMAC. Such a profile needs the user's consent for that profile.

- When legacy algorithms are the only problem, the preview returns `needsLegacyCrypto`; the dialog warns and rechecks with `allowLegacyCrypto`.
- Consent widens only `cipher`/`data-ciphers` to AES-CBC and `auth` to `SHA1`. `BF-CBC`, other 64-bit ciphers, `MD5` and `none` stay refused.
- Such a profile stores `legacyCrypto: true`, which is the consent record; Connect repeats the warning. A stored source that gains a legacy algorithm without the flag no longer loads.
- The controller enables Core's CBC data channels only for that session. Server pushes stay AEAD-only.

## Storage and editing

The source goes to the system keychain or session memory, metadata to SQLite ([profile settings](profile-settings.md)). Addresses, DNS and routes come from the server; the controller checks every push against the routing the user chose. Editing changes servers, ports and UDP/TCP (one to eight servers). Authentication, certificates, keys and TLS settings need a new import.
