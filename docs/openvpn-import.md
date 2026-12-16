# Preliminary OpenVPN import

The desktop accepts `.ovpn` and `.conf` files for local preview and saving. Content selects the parser: the first non-comment directive starting with `[` goes to WireGuard; other input goes to the OpenVPN importer. File extensions do not authorize engine execution. OpenVPN profiles can be inspected, saved, renamed, deleted, and edited through the [profile editor](profile-settings.md). Editing supports bounded server endpoints and UDP/TCP transports; authentication material and TLS settings require reimport. Default desktop builds keep connection commands disabled. The opt-in Linux lab supports initial password/certificate authentication and profile-supplied static challenge entry through a matching OpenVPN controller, with explicit server and route review; see [desktop lab controls](openvpn-guard-lab.md#desktop-lab-controls). Dynamic challenge entry is implemented; browser/native interaction and live MFA remain unqualified.

Import validates a bounded configuration grammar, parses X.509 certificates, checks their intended usage, and matches the private key to the first client certificate. Preview and save also check every supplied certificate's validity period against the system clock. These local checks do **not** verify certificate trust paths, revocation, server identity, negotiated routes, or a working VPN. Inline material and explicitly selected separate PEM/static-key files are supported. Encrypted containers and live authentication qualification remain pending.

The parsed profile also retains typed remotes in their original order, including inherited port/transport defaults. Numeric targets can be selected without reading display summaries; hostname remotes return no numeric target and trigger no resolution. The standalone native experiment independently validates each requested tuple against its profile before pinning it; see [transport selection](openvpn-embedding.md#exact-transport-selection). This does not enable desktop connections.

## Architecture and ownership

```mermaid
flowchart TD
    UI[React and TypeScript file selection] --> Command[Rust Tauri preview command]
    Command --> Import[Core protocol dispatcher]
    Import --> WG[Typed WireGuard parser]
    Import --> OVPN[OpenVPN grammar and canonicalization]
    WG --> Preview[Metadata and single-use preview token]
    OVPN --> Missing{Material missing?}
    Missing -->|yes| Request[Native token and requested file roles]
    Request --> Files[User explicitly selects each file]
    Files --> Complete[Rust material validation]
    Missing -->|no| Complete
    Complete --> Preview
    Preview --> Save[Native save command]
    Save --> Metadata[SQLite metadata]
    Save --> Secret[Keychain or session memory]
    OVPN -. numeric fixture conformance tests .-> Native[Standalone C ABI and pinned OpenVPN Core]
```

`crates/core/src/import.rs` owns protocol selection and the storage-facing `ProfileSource` interface. `openvpn/profile_input.rs` and `profile_lex.rs` own configuration parsing; `profile.rs` separates an incomplete `OpenVpnDraft` from a validated `OpenVpnProfile` and regenerates inline source. A draft has no storage/engine interface. `profile_pem.rs` decodes bounded material; `profile_material.rs` uses RustCrypto's `x509-cert` parser and rustls's AWS-LC key loader for local certificate/key checks. Existing WireGuard engine code still requires a typed WireGuard profile. The desktop refuses an OpenVPN profile before sending a Connect request to that controller.

The parser performs no file access, hostname lookup, socket activity, or native engine loading. It discards directive comments, sorts singleton directives, quotes/escapes arguments, normalizes transport aliases and endpoints, makes remote ports/transports explicit, and inserts a TLS minimum of 1.2 when omitted. Inline material stays inside the protected source. Reimporting canonical output produces the same source and summary.

Original input, directive tokens, normalized configuration, and decoded material use zeroizing Rust buffers. These reduce retained copies; they do not guarantee erasure of JavaScript file text, OS library buffers, or every allocator copy. Preview/list responses contain protocol, endpoints, empty negotiated fields, and fixed warnings. They contain no inline certificate/key material or authentication prompt.

## Accepted configuration

A completed profile requires `client`, `dev tun`, at least one `remote`, a server certificate check (`remote-cert-tls server` or a server-authentication `remote-cert-eku`), and CA material. A file with neither check, which OpenVPN itself allows and many published profiles (VPN Gate's among them) ship, gains `remote-cert-tls server` on import; without it any certificate from the profile's CA, a client certificate included, would pass as the server. The import review lists the profile's server checks in `ImportPreview.serverChecks` and marks the added one. Authentication requires argument-free `auth-user-pass`, a certificate/key pair, or both. A static challenge additionally requires `auth-user-pass`. Missing CA/client material can be supplied through the explicit selection step below; saved source always contains inline blocks.

| Directive | Accepted form |
| --- | --- |
| `client`, `nobind`, `persist-key`, `persist-tun`, `auth-user-pass` | No arguments. |
| `dev` | `tun` only. |
| `proto` | `udp`, `udp4`, `udp6`, `tcp`, `tcp4`, `tcp6`, or the corresponding `tcp*-client` form. TCP aliases normalize to the client form. Defaults to UDP. |
| `remote` | Host, optional port, optional transport. One to eight entries; default port 1194. Transport overrides `proto` for that entry. |
| `remote-cert-tls` | `server` only. |
| `remote-cert-eku` | `"TLS Web Server Authentication"` or `1.3.6.1.5.5.7.3.1` only, the forms OpenVPN Core compares. Passed to the engine unchanged; it checks extended key usage without the key-usage half of `remote-cert-tls`. |
| `verify-x509-name` | A value of 1 to 256 bytes and an optional type: `subject` (the default; the full subject, e.g. `"C=US, O=Example, CN=vpn.example.com"`), `name` (the leaf certificate's CN, exactly) or `name-prefix` (a CN prefix). Core compares the CN without wildcard matching, so a server with a `*.example.com` certificate whose CN is `example.com` needs `verify-x509-name example.com name`. Kept beside, not instead of, the certificate-type check. |
| `cipher` | `AES-128-GCM`, `AES-256-GCM`, or `CHACHA20-POLY1305`. With [legacy consent](#legacy-encryption), also `AES-128-CBC`, `AES-192-CBC`, or `AES-256-CBC`. |
| `data-ciphers` | One to three distinct accepted cipher names separated by colons; up to six with legacy consent. |
| `auth` | `SHA256`, `SHA384`, or `SHA512`. With legacy consent, also `SHA1`. |
| `tls-version-min` | `1.2` or `1.3`. |
| `static-challenge` | Nonempty prompt of at most 1024 UTF-8 bytes, followed by echo flag `0` or `1`. Controls and directional formatting characters are refused. |
| `key-direction` | `0` or `1`, only with inline `tls-auth`. |
| `tun-mtu` | 1280–1500. The floor is the IPv6 minimum: the profile cannot say whether the server will assign IPv6, and a smaller MTU would refuse that tunnel. Core sets the device MTU to it; a pushed `tun-mtu` still overrides it. |
| `mssfix` | A size of 576–1500 (Core's floor), optionally followed by `mtu` or `fixed`. Bare `mssfix` and `mssfix 0` are dropped (see below). |

All non-remote directives and inline block names may occur only once. Remotes accept ASCII DNS hostnames, IPv4, or unbracketed IPv6, with a port from 1 to 65535. Numeric addresses must be usable unicast and agree with an explicit transport family. Import stores hostnames without resolving them. The standalone native experiment accepts hostname profiles only for explicit address pinning before start; the Linux OpenVPN controller/desktop requires explicit per-connection approval for bootstrap DNS, bound to the selected remote and reviewed profile revision.

Blank lines, a leading UTF-8 BOM, CRLF, and `#`/`;` comments between tokens are supported. Arguments can be wholly single- or double-quoted. Supported escapes are backslash, quotes, space, tab, `#`, and `;`. Joined quoted/unquoted arguments, unknown escapes, and line continuations are rejected. Output is regenerated rather than forwarding ambiguous original text to another parser.

Bounds are 256 KiB per profile, 16 KiB per directive line, eight tokens per line, 4096 bytes per token, and 16 KiB per inline block. Errors identify a line and fixed reason without echoing supplied values.

## Inline material

Accepted blocks are `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, and `<tls-crypt>`. Control-channel key types are mutually exclusive. Certificate and private-key blocks must appear together when either is supplied.

CA/certificate blocks accept at most 16 PEM `CERTIFICATE` envelopes each. Certificates must parse completely as X.509, have consistent signature algorithm identifiers, nonempty signature/public-key fields, ordered validity dates, and no duplicate extensions. Basic constraints, key usage, and extended key usage are parsed and checked. Other critical extensions are currently rejected because the importer does not implement their policy; do not remove a critical extension to bypass this check.

Every certificate in `<ca>` must be a CA permitting TLS server authentication. The first `<cert>` certificate must be an end entity permitting TLS client authentication; subsequent entries must be CAs permitting client authentication. A present key-usage extension must permit certificate signing for CAs or digital signatures for the client leaf. Absent key usage/EKU imposes no corresponding restriction; any-EKU is accepted. This does not build or verify a certification path. In particular, the client certificate is not required to share the server's CA.

A private-key block accepts one unencrypted `PRIVATE KEY` (PKCS#8), `RSA PRIVATE KEY` (PKCS#1), or `EC PRIVATE KEY` (SEC1) envelope. The selected provider accepts RSA 2048–8192, ECDSA P-256/P-384/P-521, and Ed25519 keys in their applicable encodings. Private material is loaded by the crypto provider, then the derived public key must exactly match the first client certificate's encoded SubjectPublicKeyInfo, as parsed by the X.509 parser above. The comparison does not reparse with webpki, which refuses the X.509 v1 client certificates (no version field, no extensions) that older SoftEther and VPN Gate servers issue. Unknown consistency is an error. Encrypted keys, other algorithms, malformed keys, and trailing DER data are rejected. Exact encoding comparison can refuse an otherwise equivalent noncanonical public-key representation.

The [X.509 parser API](https://docs.rs/x509-cert/0.3.0/x509_cert/certificate/struct.TbsCertificateInner.html), [rustls key loader](https://docs.rs/rustls/0.23.46/rustls/crypto/aws_lc_rs/sign/fn.any_supported_type.html), and the signer's [`public_key`](https://docs.rs/rustls/0.23.46/rustls/sign/trait.SigningKey.html#method.public_key) supply the parsing and key operations. No custom cryptography or external crypto command runs during import.

`tls-auth` and `tls-crypt` accept the OpenVPN Static key V1 envelope with exactly 512 hexadecimal characters. Blank lines and `#` comment lines inside material are permitted, count toward the input bound, and are removed before canonical storage so downstream PEM readers receive unambiguous material. This import check does not prove the key matches a server.

### Ignored options

`verb`, `mute`, `float`, `route-method`, `explicit-exit-notify`, `reneg-sec`, `redirect-gateway` and `resolv-retry` are accepted with any arguments and dropped from the normalized profile; they never reach the engine. They cover logging, a Windows-only route helper, exit notification, and local tuning whose engine defaults are safe (Core itself already ignores the first group). Bare `mssfix` and `mssfix 0` are dropped too, once per profile and not alongside a sized `mssfix`: OpenVPN 2 reads them as its default clamp and as off, but Core disables clamping for the first and keeps its default for the second, so dropping both leaves Core's default TCP MSS clamp. `redirect-gateway` is dropped because the user chooses routing when connecting, and `resolv-retry` because hostnames are resolved only through the per-connection bootstrap DNS approval. Firewall SSL-VPN exports commonly include all of them. The import review lists the dropped names with a fixed note. That note is not saved with the profile: stored metadata must equal a reparse of the stored source, which no longer contains these lines.

### Legacy encryption

Older OpenVPN and SoftEther servers (many public VPN Gate relays among them) offer only AES-CBC with an HMAC. Such a profile is refused by default. When the only obstacle is its data-channel algorithms, `preview_import` returns `needsLegacyCrypto` with the algorithm names and keeps nothing pending. Other problems, such as a missing `dev tun`, are reported as ordinary errors because consent would not fix them. The import dialog explains the weaker protection and offers an opt-in for that one profile; the file is then checked again with `allowLegacyCrypto`.

Consent widens only `cipher`/`data-ciphers` to AES-CBC and `auth` to `SHA1`. `BF-CBC`, other 64-bit block ciphers, `MD5`, `none` and everything else stay refused. A profile that names a legacy algorithm stores `legacyCrypto: true` in its summary with a review warning. Consent on a modern profile records nothing. The flag is the consent record: stored profiles are reparsed with it, and the reparse must reproduce the stored summary, so a stored source that gains a legacy algorithm without consent no longer loads. Remote edits keep the flag. The connect dialog repeats the warning, and the controller reparses the source only with the `allowLegacyCrypto` field of the connect request.

The native adapter independently checks these values. Only for a profile that names AES-CBC or SHA1 does it set Core's `enableNonPreferredDCAlgorithms`, which also adds CBC ciphers to the `IV_CIPHERS` it advertises. Server pushes stay AEAD-only (see the [push policy](openvpn-embedding.md)), so a server that pushes `cipher AES-256-CBC` is still disconnected. Negotiation against a real CBC-only server has not been tested yet.

Every other directive/block is rejected, including scripts, plugins, nested configurations, password-file references, external PKI, TAP, compression, client-selected route/DNS commands, and unknown cosmetic options. No engine file-merging helper runs. Rejection does not silently discard unsupported provider settings.

## Explicit file selection

The initial import also accepts `ca file`, `cert file`, `key file`, `tls-auth file [0|1]`, and `tls-crypt file`. A trailing `tls-auth` direction becomes the single normalized `key-direction` setting; a separate duplicate direction is rejected. A role cannot occur both inline and as a reference, or be referenced twice. References containing `://`, UNC/network-share prefixes, `..` path segments, trailing directory separators, and `[inline]` placeholders are refused. Normal quoted arguments and relative/absolute file labels otherwise work; the app never resolves or opens these strings. They are discarded during parsing and never returned to the WebView or stored.

If CA material is absent, the app requests a CA file. If certificate authentication is needed, or either half of a certificate/key pair is present, it requests the missing pair members. It does not invent username/password authentication. Unsupported configuration directives are rejected before asking for files; cryptographic checks of the combined material run when all requested roles are supplied.

The import picker accepts several files at once. Exactly one must be a `.conf`/`.ovpn` profile; the others are treated as candidate material. When the profile needs material, `complete_import_files` receives up to eight contents (no names) and Rust assigns roles from content alone: the PEM label selects private key or static key (TLS-crypt when requested, otherwise TLS-auth), and a certificate is a CA when its basic constraints say so, or when it lacks them and is self-issued. Files for roles the profile does not request are dropped unstored. Duplicate roles with different contents, unrecognized files, and missing roles are refused with the role named; the request stays live so the person can correct the selection. Assigned material then goes through the same validation as labeled selection. The WebView skips selected files without a PEM envelope (such as notes) so they are never sent. Per-role selection remains available.

`preview_import` returns either a ready preview or a temporary token with a bounded list of material roles. The file picker reads only files the user explicitly selects for those roles, checks UTF-8 without replacement characters, and sends `{ kind, content }` entries to `complete_import`. Filenames, file paths, and unrequested selections are not sent with the attachments. Each selection must be nonempty and at most 16 KiB. Native code independently enforces the role set, duplicates, bounds, control characters, PEM/static-key structure, certificate/key matching, and dates. File contents cannot introduce configuration directives; material validation precedes inline regeneration.

Successful completion replaces the request with a fresh review token. The user reviews the combined profile before Save. An attachment token cannot save a profile, and an old/consumed token cannot attach more files. Invalid material can be corrected while the original request remains live; failures do not persist anything or extend its lifetime. Dismissal, a new import/edit, or expiry after ten minutes on the next command discards the draft. Tokens are process-scoped. Existing strict stored-profile and engine-facing parsers still reject unresolved file references.

The native draft and completed profile retain protected buffers; selected content is not stored in React state. The picker retains `File` handles while selection is shown. JavaScript strings and OS file buffers cannot promise immediate erasure. Native WebView file-dialog and real keychain behavior still need platform qualification.

## Storage and presentation

The normalized source uses the existing single-use import token and session-only/keychain storage path. SQLite schema 3 permits OpenVPN protocol metadata and `serverAssigned` routing, with synchronized metadata backups before schema 1 or 2 upgrades. See [storage revisions and recovery limits](profile-settings.md). Persistent tests use an injected vault; real OS credential-store behavior remains unqualified.

Date validation runs at preview and again before saving, preventing a certificate that expires between those actions from being saved. Parsing stored profiles is independent of the clock; an existing expired profile remains inspectable, renameable, and deletable. No time-dependent warning is persisted in the summary. The implemented lab connection repeats validity checks. Native TLS path, revocation, and server-identity behavior still need live qualification before readiness can be advertised for production. Previously saved profiles that fail the stronger structural/key checks remain listed and deletable; they must be reimported to use their protected configuration. The change does not rewrite or remove existing credentials.

The profile summary leaves tunnel addresses, DNS servers, and routes empty. The UI labels them as assigned/proposed on connection. `serverAssigned` describes unavailable negotiated metadata; it is not permission to accept arbitrary server policy. The lab desktop obtains explicit user routing policy, and the controller validates every pushed proposal against it through `TunPlan::compile` before approving a device. Import does not contact the server or select DNS defaults.

An imported OpenVPN profile cannot be changed into WireGuard through a settings update. Selecting it while a WireGuard session needs cleanup preserves Disconnect/Restore networking controls for that existing session.

## Evidence and remaining work

- Core tests cover normalization/idempotence, transport aliases, remote limits, quoting, input/material bounds, unsupported options, malformed/duplicate/critical extensions, CA/client usage, supported key encodings, weak/mismatched keys, validity boundaries, metadata redaction, and protocol dispatch.
- Native command and SQLite tests cover preview/save/list, attachment-token isolation/expiry/replay, required fresh review, correction after invalid/expired selections, date checks at preview/save, management of expired profiles, session and injected-vault storage, schema 2 backup/migration, rename/delete, and protocol-change refusal. Core tests cover mixed inline/separate material, implicit requests, reference rejection, bounds, injection, and canonical round trips. Lab tests verify no OpenVPN Connect request reaches the WireGuard controller.
- Frontend tests cover negotiated-field labels, protocol/build-gated connection controls, endpoint/transport editing, server/route review and credential forms, retained cleanup actions, required file-role labels, UTF-8/size checks, and attachment payloads without filenames. A browser scenario for selection, correction, import review/save, and endpoint edit review/save is written but remains unexecuted in this sandbox.
- The standalone Rust ABI test passes normalized numeric UDP, TCP, and IPv6 profiles and representative RSA/EC/Ed25519 client material through pinned native Core, checks escaped prompt preservation, and binds synthetic DNS answers to hostname remote indices with exact port/transport/family checks. Native tests reject unpinned hostname startup and prove Core's override uses the cached numeric answer. No DNS lookup, server handshake or native TLS readiness is established by these checks.

Static challenge prompts and responses now use the lab connection form, with one-use native transfer and explicit session release before a fresh attempt. Next steps are live static/dynamic authentication, encrypted-key/container formats, live bootstrap DNS and protected re-resolution, production controller/engine integration, native TLS verification, and platform qualification. Live server interoperability and leak-protection tests remain separate release gates.
