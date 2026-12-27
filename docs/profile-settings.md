# Profile settings and storage

## Editable settings

**Edit settings** returns only non-secret fields. Keys, passwords, certificates, the sign-in method and the protocol stay as imported; import a new profile to change them.

| Protocol | Editable |
| --- | --- |
| WireGuard | Addresses, DNS servers, MTU, listen port; per peer: endpoint, allowed routes, keepalive. Peer count and order are fixed |
| OpenVPN | One to eight servers, each with port and UDP/TCP transport (optionally IPv4/IPv6 only), and the [advanced settings](#openvpn-advanced-settings) |
| IKEv2, L2TP, PPTP, SSTP | Server, DNS servers, MTU; IKEv2 remote ID; SSTP port and certificate SHA-256. See [remote access](remote-access.md) |
| AnyConnect, GlobalProtect, Fortinet | Server, port, DNS servers, MTU; AnyConnect path, group, DTLS (Linux) and sign-in sites; public key pin |

**Review changes** rebuilds the configuration in native code, runs the import parser and shows the normalized result; for OpenVPN, each changed setting, with a warning tag on one that lowers protection. Save uses that review's single-use token, which expires after ten minutes. Saving normalizes the text and drops comments. Certificate dates are checked at review and save; an expired saved profile can still be renamed and deleted.

## OpenVPN advanced settings

Checked by the [import parser](openvpn-import.md#accepted-configuration) on save. NetworkManager's OpenVPN options map as follows:

| NetworkManager option | Here |
| --- | --- |
| Gateway port, TCP | Per server |
| Renegotiation interval | 0 or 300–86400 s |
| Tunnel MTU | 1280–1500; the server's, if it pushes one ([limits](openvpn-import.md#accepted-configuration)) |
| Restrict MSS | 576–1500 |
| Randomize remote hosts | One server is chosen per session and pinned |
| Prefix remote name with random string | 12 random hex digits; not with a proxy |
| Ping interval, ping-exit | Set by the server |
| Ping-restart | Silence limit, 20–600 s |
| Data compression | Framing without compression is imported; compression is refused |
| UDP fragment size | Not possible: not in OpenVPN 3 Core |
| TAP device, device name | Not possible: Core is TUN only, and the controller names the device |
| Float | Not offered: the guard permits only the pinned address |
| Allow Pull FQDN, max routes, IPv6 tun link | Not offered: Core has none of them, and routing is chosen in the app |
| Cipher, data ciphers, HMAC | The accepted lists; legacy ones need their consent |
| Key size | Not offered: removed in OpenVPN 2.6 |
| Subject match | Common name, start of common name, or full subject |
| Verify peer certificate usage | Always on. `ns-cert-type` is refused |
| TLS-Auth, TLS-Crypt, TLS-Crypt v2, extra certificates, CRL | Import only |
| TLS minimum version | 1.2 or 1.3 |
| TLS maximum version | Not possible: ignored by Core |
| HTTP proxy | Address and sign-in; the password is asked for at Connect. See [HTTP proxy](openvpn-import.md#http-proxy) |
| SOCKS proxy | Not possible: not in Core |
| Retry indefinitely | Not offered: retries are bounded |
| Connect timeout | 5–120 s |
| Push peer info | Off by default. See [client details](openvpn-import.md#client-details) |
| MTU discovery | Not possible: not in Core |

Not in NetworkManager: [**Web sign-in**](openvpn-import.md#web-sign-in) and its sites.

## Revisions

Each import starts at revision 1. A save must name the current revision and increments it; a stale editor must reopen. Rename, and a sign-in site added while connecting, do not change the revision.

Connect sends the saved revision to the controller, which keeps that configuration for the session and its retries. Editing or deleting the profile does not affect the active session. When the saved revision is newer, the overview shows "Connected with older settings. Reconnect to apply the saved ones."

## Storage

| Item | Where |
| --- | --- |
| Name, summary, revision, credential reference | SQLite `profiles.db` (schema 5) in the app data directory |
| Raw configuration and secrets | System keychain, under a credential slot, as `mvpn1:` and Base64 on one line |
| Owned keychain slots | `credential_slots` table |
| On Android and iOS, the request for a start by the system, without a sign-in; on Android also how its sign-ins went | `system_start` table; for iOS see [Connect On Demand](ios.md#connect-on-demand) |
| Session-only profiles | Memory; gone when the app exits |

The one-line form is for gnome-keyring, which writes a keyring without a password as a plain text file and loses multi-line values when it restarts. Values without the prefix are read as they are; Linux rewrites them on the first successful read, other systems on the next save. On Windows a sign-in that would exceed Credential Manager's 2560 bytes in this form is stored unencoded.

The app holds an exclusive `profiles.lock` for its lifetime, so a second instance cannot open the store. SQLite runs with foreign keys on and `synchronous = FULL`. Lock and backup files are mode `0600` on Unix.

An edit:

1. Finishes pending cleanup, then registers a new slot.
2. Writes the edited configuration to that keychain slot.
3. Updates metadata, revision and credential reference in one transaction, checking the expected revision.
4. Deletes unreferenced keychain entries, then their slot records.

If step 2 or 3 fails, the old profile stays usable and the new slot is queued for cleanup. If step 4 fails, the edit stands and the app shows a cleanup notice.

Delete removes the metadata first, then cleans up. If the keychain is locked, the profile disappears and an error says its credentials remain; **Retry credential cleanup** removes them later. New imports and edits retry pending cleanup first and stop if it fails. Startup and listing never unlock the keychain; auto-connect reads its marked profile at startup, and choosing one in Settings reads every saved profile.

## Migration and recovery

Before migrating an older schema, the app writes and syncs `profiles-v<schema>-backup-<uuid>.db` beside the database. If the backup fails, migration does not start. Newer schemas are refused. Trusted networks saved by schema 4 are dropped, because it did not store the kind of link. Backups hold names and addresses but no keys or configurations, and are never deleted automatically.

To roll back a failed migration: close every instance, keep copies of the current files, and restore the backup as `profiles.db` in a directory without SQLite sidecar files. Do this only if no profile was changed after the backup; otherwise keep the current database and use cleanup or reimport. Do not lower the schema version or delete the slot table.
