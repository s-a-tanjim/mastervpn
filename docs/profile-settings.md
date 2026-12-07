# Profile settings and storage revisions

Connections → **Edit settings** reads a saved WireGuard profile in Rust and returns only its addresses, DNS servers, MTU, listen port, peer endpoints, allowed routes, and keepalive intervals. Keys and raw configuration stay in native storage. Peer count, peer order, and authentication keys are preserved; import a new profile to replace them.

[OpenVPN profiles](openvpn-import.md) use the same review/save and storage path. Their editor supports one to eight server endpoints with ports and per-server UDP/TCP transport, including explicit IPv4/IPv6 variants. Servers can be added or removed, but the list cannot be empty. Rust checks endpoint syntax, usable numeric addresses, transport/family agreement, directive injection, and bounds. Authentication, certificates, keys, and TLS settings remain native and require a new import to change. Certificate validity is checked again at review and save; an expired saved profile remains readable, renameable, and deletable. OpenVPN desktop controls are available only in the opt-in Linux lab build with a matching controller; server and protection-route choices apply to that connection and do not change saved settings. A saved profile cannot change protocol through a settings update.

**Review changes** reconstructs the configuration in a zeroizing native buffer, runs the same bounded parser as import, and displays the normalized values and warnings. Unknown directives, injected lines, invalid values, and oversized configurations are rejected. Saving uses the reviewed, single-use native token, which expires after ten minutes on the next command. It normalizes profile text and removes comments. The editor retains the profile's name and session-only/keychain storage choice.

Stored OpenVPN summaries from earlier schema-3 builds may contain an obsolete editing-availability warning. Reads remove only that exact generated message before validating metadata against the protected profile. Other differences still fail validation, and an edit writes the current summary. No credential read or database rewrite is needed just to list old profiles.

Every import starts at revision 1. A settings save requires the expected revision and increments it; a stale editor must reopen the current settings. Rename changes display metadata without incrementing the revision. Session-only edits stay in memory and disappear when the app exits.

## Active connections

The native Connect command loads the current saved revision and passes it to the controller with its validated configuration. The controller owns that configuration for the session, including retries. Editing or deleting the local profile does not mutate or disconnect it. Repeated Connect for the same active profile returns its existing session without rereading credentials. Disconnect and reconnect to apply a newer revision.

The overview labels newer local values as **Saved profile settings**, identifies the revision still in use, and avoids presenting the edited routes as the active policy. Default builds still disable networking; this interaction is implemented for the opt-in Linux lab and has not been qualified against a live tunnel.

## Persistent writes and cleanup

SQLite schema 3 stores each profile's revision and opaque credential reference, plus a registry of owned credential slots. It retains schema 2's tables while admitting OpenVPN metadata; the version bump makes schema-2-only builds refuse to open the database. Raw configurations remain in the system keychain. A WireGuard or OpenVPN edit follows this order:

1. Finish any outstanding cleanup, then commit a fresh slot to the registry.
2. Save the edited configuration under that new keychain slot.
3. Atomically change the profile's metadata, revision, and credential reference in SQLite, checking its expected revision.
4. Remove unreferenced keychain entries and then their registry records.

A failed keychain write or database update leaves the old profile usable and any attempted replacement tracked for cleanup. This includes a keychain write that succeeds but returns an error. A successful metadata update remains a successful edit even if deleting the old entry fails; the app then shows a credential-cleanup notice. Cleanup selects only unreferenced entries and treats an already absent keychain entry as success.

Deletion removes the profile's metadata reference first, then performs cleanup. If the keychain is locked, the profile disappears from the list and a visible error explains that credentials remain. **Retry credential cleanup** removes these tracked entries after the keychain is available. A new persistent import/edit also attempts outstanding cleanup first and stops if it cannot complete. Session-only operations do not depend on keychain cleanup. Startup, listing, and the cleanup-status check never unlock the keychain automatically.

The app holds an exclusive `profiles.lock` file for the lifetime of the store, preventing another new app instance from collecting an in-progress credential. It explicitly unlocks after database teardown so a descriptor temporarily inherited by a concurrent child launch cannot keep a closed store locked. A regression test retains a duplicate descriptor across closure and verifies both immediate reopening and continued exclusion while the replacement store is active. The lock file remains in place after exit. SQLite enables foreign-key enforcement and FULL synchronization. These mechanisms coordinate local operations; actual keychain failure and power-loss behavior still require platform qualification.

## Migration and recovery

Close all older MasterVPN instances before upgrading; early builds do not honor the store lock. On opening a schema 1 or 2 database, the app first creates and synchronizes a uniquely named `profiles-v1-backup-<uuid>.db` or `profiles-v2-backup-<uuid>.db` in its application data directory. Schema 1 migration transactionally registers the existing credential IDs, assigns revision 1, and changes the schema to version 3. Schema 2 migration only advances the version marker to 3; existing metadata, revisions, and credential references remain intact. Migration does not read or rewrite the keychain. A backup failure prevents migration. Newer, unsupported schema versions are refused.

The backup contains sensitive, unencrypted profile metadata, including names and network addresses. It does not contain authentication keys or raw configurations. Unix backup and lock files are created with mode `0600` inside the owner-only application data directory. Backups are retained for manual recovery; no automatic pruning is implemented.

If migration fails, close the app and preserve the database, any SQLite sidecar files, and the backup before investigating. Schema changes are atomic. To recover the pre-migration metadata, with every app instance closed, retain the current files separately and restore the backup as `profiles.db` in a directory without stale SQLite sidecars, then reopen the current app. Do this only before any successful profile changes after that backup. Later imports can create credentials absent from the old registry, while edits/deletions can remove entries referenced by the backup; restoring metadata cannot repair those differences. After such changes, retain the current database and use cleanup recovery or reimport the original configuration. Do not downgrade the schema marker to run older builds or delete the slot registry to silence a cleanup notice.

## Evidence and remaining work

Rust tests cover both protocols, OpenVPN endpoint/transport normalization and injection refusal, native material preservation, certificate validity at review/save, older metadata compatibility, keychain replacement, single-use preview tokens, stale revisions, both storage modes, a real SQLite migration and backup, exclusive locking in another process, database failure after a vault write, lost write acknowledgements, reopening for cleanup, cleanup failure after commit, and partial deletion. Lab command tests confirm that edits preserve an active revision and that the next connection loads the new one. These tests use an injected credential store, not personal keychains.

Frontend unit tests cover field rendering, input separation, and the active-versus-saved revision notice. Browser tests for review-before-save and partial-deletion recovery pass in headless Chromium against mocked native commands. Real Linux Secret Service, Windows Credential Manager, macOS Keychain, native window/accessibility behavior, installer migration, and abrupt process/power-loss qualification remain pending.
