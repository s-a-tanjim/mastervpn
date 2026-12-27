//! The copy of the window's settings. Only phones have the table. The values are
//! the window's own: nothing here reads or logs them.
use super::{CredentialStore, ProfileStore, database_error};
use crate::saved_settings::SavedSettings;
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeMap;

/// `COPIED_KEYS` of `saved-settings.ts`. None of them holds a secret.
pub(super) const KEYS: [&str; 9] = [
    "mastervpn-routing-map",
    "mastervpn-routing",
    "mastervpn-routing-dns",
    "mastervpn.trafficChoice",
    "mastervpn.allowLan",
    "mastervpn.lockdownAllowLan",
    "mastervpn.blockedVpns",
    "mastervpn-selected-profile",
    "mastervpn-theme",
];
/// About what a webview keeps for one page.
pub(super) const MAX_BYTES: usize = 5 * 1024 * 1024;
const REFUSED: &str = "These settings cannot be kept.";
const DAMAGED: &str = "The copy of the settings is damaged.";

pub(super) fn create_table(db: &Connection) -> Result<(), String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS saved_settings (
            slot INTEGER PRIMARY KEY CHECK(slot = 1),
            revision INTEGER NOT NULL CHECK(revision > 0),
            settings TEXT NOT NULL
        );",
    )
    .map_err(database_error)
}

impl<V: CredentialStore> ProfileStore<V> {
    pub(crate) fn saved_settings(&self) -> Result<Option<SavedSettings>, String> {
        let row: Option<(u32, String)> = self
            .db
            .query_row("SELECT revision, settings FROM saved_settings", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
            .map_err(database_error)?;
        let Some((revision, settings)) = row else {
            return Ok(None);
        };
        let mut values: BTreeMap<String, String> =
            serde_json::from_str(&settings).map_err(|_| DAMAGED)?;
        // An earlier version may have kept more.
        values.retain(|key, _| KEYS.contains(&key.as_str()));
        Ok(Some(SavedSettings { revision, values }))
    }

    pub(crate) fn save_settings(&mut self, settings: &SavedSettings) -> Result<(), String> {
        let SavedSettings { revision, values } = settings;
        let bytes: usize = values.values().map(String::len).sum();
        if *revision == 0
            || bytes > MAX_BYTES
            || !values.keys().all(|key| KEYS.contains(&key.as_str()))
        {
            return Err(REFUSED.into());
        }
        let text = serde_json::to_string(values).map_err(|_| REFUSED)?;
        self.db
            .execute(
                "INSERT OR REPLACE INTO saved_settings (slot, revision, settings) VALUES (1, ?1, ?2)",
                (revision, text),
            )
            .map(|_| ())
            .map_err(database_error)
    }
}
