//! What a phone's system start of the VPN connects with, beside the profile
//! chosen in `auto_connect`: the window's request for it, and how its
//! sign-ins went. Only phones have the table.
use super::{CredentialStore, ProfileStore, database_error};
#[cfg(not(target_os = "ios"))]
use mastervpn_core::auto_connect::SignIns;
use rusqlite::{Connection, OptionalExtension};

const NONE_CHOSEN: &str = "Choose a profile to connect automatically first.";
/// iOS keeps them where its tunnel extension can read them.
#[cfg(not(target_os = "ios"))]
const DAMAGED: &str = "The stored automatic connection is damaged. Choose the profile again.";

/// `input` is the window's request as JSON, without the sign-in. The row goes
/// with its profile.
pub(super) fn create_table(db: &Connection) -> Result<(), String> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS system_start (
            slot INTEGER PRIMARY KEY CHECK(slot = 1),
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            input TEXT,
            sign_ins TEXT
        );",
    )
    .map_err(database_error)
}

impl<V: CredentialStore> ProfileStore<V> {
    /// The user chose a profile, or other traffic for the chosen one: the window
    /// has to leave its request again. How the sign-ins went is kept while the
    /// same profile is chosen. Says whether it is another one.
    pub fn choose_system_start(&mut self, profile_id: Option<&str>) -> Result<bool, String> {
        let tx = self.db.transaction().map_err(database_error)?;
        tx.execute(
            "DELETE FROM system_start WHERE profile_id IS NOT ?1",
            [profile_id],
        )
        .map_err(database_error)?;
        let same = tx
            .execute("UPDATE system_start SET input = NULL", [])
            .map_err(database_error)?;
        if same == 0
            && let Some(id) = profile_id
        {
            tx.execute(
                "INSERT INTO system_start (slot, profile_id) VALUES (1, ?1)",
                [id],
            )
            .map_err(database_error)?;
        }
        tx.commit().map_err(database_error)?;
        Ok(same == 0)
    }

    /// The request for this profile, unless the window has none.
    pub fn system_start_input(&self, profile_id: &str) -> Result<Option<String>, String> {
        self.db
            .query_row(
                "SELECT input FROM system_start WHERE profile_id = ?1",
                [profile_id],
                |row| row.get(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(database_error)
    }

    pub fn set_system_start_input(
        &mut self,
        profile_id: &str,
        input: Option<&str>,
    ) -> Result<(), String> {
        let changed = self
            .db
            .execute(
                "UPDATE system_start SET input = ?1 WHERE profile_id = ?2",
                (input, profile_id),
            )
            .map_err(database_error)?;
        (changed == 1)
            .then_some(())
            .ok_or_else(|| NONE_CHOSEN.into())
    }

    #[cfg(not(target_os = "ios"))]
    pub fn sign_ins(&self) -> Result<Option<SignIns>, String> {
        self.db
            .query_row("SELECT sign_ins FROM system_start", [], |row| {
                row.get::<_, Option<String>>(0)
            })
            .optional()
            .map_err(database_error)?
            .flatten()
            .map(|text| serde_json::from_str(&text).map_err(|_| DAMAGED.into()))
            .transpose()
    }

    /// Nothing is kept without a chosen profile.
    #[cfg(not(target_os = "ios"))]
    pub fn set_sign_ins(&mut self, sign_ins: &SignIns) -> Result<(), String> {
        let text = serde_json::to_string(sign_ins).map_err(|_| DAMAGED)?;
        self.db
            .execute("UPDATE system_start SET sign_ins = ?1", [text])
            .map_err(database_error)?;
        Ok(())
    }
}

#[cfg(test)]
impl<V: CredentialStore> ProfileStore<V> {
    pub(crate) fn damage_sign_ins(&mut self) {
        self.db
            .execute("UPDATE system_start SET sign_ins = '{}'", [])
            .unwrap();
    }

    /// Counts the changes made so far.
    pub(crate) fn writes(&self) -> u64 {
        self.db.total_changes()
    }
}
