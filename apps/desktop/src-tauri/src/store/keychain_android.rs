//! On Android a profile and its sign-ins are files that a key of the Android
//! Keystore seals. The keychain has no other place for them.
use super::{
    CredentialStore, DELETE_FAILED, LOAD_FAILED, LOGINS, PROFILES, SAVE_FAILED,
    vault_files::VaultFiles,
};
use std::path::Path;
use zeroize::Zeroizing;

pub struct SystemKeychain {
    profiles: VaultFiles,
    logins: VaultFiles,
}

impl SystemKeychain {
    /// `directory` is the app data directory, which only this app can read.
    pub fn new(directory: &Path) -> Self {
        Self {
            profiles: VaultFiles::new(directory.join("vault"), PROFILES),
            logins: VaultFiles::new(directory.join("logins"), LOGINS),
        }
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self::new(&std::env::temp_dir().join("mastervpn-test-data"))
    }
}

impl CredentialStore for SystemKeychain {
    fn load(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        self.profiles.load(id).map_err(|_| LOAD_FAILED.into())
    }
    fn save(&self, id: &str, secret: &str) -> Result<(), String> {
        self.profiles
            .save(id, secret)
            .map_err(|_| SAVE_FAILED.into())
    }
    fn delete(&self, id: &str) -> Result<(), String> {
        self.profiles.delete(id).map_err(|_| DELETE_FAILED.into())
    }
    fn load_login(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        self.logins
            .load(id)
            .map_err(|_| "Could not read the saved password.".into())
    }
    fn save_login(&self, id: &str, secret: &str) -> Result<(), String> {
        self.logins.save(id, secret).map_err(|_| {
            "Could not save the password. Turn off Remember to connect without saving it.".into()
        })
    }
    fn delete_login(&self, id: &str) -> Result<(), String> {
        self.logins
            .delete(id)
            .map_err(|_| "Could not remove the saved password.".into())
    }
}
