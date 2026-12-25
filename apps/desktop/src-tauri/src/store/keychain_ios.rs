//! Not built yet: `keyring` with `apple-native`, as on macOS. Until then every
//! profile lasts for the session only.
use super::{CredentialStore, DELETE_FAILED, LOAD_FAILED, SAVE_FAILED};
use std::path::Path;
use zeroize::Zeroizing;

pub struct SystemKeychain;

impl SystemKeychain {
    pub fn new(_: &Path) -> Self {
        Self
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self
    }
}

impl CredentialStore for SystemKeychain {
    fn load(&self, _: &str) -> Result<Option<Zeroizing<String>>, String> {
        Err(LOAD_FAILED.into())
    }
    fn save(&self, _: &str, _: &str) -> Result<(), String> {
        Err(SAVE_FAILED.into())
    }
    fn delete(&self, _: &str) -> Result<(), String> {
        Err(DELETE_FAILED.into())
    }
    fn load_login(&self, _: &str) -> Result<Option<Zeroizing<String>>, String> {
        Err(LOAD_FAILED.into())
    }
    fn save_login(&self, _: &str, _: &str) -> Result<(), String> {
        Err(SAVE_FAILED.into())
    }
    fn delete_login(&self, _: &str) -> Result<(), String> {
        Err(DELETE_FAILED.into())
    }
}
