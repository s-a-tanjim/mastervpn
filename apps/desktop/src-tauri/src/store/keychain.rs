//! The keychain of a desktop, and of an iPhone, where it is the app's own: no
//! other app reads it, and neither does the tunnel extension.
use super::{CredentialStore, DELETE_FAILED, LOAD_FAILED, LOGINS, PROFILES, SAVE_FAILED};
#[cfg(windows)]
use super::{secret_text, vault_files::VaultFiles};
use std::path::Path;
use zeroize::Zeroizing;

#[cfg(all(target_os = "linux", not(test)))]
use super::secret_service::entry;
/// Tests have a keychain of their own, which stands in for `keyring`'s.
#[cfg(any(not(target_os = "linux"), test))]
fn entry(service: &str, user: &str) -> keyring::Result<keyring::Entry> {
    keyring::Entry::new(service, user)
}

/// Profiles go to the platform keychain. On Windows, Credential Manager holds
/// at most 2560 bytes per credential, too little for an OpenVPN profile with
/// inline certificates, so profiles are DPAPI-encrypted files in `vault`
/// instead (see [`VaultFiles`]); logins stay in Credential Manager.
pub struct SystemKeychain {
    #[cfg(windows)]
    vault: VaultFiles,
}

impl SystemKeychain {
    /// `directory` is the app data directory; only Windows uses it.
    pub fn new(directory: &Path) -> Self {
        #[cfg(not(windows))]
        let _ = directory;
        Self {
            #[cfg(windows)]
            vault: VaultFiles::new(directory.join("vault"), PROFILES),
        }
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self::new(&std::env::temp_dir().join("mastervpn-test-data"))
    }

    fn delete_keyring_profile(id: &str) -> Result<(), String> {
        match entry(PROFILES, id).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(DELETE_FAILED.into()),
        }
    }
}

impl CredentialStore for SystemKeychain {
    fn load(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        #[cfg(windows)]
        match self.vault.load(id) {
            Ok(Some(secret)) => return Ok(Some(secret)),
            // Profiles saved before the vault existed are in Credential Manager.
            Ok(None) => {}
            Err(_) => return Err(LOAD_FAILED.into()),
        }
        match entry(PROFILES, id).and_then(|e| e.get_password()) {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(LOAD_FAILED.into()),
        }
    }
    fn save(&self, id: &str, secret: &str) -> Result<(), String> {
        #[cfg(windows)]
        let saved = self.vault.save(id, secret).is_ok();
        #[cfg(not(windows))]
        let saved = entry(PROFILES, id)
            .and_then(|e| e.set_password(secret))
            .is_ok();
        if saved {
            Ok(())
        } else {
            Err(SAVE_FAILED.into())
        }
    }
    fn delete(&self, id: &str) -> Result<(), String> {
        #[cfg(windows)]
        self.vault
            .delete(id)
            .map_err(|_| DELETE_FAILED.to_owned())?;
        Self::delete_keyring_profile(id)
    }
    fn load_login(&self, id: &str) -> Result<Option<Zeroizing<String>>, String> {
        match entry(LOGINS, id).and_then(|e| read_login(&e)) {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => {
                Err("Could not read the saved password. Unlock your keychain and retry.".into())
            }
        }
    }
    fn save_login(&self, id: &str, secret: &str) -> Result<(), String> {
        entry(LOGINS, id).and_then(|e| write_login(&e, secret))
            .map_err(|_| "Could not save the password to your system keychain. Unlock it and retry, or turn off Remember.".into())
    }
    fn delete_login(&self, id: &str) -> Result<(), String> {
        match entry(LOGINS, id).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => {
                Err("Could not remove the saved password. Unlock your keychain and retry.".into())
            }
        }
    }
}

#[cfg(not(windows))]
pub(super) fn write_login(entry: &keyring::Entry, secret: &str) -> keyring::Result<()> {
    entry.set_password(secret)
}
#[cfg(not(windows))]
pub(super) fn read_login(entry: &keyring::Entry) -> keyring::Result<String> {
    entry.get_password()
}

/// As bytes: `set_password` stores UTF-16, twice the size of this ASCII text,
/// and a credential holds at most 2560 bytes. A long sign-in outside ASCII can
/// be shorter in UTF-16 than encoded; Credential Manager keeps any text intact.
#[cfg(windows)]
pub(super) fn write_login(entry: &keyring::Entry, secret: &str) -> keyring::Result<()> {
    match (
        entry.set_secret(secret.as_bytes()),
        secret_text::decode(secret),
    ) {
        (Err(keyring::Error::TooLong(..)), Some(plain)) => entry.set_password(&plain),
        (result, _) => result,
    }
}
/// UTF-16 are the sign-ins too long for the one-line form or older than it.
#[cfg(windows)]
pub(super) fn read_login(entry: &keyring::Entry) -> keyring::Result<String> {
    let bytes = Zeroizing::new(entry.get_secret()?);
    match std::str::from_utf8(&bytes) {
        Ok(text) if text.starts_with(secret_text::PREFIX) => Ok(text.to_owned()),
        _ => entry.get_password(),
    }
}
