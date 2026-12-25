//! Secrets as files, one per credential slot, where the system's keychain has
//! no room (Windows) or an app is given a key only (Android). The system seals
//! each file for this user and device.
use super::{PROXY_SUFFIX, credential_id};
use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "android")]
mod sealing {
    use mastervpn_mobile::android::vault;
    use std::io;
    use zeroize::Zeroizing;

    pub fn protect(context: &[u8], secret: &[u8]) -> io::Result<Vec<u8>> {
        vault::seal(context, secret).map_err(io::Error::other)
    }

    pub fn unprotect(context: &[u8], sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        vault::open(context, sealed).map_err(io::Error::other)
    }
}
#[cfg(windows)]
use super::dpapi as sealing;

pub struct VaultFiles {
    directory: PathBuf,
    /// What the secrets are; part of what each is sealed for.
    purpose: &'static str,
}

impl VaultFiles {
    pub fn new(directory: PathBuf, purpose: &'static str) -> Self {
        Self { directory, purpose }
    }

    fn path(&self, id: &str) -> io::Result<PathBuf> {
        let profile = id.strip_suffix(PROXY_SUFFIX).unwrap_or(id);
        credential_id(profile).map_err(io::Error::other)?;
        Ok(self.directory.join(format!("{id}.bin")))
    }

    /// Binds a file to its slot: copied to another it does not open.
    fn context(&self, id: &str) -> Vec<u8> {
        [self.purpose.as_bytes(), id.as_bytes()].join(&0)
    }

    /// Durable before it returns: the profile row that references this slot
    /// is committed right after.
    pub fn save(&self, id: &str, secret: &str) -> io::Result<()> {
        let target = self.path(id)?;
        fs::create_dir_all(&self.directory)?;
        let sealed = sealing::protect(&self.context(id), secret.as_bytes())?;
        let temporary = target.with_extension("tmp");
        let mut file = fs::File::create(&temporary)?;
        file.write_all(&sealed)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &target)?;
        sync_directory(&self.directory)
    }

    /// `None` when this slot has no file.
    pub fn load(&self, id: &str) -> io::Result<Option<Zeroizing<String>>> {
        let sealed = match fs::read(self.path(id)?) {
            Ok(sealed) => sealed,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut plain = sealing::unprotect(&self.context(id), &sealed)?;
        match String::from_utf8(std::mem::take(&mut *plain)) {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(error) => {
                error.into_bytes().zeroize();
                Err(io::ErrorKind::InvalidData.into())
            }
        }
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        let target = self.path(id)?;
        let _ = fs::remove_file(target.with_extension("tmp"));
        match fs::remove_file(target) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// Makes a rename last. Windows cannot open a directory for this.
fn sync_directory(directory: &Path) -> io::Result<()> {
    if cfg!(unix) {
        fs::File::open(directory)?.sync_all()?;
    }
    Ok(())
}

#[cfg(all(test, not(any(windows, target_os = "android"))))]
use tests::sealing;

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    /// Stands in for the system: the context, then the secret, both plain.
    #[cfg(not(any(windows, target_os = "android")))]
    pub(super) mod sealing {
        use std::io;
        use zeroize::Zeroizing;

        pub fn protect(context: &[u8], secret: &[u8]) -> io::Result<Vec<u8>> {
            Ok([context, secret].concat())
        }

        pub fn unprotect(context: &[u8], sealed: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
            let secret = sealed
                .strip_prefix(context)
                .ok_or(io::ErrorKind::InvalidData)?;
            Ok(Zeroizing::new(secret.to_vec()))
        }
    }

    #[test]
    fn holds_large_profiles_and_sign_ins_bound_to_their_slot() {
        let directory =
            std::env::temp_dir().join(format!("mastervpn-vault-test-{}", Uuid::new_v4()));
        let vault = VaultFiles::new(directory.clone(), "test");
        let (a, b) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
        // Over Credential Manager's 2560-byte limit, like an .ovpn with inline certificates.
        let secret = "client\n".repeat(12 * 1024 / 7);
        vault.save(&a, &secret).unwrap();
        assert_eq!(vault.load(&a).unwrap().unwrap().as_str(), secret);
        assert!(vault.load(&b).unwrap().is_none());

        // A file moved to another slot, or to another vault, does not open.
        let file = |id: &str| directory.join(format!("{id}.bin"));
        std::fs::copy(file(&a), file(&b)).unwrap();
        assert!(vault.load(&b).is_err());
        assert!(
            VaultFiles::new(directory.clone(), "other")
                .load(&a)
                .is_err()
        );

        // The proxy's sign-in is beside the profile's.
        let proxy = super::super::proxy_slot(&a);
        vault.save(&proxy, "proxy").unwrap();
        assert_eq!(vault.load(&proxy).unwrap().unwrap().as_str(), "proxy");
        assert_eq!(vault.load(&a).unwrap().unwrap().as_str(), secret);

        vault.delete(&a).unwrap();
        vault.delete(&a).unwrap();
        assert!(vault.load(&a).unwrap().is_none());
        assert!(vault.load(&proxy).unwrap().is_some());
        for bad in ["../escape", "../escape.proxy", ".proxy", ""] {
            assert!(vault.load(bad).is_err(), "{bad:?}");
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
