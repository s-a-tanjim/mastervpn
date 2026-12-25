//! A keychain in the memory of the tests, for what needs stored profiles.
use keyring::{
    Error, Result,
    credential::{Credential, CredentialApi, CredentialBuilderApi},
};
use std::{
    any::Any,
    collections::BTreeMap,
    sync::{LazyLock, Mutex, Once},
};

type Place = (String, String);
static SECRETS: LazyLock<Mutex<BTreeMap<Place, Vec<u8>>>> = LazyLock::new(Mutex::default);

struct Memory(Place);

impl CredentialApi for Memory {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        let mut secrets = SECRETS.lock().unwrap();
        secrets.insert(self.0.clone(), secret.to_vec());
        Ok(())
    }
    fn get_secret(&self) -> Result<Vec<u8>> {
        let secrets = SECRETS.lock().unwrap();
        secrets.get(&self.0).cloned().ok_or(Error::NoEntry)
    }
    fn delete_credential(&self) -> Result<()> {
        let removed = SECRETS.lock().unwrap().remove(&self.0);
        removed.map(drop).ok_or(Error::NoEntry)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct Builder;
impl CredentialBuilderApi for Builder {
    fn build(&self, _: Option<&str>, service: &str, user: &str) -> Result<Box<Credential>> {
        Ok(Box::new(Memory((service.into(), user.into()))))
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Every test of this process uses it from now on.
pub(crate) fn install() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| keyring::set_default_credential_builder(Box::new(Builder)));
}
