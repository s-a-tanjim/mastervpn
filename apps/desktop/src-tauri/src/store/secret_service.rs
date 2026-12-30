//! The Secret Service through a session that encrypts secrets on the bus.
//! `keyring` encrypts only with a feature that also locks another client, with
//! an old zbus. Items are the ones `keyring` finds and makes.
use dbus_secret_service::{EncryptionType, Item, SecretService};
use keyring::{Entry, Error, Result, credential::CredentialApi, secret_service::SsCredential};
use std::{any::Any, collections::HashMap};

struct EncryptedItem(SsCredential);

pub(super) fn entry(service: &str, user: &str) -> Result<Entry> {
    let item = SsCredential::new_with_target(None, service, user)?;
    Ok(Entry::new_with_credential(Box::new(EncryptedItem(item))))
}

fn connect() -> Result<SecretService> {
    SecretService::connect(EncryptionType::Dh).map_err(failure)
}

fn failure(error: dbus_secret_service::Error) -> Error {
    Error::PlatformFailure(Box::new(error))
}

impl EncryptedItem {
    fn attributes(&self) -> HashMap<&str, &str> {
        let attributes = self.0.attributes.iter();
        attributes.map(|(k, v)| (k.as_str(), v.as_str())).collect()
    }

    /// Unlocks the one item this names and hands it to `act`.
    fn with_item<T>(
        &self,
        service: &SecretService,
        act: impl FnOnce(&Item) -> std::result::Result<T, dbus_secret_service::Error>,
    ) -> Result<T> {
        let mut named = self.attributes();
        // `keyring` does not look for it either.
        named.remove("application");
        let found = service.search_items(named).map_err(failure)?;
        let mut items = found.unlocked.into_iter().chain(found.locked);
        let item = items.next().ok_or(Error::NoEntry)?;
        if items.next().is_some() {
            return Err(Error::Ambiguous(Vec::new()));
        }
        item.is_locked()
            .and_then(|locked| if locked { item.unlock() } else { Ok(()) })
            .and_then(|()| act(&item))
            .map_err(failure)
    }
}

impl CredentialApi for EncryptedItem {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        const TEXT: &str = "text/plain";
        let service = connect()?;
        match self.with_item(&service, |item| item.set_secret(secret, TEXT)) {
            Err(Error::NoEntry) => {}
            result => return result,
        }
        let collection = service.get_default_collection().map_err(failure)?;
        if collection.is_locked().map_err(failure)? {
            collection.unlock().map_err(failure)?;
        }
        collection
            .create_item(&self.0.label, self.attributes(), secret, true, TEXT)
            .map(drop)
            .map_err(failure)
    }
    fn get_secret(&self) -> Result<Vec<u8>> {
        self.with_item(&connect()?, |item| item.get_secret())
    }
    fn delete_credential(&self) -> Result<()> {
        self.with_item(&connect()?, |item| item.delete())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    /// Listens on the bus while a secret is saved, read and removed.
    #[test]
    #[ignore = "needs a Secret Service on a bus of its own: see docs/development.md"]
    fn secrets_cross_the_bus_encrypted_and_keyring_finds_the_same_items() {
        const SERVICE: &str = "app.mastervpn.test";
        const SECRET: &str = "synthetic-secret-on-the-bus";
        let mut listener = Command::new("dbus-monitor")
            .arg("--session")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));

        let encrypted = entry(SERVICE, "one").unwrap();
        encrypted.set_password("replaced below").unwrap();
        encrypted.set_password(SECRET).unwrap();
        assert_eq!(encrypted.get_password().unwrap(), SECRET);
        std::thread::sleep(std::time::Duration::from_secs(1));
        listener.kill().unwrap();
        let heard = listener.wait_with_output().unwrap().stdout;
        let heard = String::from_utf8_lossy(&heard);
        assert!(heard.contains("CreateItem") && heard.contains("GetSecret"));
        assert!(heard.contains("dh-ietf1024-sha256-aes128-cbc-pkcs7"));
        // dbus-monitor writes the bytes of a secret as text or in hexadecimal.
        let hexadecimal: Vec<_> = SECRET.bytes().map(|b| format!("{b:02x}")).collect();
        let one_line = heard.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(!heard.contains(SECRET) && !one_line.contains(&hexadecimal.join(" ")));

        // Items of earlier versions, which came from `keyring` itself.
        let keyring = SsCredential::new_with_target(None, SERVICE, "one").unwrap();
        assert_eq!(keyring.get_password().unwrap(), SECRET);
        keyring.set_password("from keyring").unwrap();
        assert_eq!(encrypted.get_password().unwrap(), "from keyring");
        encrypted.delete_credential().unwrap();
        assert!(matches!(encrypted.get_password(), Err(Error::NoEntry)));
        assert!(matches!(keyring.get_password(), Err(Error::NoEntry)));
    }
}
