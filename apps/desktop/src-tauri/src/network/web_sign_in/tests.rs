use super::*;
use crate::{
    DesktopState,
    store::{ProfileStore, SystemKeychain},
};
use mastervpn_core::{
    connection::model::{ConnectionSnapshot, SessionIdentity},
    import::parse_import_with,
    model::{OpenVpnWebSignIn, Protocol},
    openvpn::profile::Consents,
};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const HOST: &str = "login.example.com";
const URL: &str = "https://login.example.com/start?code=synthetic";

struct Fake {
    session: SessionIdentity,
    url: &'static str,
    asked: Mutex<Vec<(String, bool)>>,
}

impl ControllerClient for Fake {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        assert!(matches!(command, Command::Status {}));
        Ok(ControllerStatus {
            network_changes: 0,
            version: "test".into(),
            tunnel_available: true,
            supported_protocols: vec![Protocol::OpenVPN],
            unavailable_protocols: Vec::new(),
            supported_features: Vec::new(),
            checks: vec![],
            connection: ConnectionSnapshot {
                session: Some(self.session.clone()),
                ..Default::default()
            },
            lockdown: None,
            app_rules: None,
        })
    }
    async fn open_sign_in(
        &self,
        session: String,
        host: String,
        approve: bool,
    ) -> Result<Zeroizing<String>, ClientError> {
        assert_eq!(session, self.session.id);
        self.asked.lock().unwrap().push((host, approve));
        Ok(self.url.to_owned().into())
    }
}

/// A profile with one sign-in site, its session, and a controller that
/// answers with `url`.
fn fixture(url: &'static str) -> (SharedState, Fake) {
    let source = include_str!("../../../../../../experiments/openvpn/fixture.ovpn");
    let consents = Consents {
        web_sign_in: Some(OpenVpnWebSignIn {
            sites: vec!["*.idp.example".into()],
        }),
        ..Consents::default()
    };
    let profile = parse_import_with(source.to_owned().into(), consents).unwrap();
    let database = rusqlite::Connection::open_in_memory().unwrap();
    let directory = std::env::temp_dir();
    let mut profiles = ProfileStore::new(database, SystemKeychain::new(&directory)).unwrap();
    let id = profiles.save("Sign-in", &profile, false).unwrap().id;
    let state = Arc::new(Mutex::new(DesktopState {
        profiles,
        pending: None,
    }));
    let session = SessionIdentity {
        id: Uuid::new_v4().to_string(),
        profile_id: id,
        profile_revision: 1,
    };
    let asked = Mutex::default();
    (
        state,
        Fake {
            session,
            url,
            asked,
        },
    )
}

/// The profile's sites afterwards, the page opened, and the result.
fn press(
    url: &'static str,
    approve: bool,
    browser: Result<(), ()>,
) -> (Vec<String>, Option<String>, Result<(), String>) {
    let (state, client) = fixture(url);
    let mut opened = None;
    let session = client.session.id.clone();
    let result = tauri::async_runtime::block_on(open_using(
        state.clone(),
        session,
        HOST.into(),
        approve,
        &client,
        |url| {
            opened = Some(url.to_owned());
            browser
        },
    ));
    assert_eq!(*client.asked.lock().unwrap(), [(HOST.to_owned(), approve)]);
    let state = state.lock().unwrap();
    let loaded = state.profiles.load(&client.session.profile_id).unwrap();
    assert_eq!(loaded.record.revision, 1);
    let sites = loaded.record.summary.web_sign_in.unwrap().sites;
    (sites, opened, result)
}

#[test]
fn a_page_opens_after_the_press_and_an_approved_host_is_kept_with_the_profile() {
    if !ENABLED {
        return;
    }
    let (sites, opened, result) = press(URL, false, Ok(()));
    assert_eq!(sites, ["*.idp.example"]);
    assert_eq!((opened.as_deref(), result), (Some(URL), Ok(())));
    let (sites, opened, result) = press(URL, true, Err(()));
    assert_eq!(sites, ["*.idp.example", HOST]);
    assert_eq!(opened.as_deref(), Some(URL));
    assert!(result.is_err());
}

#[test]
fn only_an_https_page_of_the_shown_host_reaches_the_browser() {
    if !ENABLED {
        return;
    }
    for url in [
        "https://other.example.com/",
        "http://login.example.com/",
        "https://login.example.com@evil.example/",
        "file:///etc/passwd",
        "",
    ] {
        let (sites, opened, result) = press(url, true, Ok(()));
        assert_eq!((sites.len(), opened), (1, None));
        assert_eq!(result, Err(ClientError::InvalidResponse.to_string()));
    }
    // Another session's page is never asked for.
    let (state, client) = fixture(URL);
    let other = Uuid::new_v4().to_string();
    let result = open_using(state, other, HOST.into(), true, &client, |_| unreachable!());
    assert!(tauri::async_runtime::block_on(result).is_err());
    assert!(client.asked.lock().unwrap().is_empty());
}
