use super::*;
use crate::{DesktopState, store::ProfileStore, store::SystemKeychain, store::memory_keychain};
use mastervpn_core::{import::parse_import, model::Protocol};
use mastervpn_ipc::{Command, ControllerStatus, client::ClientError};
use std::sync::{Arc, Mutex};

/// A controller that takes every Connect, or none.
struct Server {
    refuses: bool,
}

impl ControllerClient for Server {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        if self.refuses && !matches!(command, Command::Status {}) {
            return Err(ClientError::NetworkingUnavailable);
        }
        Ok(ControllerStatus {
            network_changes: 0,
            version: "test".into(),
            tunnel_available: true,
            supported_protocols: vec![Protocol::WireGuard, Protocol::OpenVPN, Protocol::L2TP],
            unavailable_protocols: Vec::new(),
            supported_features: Vec::new(),
            checks: Vec::new(),
            connection: Default::default(),
            lockdown: None,
            app_rules: None,
        })
    }
}

#[derive(Default)]
struct Told(Mutex<Vec<&'static str>>);

impl SystemStart for Told {
    async fn changed(&self) {
        self.0.lock().unwrap().push("changed");
    }
    async fn resume(&self) {
        self.0.lock().unwrap().push("resume");
    }
}

fn save(state: &SharedState, source: String) -> String {
    let profile = parse_import(source.into()).unwrap();
    let mut state = state.lock().unwrap();
    state.profiles.save("Office", &profile, true).unwrap().id
}

/// A profile of each kind and what the user reviews for it.
fn reviews(state: &SharedState) -> [(String, Review); 3] {
    let wireguard = include_str!("../../../../../../tests/fixtures/wireguard-test.conf")
        .replace("vpn.example.com", "192.0.2.1");
    let openvpn = include_str!("../../../../../../experiments/openvpn/fixture.ovpn").to_owned();
    let l2tp = serde_json::json!({
        "format": "mastervpn-remote-access", "version": 1, "protocol": "L2TP",
        "server": "192.0.2.1", "l2tp": { "psk": "shared" },
    });
    let signed_in = |remote: bool| {
        let mut input = serde_json::json!({
            "expectedRevision": 1, "allowBootstrapDns": false, "allowLan": false,
            "destinations": ["198.51.100.0/24"], "username": "alice", "password": "secret",
            "rememberCredentials": true,
        });
        if remote {
            input["remote"] = 0.into();
            input["response"] = "".into();
            input["proxyUsername"] = "".into();
            input["proxyPassword"] = "".into();
        } else {
            input["code"] = "".into();
        }
        input
    };
    [
        (save(state, wireguard), Review::WireGuard(None)),
        (
            save(state, openvpn),
            Review::OpenVpn(serde_json::from_value(signed_in(true)).unwrap()),
        ),
        (
            save(state, l2tp.to_string()),
            Review::RemoteAccess(serde_json::from_value(signed_in(false)).unwrap()),
        ),
    ]
}

#[tokio::test]
async fn the_system_hears_of_every_connect_and_resumes_after_one_that_worked() {
    memory_keychain::install();
    for (refuses, wanted) in [(false, &["changed", "resume"][..]), (true, &["changed"])] {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let state: SharedState = Arc::new(Mutex::new(DesktopState {
            profiles: ProfileStore::new(db, SystemKeychain::for_tests()).unwrap(),
            pending: None,
        }));
        for (id, review) in reviews(&state) {
            let told = Told::default();
            let answer = connect_using(state.clone(), id, review, &Server { refuses }, &told).await;
            assert_eq!(answer.is_err(), refuses, "{answer:?}");
            assert_eq!(told.0.lock().unwrap().as_slice(), wanted);
        }
    }
}
