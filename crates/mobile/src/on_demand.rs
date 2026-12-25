//! What iOS's "Connect On Demand" connects with: iOS starts the extension
//! without a request then, so the app leaves one where both can read it,
//! beside how the sign-ins with its profile went. The app writes the request
//! and removes it; the extension reads it, and both note a refused sign-in.
use mastervpn_core::{
    auto_connect::{Hold, SignIns},
    connection::model::{ConnectionSnapshot, FailureCode},
};
use zeroize::Zeroizing;

/// The items the app and its extension share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Item {
    /// A `Request` to connect, as the app would send it. Holds a profile with
    /// its keys and sign-in.
    Request,
    /// [`SignIns`], without a secret.
    SignIns,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("The app has no keychain group to share with its VPN extension.")]
    NoGroup,
    #[error("The keychain shared with the VPN extension failed (error {0}).")]
    Keychain(i32),
    #[error("What the app shares with its VPN extension is damaged.")]
    Damaged,
}

/// Where the items are kept.
pub(crate) trait Store {
    fn load(&self, item: Item) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;
    fn save(&self, item: Item, value: &[u8]) -> Result<(), StoreError>;
    /// Nothing to delete is no error.
    fn delete(&self, item: Item) -> Result<(), StoreError>;
}

/// Why a start by iOS does not connect.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NoRequest {
    /// The server refused the sign-in, and the user has not acted since.
    Refused(FailureCode),
    /// In words.
    Failed(String),
}

impl From<StoreError> for NoRequest {
    fn from(error: StoreError) -> Self {
        Self::Failed(error.to_string())
    }
}

pub(crate) fn sign_ins(store: &impl Store) -> Result<Option<SignIns>, StoreError> {
    store
        .load(Item::SignIns)?
        .map(|json| serde_json::from_slice(&json).map_err(|_| StoreError::Damaged))
        .transpose()
}

pub(crate) fn save_sign_ins(store: &impl Store, sign_ins: &SignIns) -> Result<(), StoreError> {
    let json = serde_json::to_vec(sign_ins).map_err(|_| StoreError::Damaged)?;
    store.save(Item::SignIns, &json)
}

/// The request for a start by iOS at `now`, in Unix milliseconds, which counts
/// as an attempt. Nothing is contacted without one.
pub(crate) fn request(store: &impl Store, now: u64) -> Result<Zeroizing<Vec<u8>>, NoRequest> {
    let nothing = || NoRequest::Failed("Open MasterVPN and connect a profile there.".into());
    let request = store.load(Item::Request)?.ok_or_else(nothing)?;
    // The app writes them first. Without them a refusal could be forgotten.
    let mut sign_ins = sign_ins(store)?.ok_or_else(nothing)?;
    // Another network cannot be told from the one that refused.
    sign_ins.moved();
    match sign_ins.hold(now) {
        None => {}
        Some(Hold::Refused(failure) | Hold::RefusedHere(failure)) => {
            return Err(NoRequest::Refused(failure));
        }
        Some(Hold::Attempts) => {
            let words = "Too many attempts within an hour.";
            return Err(NoRequest::Failed(words.into()));
        }
    }
    sign_ins.attempt(now);
    save_sign_ins(store, &sign_ins)?;
    Ok(request)
}

/// Notes what a session came to, whoever started it.
pub(crate) fn observe(
    store: &impl Store,
    connection: &ConnectionSnapshot,
) -> Result<(), StoreError> {
    let Some(before) = sign_ins(store)? else {
        return Ok(());
    };
    let mut after = before.clone();
    after.observe(connection);
    if after == before {
        return Ok(());
    }
    save_sign_ins(store, &after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope;
    use mastervpn_core::{
        auto_connect::HOURLY_ATTEMPTS,
        connection::model::{ConnectionPhase, SessionIdentity},
        model::Protocol,
    };
    use mastervpn_ipc::{Command, ErrorCode, PROTOCOL_VERSION, Request, Response, frame};
    use std::cell::{Cell, RefCell};

    const NOW: u64 = 1_800_000_000_000;

    #[derive(Default)]
    struct Memory {
        request: RefCell<Option<Vec<u8>>>,
        sign_ins: RefCell<Option<Vec<u8>>>,
        unreadable: RefCell<Option<StoreError>>,
        read_only: Cell<bool>,
    }

    impl Memory {
        fn at(&self, item: Item) -> &RefCell<Option<Vec<u8>>> {
            match item {
                Item::Request => &self.request,
                Item::SignIns => &self.sign_ins,
            }
        }

        /// As the app leaves it.
        fn prepared() -> Self {
            let memory = Self::default();
            save_sign_ins(&memory, &SignIns::new("office".into(), 1, Protocol::SSTP)).unwrap();
            memory.save(Item::Request, &connect()).unwrap();
            memory
        }
    }

    impl Store for Memory {
        fn load(&self, item: Item) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            if let Some(error) = self.unreadable.borrow().clone() {
                return Err(error);
            }
            Ok(self.at(item).borrow().clone().map(Zeroizing::new))
        }
        fn save(&self, item: Item, value: &[u8]) -> Result<(), StoreError> {
            if self.read_only.get() {
                return Err(StoreError::Keychain(-34018));
            }
            *self.at(item).borrow_mut() = Some(value.to_vec());
            Ok(())
        }
        fn delete(&self, item: Item) -> Result<(), StoreError> {
            *self.at(item).borrow_mut() = None;
            Ok(())
        }
    }

    fn connect() -> Vec<u8> {
        let command = Command::Connect {
            profile_id: "office".into(),
            profile_revision: 1,
            source: "synthetic".to_owned().into(),
            allow_bootstrap_dns: false,
            destinations: None,
            allow_lan: true,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            domains: None,
            dns: None,
        };
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 1,
            command,
        };
        frame::encode_body(&request).unwrap().to_vec()
    }

    fn session(phase: ConnectionPhase, failure: Option<FailureCode>) -> ConnectionSnapshot {
        ConnectionSnapshot {
            session: Some(SessionIdentity {
                id: "session".into(),
                profile_id: "office".into(),
                profile_revision: 1,
            }),
            phase,
            failure,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn the_stored_request_reaches_the_controller_as_the_apps_own() {
        let request = request(&Memory::prepared(), NOW).unwrap();
        let reply = envelope::answer(&request, async |request| {
            assert!(matches!(
                &request.command,
                Command::Connect { profile_id, allow_lan: true, .. } if profile_id == "office"
            ));
            Response {
                protocol_version: PROTOCOL_VERSION,
                request_id: request.request_id,
                result: Err(ErrorCode::Busy),
            }
        });
        assert!(reply.await.is_some());
    }

    #[test]
    fn a_start_without_a_request_or_its_sign_ins_fails() {
        let failed = |memory: &Memory| {
            assert!(matches!(request(memory, NOW), Err(NoRequest::Failed(_))));
        };
        failed(&Memory::default());
        for item in [Item::Request, Item::SignIns] {
            let memory = Memory::prepared();
            memory.delete(item).unwrap();
            failed(&memory);
        }
        let memory = Memory::prepared();
        memory.save(Item::SignIns, b"{}").unwrap();
        failed(&memory);
        // The entitlement is missing, or the device was not unlocked yet.
        for error in [StoreError::NoGroup, StoreError::Keychain(-25308)] {
            let memory = Memory::prepared();
            memory.unreadable.replace(Some(error));
            failed(&memory);
        }
        // The attempt could not be counted.
        let memory = Memory::prepared();
        memory.read_only.set(true);
        failed(&memory);
    }

    #[test]
    fn a_refused_sign_in_fails_every_later_start_until_the_profile_connects() {
        let memory = Memory::prepared();
        let refused = FailureCode::AuthenticationRejected;
        observe(&memory, &session(ConnectionPhase::Failed, Some(refused))).unwrap();
        for _ in 0..3 {
            assert_eq!(request(&memory, NOW), Err(NoRequest::Refused(refused)));
        }
        observe(&memory, &session(ConnectionPhase::Connected, None)).unwrap();
        assert!(request(&memory, NOW).is_ok());
    }

    #[test]
    fn what_anyone_on_the_network_can_cause_stops_no_start_for_good() {
        let memory = Memory::prepared();
        for failure in [
            FailureCode::CertificateRejected,
            FailureCode::PeerUnreachable,
        ] {
            observe(&memory, &session(ConnectionPhase::Failed, Some(failure))).unwrap();
            assert!(request(&memory, NOW).is_ok(), "{failure:?}");
        }
        for _ in 2..HOURLY_ATTEMPTS {
            assert!(request(&memory, NOW).is_ok());
        }
        assert!(matches!(request(&memory, NOW), Err(NoRequest::Failed(_))));
        assert!(request(&memory, NOW + 3_600_000).is_ok());
    }

    #[test]
    fn without_a_chosen_profile_nothing_is_noted() {
        let memory = Memory::default();
        let failure = Some(FailureCode::AuthenticationRejected);
        observe(&memory, &session(ConnectionPhase::Failed, failure)).unwrap();
        assert!(memory.sign_ins.borrow().is_none());
    }
}
