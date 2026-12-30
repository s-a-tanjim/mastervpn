//! What iOS's "Connect On Demand" connects with: iOS starts the extension
//! without a request then, so the app leaves one where both can read it,
//! beside how the sign-ins with its profile went. The app writes the request
//! and removes it; the extension reads it, and both note a refused sign-in.
use mastervpn_core::{
    auto_connect::{Hold, SignIns, refusal},
    connection::model::{ConnectionSnapshot, FailureCode},
};
use std::time::Duration;
use zeroize::Zeroizing;

/// The items the app and its extension share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Item {
    /// A `Request` to connect, as the app would send it. Holds a profile with
    /// its keys and sign-in.
    Request,
    /// [`SignIns`], without a secret.
    SignIns,
    /// There while the user wants no connection by iOS, though a profile is
    /// chosen. Holds nothing.
    Paused,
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
    /// Whether it is there, without reading it.
    fn has(&self, item: Item) -> Result<bool, StoreError>;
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
    if let Some(millis) = sign_ins.wait(now) {
        let seconds = millis.div_ceil(1000);
        return Err(NoRequest::Failed(format!(
            "The last attempt failed. The next can be made in {seconds} s."
        )));
    }
    sign_ins.attempt(now);
    save_sign_ins(store, &sign_ins)?;
    Ok(request)
}

/// Notes what a session came to, whoever started it. After a refusal that
/// cannot be noted iOS has nothing to connect with, until the app leaves a
/// request again.
pub(crate) fn observe(
    store: &impl Store,
    connection: &ConnectionSnapshot,
) -> Result<(), StoreError> {
    let noted = note(store, |sign_ins| sign_ins.observe(connection));
    if noted.is_err() && refusal(connection).is_some() {
        store.delete(Item::Request)?;
    }
    noted
}

/// Notes that a session of iOS's own start waits for an answer of the user's.
/// One that cannot be noted leaves iOS nothing to connect with either.
pub(crate) fn needs_answer(
    store: &impl Store,
    connection: &ConnectionSnapshot,
) -> Result<(), StoreError> {
    let noted = note(store, |sign_ins| sign_ins.needs_answer(connection));
    if noted.is_err() {
        store.delete(Item::Request)?;
    }
    noted
}

fn note(store: &impl Store, change: impl FnOnce(&mut SignIns)) -> Result<(), StoreError> {
    let Some(before) = sign_ins(store)? else {
        return Ok(());
    };
    let mut after = before.clone();
    change(&mut after);
    if after == before {
        return Ok(());
    }
    save_sign_ins(store, &after)
}

/// iOS's own setting. The user has it too, in iOS's settings.
pub trait Setting {
    /// `false` too without a VPN configuration.
    fn is_on(&self) -> impl Future<Output = bool> + Send;
    /// The error is in words.
    fn set(&self, on: bool) -> impl Future<Output = Result<(), String>> + Send;
}

fn set_paused(store: &impl Store, paused: bool) -> Result<(), StoreError> {
    if paused {
        store.save(Item::Paused, b"paused")
    } else {
        store.delete(Item::Paused)
    }
}

/// Takes in what the user changed in iOS's settings. The app leaves a request
/// only with the setting on, so while there is one the setting is their word.
/// Before anything takes the request away.
pub(crate) async fn heed(store: &impl Store, setting: &impl Setting) -> Result<(), StoreError> {
    if store.has(Item::Request)? {
        set_paused(store, !setting.is_on().await)?;
    }
    Ok(())
}

/// Leaves the extension a request, as the app would send it. That turns the
/// setting on unless the user paused it.
pub(crate) async fn leave(
    store: &impl Store,
    setting: &impl Setting,
    request: &[u8],
) -> Result<(), String> {
    let words = |error: StoreError| error.to_string();
    let had_one = store.has(Item::Request).map_err(words)?;
    let paused = store.has(Item::Paused).map_err(words)?;
    store.save(Item::Request, request).map_err(words)?;
    if had_one || paused {
        return Ok(());
    }
    setting.set(true).await
}

/// Leaves nothing.
pub(crate) fn clear(store: &impl Store) -> Result<(), StoreError> {
    store.delete(Item::Request)?;
    store.delete(Item::SignIns)?;
    store.delete(Item::Paused)
}

/// The user disconnects, and iOS must not connect again until they connect.
pub(crate) async fn pause(store: &impl Store, setting: &impl Setting) -> Result<(), String> {
    let off = setting.set(false).await;
    // Without a chosen profile there is nothing to pause.
    let noted = store.has(Item::SignIns).and_then(|chosen| {
        if chosen {
            set_paused(store, true)
        } else {
            Ok(())
        }
    });
    off.and(noted.map_err(|error| error.to_string()))
}

/// The user connected.
pub(crate) async fn resume(store: &impl Store, setting: &impl Setting) -> Result<(), String> {
    let words = |error: StoreError| error.to_string();
    set_paused(store, false).map_err(words)?;
    if store.has(Item::Request).map_err(words)? {
        setting.set(true).await?;
    }
    Ok(())
}

/// Waits for `work`, but no longer than `limit`: iOS may never answer. The work
/// goes on after that.
pub async fn wait_at_most(limit: Duration, work: impl Future<Output = ()> + Send + 'static) {
    let _ = tokio::time::timeout(limit, tokio::spawn(work)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope;
    use mastervpn_core::{
        auto_connect::{HOURLY_ATTEMPTS, RETRY_DELAYS},
        connection::model::{ConnectionPhase, SessionIdentity},
        model::Protocol,
    };
    use mastervpn_ipc::{Command, ErrorCode, PROTOCOL_VERSION, Request, Response, frame};
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    };

    const NOW: u64 = 1_800_000_000_000;

    #[derive(Default)]
    struct Memory {
        request: Mutex<Option<Vec<u8>>>,
        sign_ins: Mutex<Option<Vec<u8>>>,
        paused: Mutex<Option<Vec<u8>>>,
        unreadable: Mutex<Option<StoreError>>,
        read_only: AtomicBool,
    }

    impl Memory {
        fn at(&self, item: Item) -> &Mutex<Option<Vec<u8>>> {
            match item {
                Item::Request => &self.request,
                Item::SignIns => &self.sign_ins,
                Item::Paused => &self.paused,
            }
        }

        fn is_empty(&self) -> bool {
            [Item::Request, Item::SignIns, Item::Paused]
                .iter()
                .all(|item| !self.has(*item).unwrap())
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
            if let Some(error) = self.unreadable.lock().unwrap().clone() {
                return Err(error);
            }
            Ok(self.at(item).lock().unwrap().clone().map(Zeroizing::new))
        }
        fn has(&self, item: Item) -> Result<bool, StoreError> {
            Ok(self.at(item).lock().unwrap().is_some())
        }
        fn save(&self, item: Item, value: &[u8]) -> Result<(), StoreError> {
            if self.read_only.load(Ordering::Relaxed) {
                return Err(StoreError::Keychain(-34018));
            }
            *self.at(item).lock().unwrap() = Some(value.to_vec());
            Ok(())
        }
        fn delete(&self, item: Item) -> Result<(), StoreError> {
            *self.at(item).lock().unwrap() = None;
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
            allow_incoming: false,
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
            *memory.unreadable.lock().unwrap() = Some(error);
            failed(&memory);
        }
        // The attempt could not be counted.
        let memory = Memory::prepared();
        memory.read_only.store(true, Ordering::Relaxed);
        failed(&memory);
    }

    #[test]
    fn after_a_refusal_that_cannot_be_noted_there_is_nothing_to_connect_with() {
        let memory = Memory::prepared();
        memory.read_only.store(true, Ordering::Relaxed);
        let session = |failure| session(ConnectionPhase::Failed, Some(failure));
        assert!(observe(&memory, &session(FailureCode::AuthenticationRejected)).is_err());
        memory.read_only.store(false, Ordering::Relaxed);
        assert!(matches!(request(&memory, NOW), Err(NoRequest::Failed(_))));

        // Any other failure can be met again.
        let memory = Memory::prepared();
        *memory.unreadable.lock().unwrap() = Some(StoreError::Keychain(-34018));
        assert!(observe(&memory, &session(FailureCode::PeerUnreachable)).is_err());
        *memory.unreadable.lock().unwrap() = None;
        assert!(request(&memory, NOW).is_ok());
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
    fn a_question_to_the_user_fails_every_later_start_until_the_profile_connects() {
        let asked = session(ConnectionPhase::AwaitingAuthentication, None);
        let memory = Memory::prepared();
        needs_answer(&memory, &asked).unwrap();
        let expired = NoRequest::Refused(FailureCode::AuthenticationExpired);
        assert_eq!(request(&memory, NOW), Err(expired));
        observe(&memory, &session(ConnectionPhase::Connected, None)).unwrap();
        assert!(request(&memory, NOW).is_ok());

        let memory = Memory::prepared();
        memory.read_only.store(true, Ordering::Relaxed);
        assert!(needs_answer(&memory, &asked).is_err());
        assert!(!memory.has(Item::Request).unwrap());
    }

    #[test]
    fn what_anyone_on_the_network_can_cause_stops_no_start_for_good() {
        let memory = Memory::prepared();
        for failure in [
            FailureCode::CertificateRejected,
            FailureCode::PeerUnreachable,
        ] {
            observe(&memory, &session(ConnectionPhase::Failed, Some(failure))).unwrap();
            let retry = NOW + 3_600_000 * u64::from(failure == FailureCode::PeerUnreachable);
            assert!(request(&memory, retry).is_ok(), "{failure:?}");
        }
    }

    #[test]
    fn a_start_waits_after_one_that_failed_and_an_hour_has_a_few() {
        let memory = Memory::prepared();
        let lost = session(ConnectionPhase::Failed, Some(FailureCode::PeerUnreachable));
        let mut now = NOW;
        for attempt in 0..HOURLY_ATTEMPTS {
            assert!(request(&memory, now).is_ok(), "{attempt}");
            observe(&memory, &lost).unwrap();
            // iOS starts it again at once, as often as something needs the network.
            let delay = RETRY_DELAYS[attempt.min(RETRY_DELAYS.len() - 1)];
            for early in [now, now + delay - 1] {
                assert!(matches!(request(&memory, early), Err(NoRequest::Failed(_))));
            }
            now += delay;
        }
        assert!(now < NOW + 3_600_000);
        assert!(matches!(request(&memory, now), Err(NoRequest::Failed(_))));
        assert!(request(&memory, NOW + 3_600_000).is_ok());

        // One that connected is not waited for.
        let now = NOW + 3_600_000;
        observe(&memory, &session(ConnectionPhase::Connected, None)).unwrap();
        assert!(request(&memory, now + 180_000).is_ok());
    }

    #[test]
    fn without_a_chosen_profile_nothing_is_noted() {
        let memory = Memory::default();
        let failure = Some(FailureCode::AuthenticationRejected);
        observe(&memory, &session(ConnectionPhase::Failed, failure)).unwrap();
        assert!(memory.is_empty());
    }

    /// iOS's setting, which it can refuse to change.
    #[derive(Default)]
    struct FakeSetting {
        on: AtomicBool,
        refuses: AtomicBool,
    }

    impl FakeSetting {
        fn on(&self) -> bool {
            self.on.load(Ordering::Relaxed)
        }
        /// The user does, in iOS's settings.
        fn turn(&self, on: bool) {
            self.on.store(on, Ordering::Relaxed);
        }
    }

    impl Setting for FakeSetting {
        async fn is_on(&self) -> bool {
            self.on()
        }
        async fn set(&self, on: bool) -> Result<(), String> {
            if self.refuses.load(Ordering::Relaxed) {
                return Err("iOS did not save it.".into());
            }
            self.turn(on);
            Ok(())
        }
    }

    /// As the app does when the profile, its sign-in or its routing changed:
    /// the request no longer fits, and the window leaves another.
    async fn change(memory: &Memory, setting: &FakeSetting) {
        heed(memory, setting).await.unwrap();
        memory.delete(Item::Request).unwrap();
        setting.set(false).await.unwrap();
        heed(memory, setting).await.unwrap();
        leave(memory, setting, &connect()).await.unwrap();
    }

    /// A profile is chosen, and the window left its request.
    async fn chosen() -> (Memory, FakeSetting) {
        let (memory, setting) = (Memory::prepared(), FakeSetting::default());
        memory.delete(Item::Request).unwrap();
        leave(&memory, &setting, &connect()).await.unwrap();
        assert!(setting.on());
        (memory, setting)
    }

    #[tokio::test]
    async fn a_change_of_the_profile_leaves_the_setting_as_the_user_had_it() {
        let (memory, setting) = chosen().await;
        change(&memory, &setting).await;
        assert!(setting.on());

        // The user disconnects. Only their next Connect turns it on.
        pause(&memory, &setting).await.unwrap();
        assert!(!setting.on());
        for _ in 0..2 {
            change(&memory, &setting).await;
            assert!(!setting.on());
        }
        resume(&memory, &setting).await.unwrap();
        assert!(setting.on());
        change(&memory, &setting).await;
        assert!(setting.on());

        // The same in iOS's settings, where they can turn it on again too.
        setting.turn(false);
        change(&memory, &setting).await;
        assert!(!setting.on());
        setting.turn(true);
        change(&memory, &setting).await;
        assert!(setting.on());
    }

    #[tokio::test]
    async fn a_disconnect_without_a_request_pauses_too() {
        let (memory, setting) = chosen().await;
        // As when the map does not fit for a while.
        memory.delete(Item::Request).unwrap();
        setting.turn(false);
        pause(&memory, &setting).await.unwrap();
        leave(&memory, &setting, &connect()).await.unwrap();
        assert!(!setting.on());

        // A Connect without one turns it on once there is one.
        memory.delete(Item::Request).unwrap();
        resume(&memory, &setting).await.unwrap();
        assert!(!setting.on());
        leave(&memory, &setting, &connect()).await.unwrap();
        assert!(setting.on());
    }

    #[tokio::test]
    async fn a_pause_that_ios_refuses_is_none() {
        let (memory, setting) = chosen().await;
        setting.refuses.store(true, Ordering::Relaxed);
        assert!(pause(&memory, &setting).await.is_err());
        setting.refuses.store(false, Ordering::Relaxed);
        change(&memory, &setting).await;
        assert!(setting.on());
    }

    #[tokio::test]
    async fn another_choice_ends_a_pause_and_none_leaves_nothing() {
        let (memory, setting) = chosen().await;
        pause(&memory, &setting).await.unwrap();
        clear(&memory).unwrap();
        assert!(memory.is_empty());
        leave(&memory, &setting, &connect()).await.unwrap();
        assert!(setting.on());

        // Without a chosen profile a Disconnect leaves nothing behind.
        clear(&memory).unwrap();
        pause(&memory, &setting).await.unwrap();
        resume(&memory, &setting).await.unwrap();
        assert!(memory.is_empty());
        assert!(!setting.on());
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_ios_never_gives_is_not_waited_for() {
        let limit = Duration::from_secs(5);
        let before = tokio::time::Instant::now();
        wait_at_most(limit, std::future::pending()).await;
        assert_eq!(before.elapsed(), limit);
        wait_at_most(limit, async {}).await;
        assert_eq!(before.elapsed(), limit);
    }
}
