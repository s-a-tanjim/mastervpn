//! How the Windows service changes the hosts file (`windows/ras.rs`), apart
//! from the calls themselves.
//!
//! Every user may read that file, so any of them can hold it: open without
//! sharing it, which refuses a change, or with an oplock, for whose answer
//! Windows waits without a limit. A change is therefore tried for a moment and
//! given up after a limit. It may still end long after that, so no other begins
//! until it has: an old pin must not come back once a cleanup has succeeded.
//!
//! Compiled on every platform so its tests run on Linux.
#![cfg_attr(not(windows), allow(dead_code))]
use crate::{
    bounded::within,
    remote_access_windows as plan,
    session_journal::{Journal, Record},
};
use std::{
    io,
    net::IpAddr,
    sync::{Mutex, TryLockError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Virus scanners and the indexer hold a file for a moment, and answer.
const ATTEMPTS: usize = 5;
const PAUSE: Duration = Duration::from_millis(200);

/// The hosts file. An error, not a wait, once the change has been given up.
pub(crate) trait HostsFile {
    /// `None` if there is none.
    fn read(&self) -> io::Result<Option<Vec<u8>>>;
    /// In one step.
    fn replace(&self, contents: &[u8]) -> io::Result<()>;
}

/// Pins `name` to `address` for the session (see [`plan::hosts_with_pin`]).
pub(crate) fn pin(file: &impl HostsFile, address: IpAddr, name: &str) -> io::Result<()> {
    let text = file.read()?.unwrap_or_default();
    file.replace(&plan::hosts_with_pin(&text, address, name))
}

/// Removes MasterVPN's lines, if any.
pub(crate) fn unpin(file: &impl HostsFile) -> io::Result<()> {
    match file.read()?.as_deref().and_then(plan::hosts_without_pin) {
        Some(contents) => file.replace(&contents),
        None => Ok(()),
    }
}

/// Runs `work` for at most `limit`, and not beside an earlier one that is
/// still waiting: that is an error at once. `work` gets the time after which it
/// must begin nothing more.
pub(crate) fn change(
    turn: &'static Mutex<()>,
    limit: Duration,
    interrupt: impl FnOnce(&JoinHandle<()>),
    work: impl FnOnce(Instant) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let until = Instant::now() + limit;
    within(limit, interrupt, move || {
        let _turn = match turn.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(turn)) => turn.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "an earlier change of the hosts file still waits for another program",
                ));
            }
        };
        work(until)
    })
}

/// Tries `unpin` after every `pause` until no line of ours is left, for one that
/// could not be removed at the start. Not while the engine that pins names is
/// `engaged`: the line is then its own. `connect` keeps it from beginning
/// meanwhile; an `unpin` that is given up keeps its pin out ([`change`]).
pub(crate) async fn unpin_later(
    pause: Duration,
    connect: &tokio::sync::Mutex<()>,
    engaged: impl Fn() -> bool,
    unpin: fn() -> io::Result<()>,
) {
    loop {
        tokio::time::sleep(pause).await;
        let _connect = connect.lock().await;
        if !engaged() && matches!(tokio::task::spawn_blocking(unpin).await, Ok(Ok(()))) {
            return;
        }
    }
}

/// The record of an ended session whose hosts line may still be there, kept
/// until that is gone. `None` inside if there is no readable one.
#[derive(Debug)]
pub(crate) struct KeptRecord(Option<Record>);

impl KeptRecord {
    /// After the cleanup at a start without a session, whose last step is the
    /// hosts line, so any error of it may mean that the line stays. Otherwise
    /// the record goes.
    pub(crate) fn unless_removed(
        journal: &Journal,
        removed: io::Result<()>,
    ) -> io::Result<Option<Self>> {
        if let Err(error) = removed {
            crate::log_warn!(
                "service",
                "Removing an earlier IKEv2, L2TP, PPTP or SSTP phonebook or hosts entry failed; the hosts entry is tried again: {error}"
            );
            return Ok(Some(Self(journal.read().ok().flatten())));
        }
        journal.clear()?;
        Ok(None)
    }

    /// Once the line is gone. A session since then has written its own record,
    /// which stays.
    pub(crate) fn forget(self, journal: &Journal) {
        crate::log_info!("service", "No earlier session's hosts entry is left.");
        if journal.read().ok().flatten() == self.0
            && let Err(error) = journal.clear()
        {
            crate::log_warn!(
                "service",
                "An ended session's record could not be removed: {error}"
            );
        }
    }
}

/// Tries again for a moment while another program holds the file, and calls
/// that `WouldBlock` in the end.
pub(crate) fn patiently<T>(
    until: Instant,
    held: impl Fn(&io::Error) -> bool,
    mut attempt: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    for left in (0..ATTEMPTS).rev() {
        if Instant::now() >= until {
            break;
        }
        match attempt() {
            Err(error) if held(&error) => {
                if left == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        format!("another program holds the file: {error}"),
                    ));
                }
            }
            result => return result,
        }
        thread::sleep(PAUSE);
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface_end;
    use std::sync::{Arc, mpsc};

    const LIMIT: Duration = Duration::from_millis(100);
    const LONG: Duration = Duration::from_secs(60);

    #[derive(Clone, Copy, PartialEq)]
    enum Call {
        Read,
        Replace,
    }

    struct Fake {
        text: Mutex<Option<Vec<u8>>>,
        fails: Mutex<Option<Call>>,
        /// A replacement waits for this, as for a silent holder of an oplock.
        waits: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl Fake {
        fn new(text: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                text: Mutex::new(text.map(Into::into)),
                fails: Mutex::default(),
                waits: Mutex::default(),
            })
        }

        fn text(&self) -> String {
            String::from_utf8(self.text.lock().unwrap().clone().unwrap_or_default()).unwrap()
        }

        fn call(&self, call: Call) -> io::Result<()> {
            if *self.fails.lock().unwrap() == Some(call) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(())
        }
    }

    impl HostsFile for Fake {
        fn read(&self) -> io::Result<Option<Vec<u8>>> {
            self.call(Call::Read)?;
            Ok(self.text.lock().unwrap().clone())
        }

        fn replace(&self, contents: &[u8]) -> io::Result<()> {
            self.call(Call::Replace)?;
            if let Some(answer) = self.waits.lock().unwrap().take() {
                let _ = answer.recv();
            }
            *self.text.lock().unwrap() = Some(contents.to_vec());
            Ok(())
        }
    }

    const OWN: &str = "192.0.2.1 printer.example.test\r\n";
    const PINNED: &str = "192.0.2.1 printer.example.test\r\n\
        198.51.100.9 vpn.example.test # MasterVPN session\r\n";

    fn address() -> IpAddr {
        "198.51.100.9".parse().unwrap()
    }

    #[test]
    fn a_pin_comes_and_goes_and_a_missing_file_is_an_empty_one() {
        let file = Fake::new(Some(OWN));
        pin(&*file, address(), "vpn.example.test").unwrap();
        assert_eq!(file.text(), PINNED);
        unpin(&*file).unwrap();
        assert_eq!(file.text(), OWN);

        let file = Fake::new(None);
        unpin(&*file).unwrap();
        assert!(file.text.lock().unwrap().is_none());
        pin(&*file, address(), "vpn.example.test").unwrap();
        assert!(file.text().starts_with("198.51.100.9 "));
    }

    #[test]
    fn a_call_that_fails_changes_nothing_and_is_reported() {
        for call in [Call::Read, Call::Replace] {
            let file = Fake::new(Some(PINNED));
            *file.fails.lock().unwrap() = Some(call);
            assert!(unpin(&*file).is_err());
            assert!(pin(&*file, address(), "other.example.test").is_err());
            assert_eq!(file.text(), PINNED);
        }
        // Without a line of ours there is nothing to replace.
        let file = Fake::new(Some(OWN));
        *file.fails.lock().unwrap() = Some(Call::Replace);
        unpin(&*file).unwrap();
    }

    #[test]
    fn a_change_that_was_given_up_keeps_later_ones_out_until_it_has_ended() {
        static TURN: Mutex<()> = Mutex::new(());
        let file = Fake::new(Some(OWN));
        let (answer, waits) = mpsc::channel();
        *file.waits.lock().unwrap() = Some(waits);
        let pinned = file.clone();
        let late = change(
            &TURN,
            LIMIT,
            |_| {},
            move |_| pin(&*pinned, address(), "vpn.example.test"),
        );
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);

        // A cleanup now would find no line, and the late pin would stay.
        let clean = || {
            let file = file.clone();
            change(&TURN, LONG, |_| {}, move |_| unpin(&*file))
        };
        assert_eq!(clean().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        answer.send(()).unwrap();
        drop(TURN.lock().unwrap());
        assert_eq!(file.text(), PINNED);
        clean().unwrap();
        assert_eq!(file.text(), OWN);
    }

    #[tokio::test(start_paused = true)]
    async fn a_line_that_stayed_is_removed_later_but_never_a_sessions_own() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        static HELD: AtomicBool = AtomicBool::new(true);
        static TRIES: AtomicUsize = AtomicUsize::new(0);
        fn try_unpin() -> io::Result<()> {
            TRIES.fetch_add(1, SeqCst);
            if HELD.load(SeqCst) {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Ok(())
            }
        }
        let connect = tokio::sync::Mutex::new(());
        let engaged = AtomicBool::new(true);
        let mut later = std::pin::pin!(unpin_later(
            LONG,
            &connect,
            || engaged.load(SeqCst),
            try_unpin
        ));
        let mut ends_within = async |pauses: u32| {
            tokio::time::timeout(LONG * pauses + LONG / 2, &mut later)
                .await
                .is_ok()
        };

        assert!(!ends_within(3).await);
        assert_eq!(TRIES.load(SeqCst), 0);
        engaged.store(false, SeqCst);
        // Nor while one may be beginning.
        let beginning = connect.lock().await;
        assert!(!ends_within(3).await);
        assert_eq!(TRIES.load(SeqCst), 0);
        drop(beginning);
        assert!(!ends_within(3).await);
        assert!(TRIES.load(SeqCst) > 1);
        HELD.store(false, SeqCst);
        assert!(ends_within(3).await);
    }

    #[test]
    fn a_record_is_kept_while_its_line_may_stay_and_a_later_sessions_always() {
        let directory =
            std::env::temp_dir().join(format!("mastervpn-hosts-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let journal = Journal::in_directory(&directory);
        let kept = |removed| KeptRecord::unless_removed(&journal, removed).unwrap();
        let held = || Err(io::ErrorKind::WouldBlock.into());
        let ended = Record::orphan().unwrap();

        journal.write(&ended).unwrap();
        let record = kept(held()).unwrap();
        assert_eq!(journal.read().unwrap().as_ref(), Some(&ended));
        record.forget(&journal);
        assert_eq!(journal.read().unwrap(), None);

        journal.write(&ended).unwrap();
        let record = kept(held()).unwrap();
        let later = Record::orphan().unwrap();
        journal.write(&later).unwrap();
        record.forget(&journal);
        assert_eq!(journal.read().unwrap(), Some(later));

        // The line is tried again without a record too.
        assert!(kept(Ok(())).is_none());
        assert_eq!(journal.read().unwrap(), None);
        assert!(kept(held()).is_some());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_moment_is_waited_for_and_no_attempt_begins_late() {
        let held = |error: &io::Error| error.kind() == io::ErrorKind::ResourceBusy;
        let busy = || Err::<(), _>(io::Error::from(io::ErrorKind::ResourceBusy));
        let soon = || Instant::now() + LONG;
        let mut tries = 0;
        let mut third = || {
            tries += 1;
            if tries < 3 { busy() } else { Ok(()) }
        };
        patiently(soon(), held, &mut third).unwrap();
        assert_eq!(tries, 3);

        let given_up = patiently(soon(), held, busy).unwrap_err();
        assert_eq!(given_up.kind(), io::ErrorKind::WouldBlock);
        let missing = || Err::<(), _>(io::Error::from(io::ErrorKind::NotFound));
        let other = patiently(soon(), held, missing).unwrap_err();
        assert_eq!(other.kind(), io::ErrorKind::NotFound);
        let late = patiently(Instant::now(), held, || -> io::Result<()> {
            panic!("late")
        });
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// An engine whose last step is the hosts line, as in `windows/remote.rs`.
    struct Session {
        file: Arc<Fake>,
        permits: bool,
    }

    impl interface_end::Engine for Session {
        fn withdraw_permits(&mut self) -> io::Result<()> {
            self.permits = false;
            Ok(())
        }
        async fn remove_interface(&mut self) -> io::Result<()> {
            unpin(&*self.file)
        }
    }

    #[tokio::test]
    async fn a_cleanup_with_a_held_file_fails_without_permits_and_can_be_repeated() {
        for call in [Call::Read, Call::Replace] {
            let mut session = Session {
                file: Fake::new(Some(PINNED)),
                permits: true,
            };
            *session.file.fails.lock().unwrap() = Some(call);
            assert!(interface_end::end(&mut session).await.is_err());
            assert!(!session.permits);
            *session.file.fails.lock().unwrap() = None;
            interface_end::end(&mut session).await.unwrap();
            assert_eq!(session.file.text(), OWN);
        }
    }

    /// The engine itself compiles on Windows alone.
    #[test]
    fn what_a_held_file_means_for_a_session() {
        let source = include_str!("windows/remote.rs").replace("\r\n", "\n");
        let function = |signature: &str| {
            let (_, rest) = source.split_once(signature).expect(signature);
            rest.split_once("\n    }\n").unwrap().0.to_owned()
        };
        // Before anything is installed, and before the name is looked up.
        let prepare = function("async fn prepare(");
        let (before, _) = prepare.split_once("self.server(").unwrap();
        let (_, cleared) = before.split_once("self.clear_pin()").unwrap();
        assert!(cleared.contains("FailureCode::CleanupIncomplete"));
        // Noted before it is tried: one that failed may still come.
        let start = function("async fn start(");
        let (before, after) = start.split_once("ras::pin_hosts(").unwrap();
        assert!(before.contains("self.pin_left = true;"));
        let (_, code) = after
            .split_once("\"Pinning the server in the hosts file\",")
            .unwrap();
        assert!(code.trim_start().starts_with("FailureCode::EngineFailed"));
        let removal = function("async fn remove_interface(");
        assert!(removal.trim_end().ends_with("self.clear_pin().await"));
    }
}
