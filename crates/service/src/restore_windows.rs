//! What `windows-restore-networking` does in which order, for an administrator
//! and for an uninstall.
//!
//! The filters go first: whatever is at the data directory's path, and however
//! long a call on it would wait, the network is free by then. Every step has a
//! limit, and one that failed keeps no other from running.
use crate::{bounded::within, store_windows::Remains};
use std::{io, sync::Arc, thread::JoinHandle, time::Duration};

/// Something of the service's that is removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trace {
    Filters,
    NameRules,
    HostsPin,
    /// What says that lockdown is on.
    Lockdown,
    LockdownSetting,
    Journal,
    Phonebook,
    LearnedRoutes,
    SessionFlag,
    /// That the service has a data directory.
    Record,
}

/// What the networking is restored for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// An administrator asked. The service stays installed.
    Recovery,
    /// The service is about to be removed, and with it all it remembers.
    Uninstall,
}

/// The computer. Windows implements it.
pub(crate) trait Computer: Send + Sync + 'static {
    /// The permits on interfaces that may soon be somebody else's.
    fn withdraw_permits(&self) -> io::Result<()>;
    /// Ends Windows' own connection of the service, without the phonebook.
    fn hang_up(&self) -> io::Result<()>;
    fn inspect_store(&self) -> io::Result<Remains>;
    fn remove(&self, trace: Trace) -> io::Result<()>;
    /// Removes the routes a record lists.
    fn remove_routes(&self, record: &[u8]) -> io::Result<()>;
    /// Ends the call a thread waits in.
    fn interrupt(&self, thread: &JoinHandle<()>);
}

/// The steps so far.
struct Run<C> {
    computer: Arc<C>,
    limit: Duration,
    failed: Vec<String>,
}

impl<C: Computer> Run<C> {
    fn bounded<T: Send + 'static>(
        &self,
        work: impl FnOnce(&C) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let computer = self.computer.clone();
        within(
            self.limit,
            |thread| self.computer.interrupt(thread),
            move || work(&computer),
        )
    }

    /// Runs a step and notes its error under `name`.
    fn step(&mut self, name: &str, work: impl FnOnce(&C) -> io::Result<()> + Send + 'static) {
        let result = self.bounded(work);
        self.note(name, result);
    }

    fn remove(&mut self, name: &str, trace: Trace) {
        self.step(name, move |computer| computer.remove(trace));
    }

    fn note(&mut self, name: &str, result: io::Result<()>) {
        if let Err(error) = result {
            self.failed.push(format!("{name}: {error}"));
        }
    }
}

/// Runs every step, each for at most `limit`. Names those that failed.
pub(crate) fn restore<C: Computer>(computer: C, reason: Reason, limit: Duration) -> io::Result<()> {
    let mut run = Run {
        computer: Arc::new(computer),
        limit,
        failed: Vec::new(),
    };
    // A connection ends after its permits. If those stay, they go with the
    // rest of the filters.
    if let Err(error) = run.bounded(C::withdraw_permits) {
        crate::log_warn!(
            "service",
            "The permits on tunnels could not be withdrawn first: {error}"
        );
    }
    run.step("remote access connection", C::hang_up);
    run.remove("traffic filters", Trace::Filters);
    run.remove("lockdown", Trace::Lockdown);
    run.remove("name rules", Trace::NameRules);
    run.remove("hosts file", Trace::HostsPin);
    let (mut stays_trusted, mut others_were_let_in) = (false, false);
    match run.bounded(C::inspect_store) {
        Ok(Remains::Ours { settled, trusted }) => {
            (stays_trusted, others_were_let_in) = (trusted, !trusted);
            // Something foreign may lead anywhere; what follows links keeps
            // out then.
            let all_ours = settled.is_ok();
            run.note("data directory", settled);
            run.remove("lockdown setting", Trace::LockdownSetting);
            run.remove("session journal", Trace::Journal);
            if all_ours {
                run.remove("phonebook", Trace::Phonebook);
                run.remove("learned routes", Trace::LearnedRoutes);
            }
        }
        Ok(Remains::Nothing { moved, routes }) => {
            // It holds nothing else of ours, so it is no failure here.
            if let Err(error) = moved {
                crate::log_warn!(
                    "service",
                    "The data directory is not the service's and stays: {error}"
                );
            }
            match routes {
                Ok(Some(record)) => run.step("learned routes", move |computer| {
                    computer.remove_routes(&record)
                }),
                Ok(None) => {}
                Err(error) => run.note("learned routes", Err(error)),
            }
        }
        Err(error) => run.note("data directory", Err(error)),
    }
    run.remove("session flag", Trace::SessionFlag);
    // With the record gone, nothing in the directory counts any more, so it
    // stays until nothing is left to clean up there, and after a recovery for as
    // long as the directory does: the next start then keeps it, and the log.
    // One that others were let into only looks closed now, as they may still
    // hold it open: it must not count at another start, whatever failed.
    let finished = run.failed.is_empty() && !(reason == Reason::Recovery && stays_trusted);
    if finished || others_were_let_in {
        run.remove("the service's record", Trace::Record);
    }
    if run.failed.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(run.failed.join("; ")))
    }
}

/// The outcome of removing `kinds` of filters, each with its error. Only what
/// is `left` of ours decides: no failed step matters once every filter is gone.
pub(crate) fn filters(
    kinds: [(&str, io::Result<()>); 2],
    left: io::Result<usize>,
) -> io::Result<()> {
    let failed: Vec<String> = kinds
        .into_iter()
        .filter_map(|(kind, removed)| Some(format!("{kind}: {}", removed.err()?)))
        .collect();
    let problem = match left {
        Ok(0) => {
            for error in failed {
                crate::log_warn!("service", "No filter is left, but removing {error}");
            }
            return Ok(());
        }
        Ok(count) => format!("{count} are left"),
        Err(error) => format!("what is left could not be read: {error}"),
    };
    let steps = failed.into_iter().chain([problem]).collect::<Vec<_>>();
    Err(io::Error::other(steps.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, mpsc};

    #[derive(Clone, Copy, PartialEq)]
    enum Outcome {
        Works,
        Fails,
        /// Waits until it is interrupted, or for ever.
        Blocks,
    }

    /// Notes what was asked of it.
    struct Fake {
        store: Outcome,
        remains: fn() -> Remains,
        fails: Option<&'static str>,
        done: Arc<Mutex<Vec<String>>>,
        never: Mutex<mpsc::Receiver<()>>,
        _never: mpsc::Sender<()>,
    }

    impl Fake {
        fn new(store: Outcome, remains: fn() -> Remains) -> Self {
            let (_never, never) = mpsc::channel();
            Self {
                store,
                remains,
                fails: None,
                done: Arc::default(),
                never: Mutex::new(never),
                _never,
            }
        }

        fn call(&self, what: String) -> io::Result<()> {
            let fails = self.fails == Some(what.as_str());
            self.done.lock().unwrap().push(what);
            if fails {
                Err(io::Error::other("refused"))
            } else {
                Ok(())
            }
        }
    }

    impl Computer for Fake {
        fn withdraw_permits(&self) -> io::Result<()> {
            self.call("withdraw".into())
        }

        fn hang_up(&self) -> io::Result<()> {
            self.call("hang up".into())
        }

        fn inspect_store(&self) -> io::Result<Remains> {
            self.call("store".into())?;
            match self.store {
                Outcome::Works => Ok((self.remains)()),
                Outcome::Fails => Err(io::Error::other("refused")),
                Outcome::Blocks => {
                    let _ = self.never.lock().unwrap().recv();
                    unreachable!("nobody answers");
                }
            }
        }

        fn remove(&self, trace: Trace) -> io::Result<()> {
            self.call(format!("{trace:?}"))
        }

        fn remove_routes(&self, record: &[u8]) -> io::Result<()> {
            self.call(format!("routes {}", record.len()))
        }

        fn interrupt(&self, _thread: &JoinHandle<()>) {
            self.done.lock().unwrap().push("interrupt".into());
        }
    }

    const BEFORE_THE_STORE: [&str; 6] = [
        "withdraw",
        "hang up",
        "Filters",
        "Lockdown",
        "NameRules",
        "HostsPin",
    ];

    /// For an uninstall.
    fn restored(fake: Fake) -> (Vec<String>, String) {
        restored_for(Reason::Uninstall, fake)
    }

    fn restored_for(reason: Reason, fake: Fake) -> (Vec<String>, String) {
        let done = fake.done.clone();
        let result = restore(fake, reason, Duration::from_millis(200));
        let done = done.lock().unwrap().clone();
        let error = result.err().map(|error| error.to_string());
        (done, error.unwrap_or_default())
    }

    fn ours() -> Remains {
        Remains::Ours {
            settled: Ok(()),
            trusted: true,
        }
    }

    #[test]
    fn the_filters_are_gone_before_the_store_is_touched_whatever_it_does() {
        for store in [Outcome::Works, Outcome::Fails, Outcome::Blocks] {
            let (done, error) = restored(Fake::new(store, ours));
            assert_eq!(done[..6], BEFORE_THE_STORE);
            assert_eq!(done[6], "store");
            assert!(done.contains(&"SessionFlag".to_owned()));
            assert_eq!(error.is_empty(), store == Outcome::Works, "{error}");
            // Kept for another try, which then still knows the directory.
            assert_eq!(done.contains(&"Record".to_owned()), store == Outcome::Works);
            assert_eq!(
                done.contains(&"interrupt".to_owned()),
                store == Outcome::Blocks
            );
        }
    }

    #[test]
    fn a_step_that_fails_is_named_and_stops_no_other() {
        let (all, error) = restored(Fake::new(Outcome::Works, ours));
        assert_eq!(error, "");
        for step in all.iter().filter(|step| *step != "Record") {
            let mut fake = Fake::new(Outcome::Works, ours);
            fake.fails = Some(step.clone().leak());
            let (done, error) = restored(fake);
            // A withdrawal is only logged: the filters go anyway.
            let fine = step == "withdraw";
            assert_eq!(error.is_empty(), fine, "{step}: {error}");
            assert!(fine || error.ends_with(": refused"), "{error}");
            assert!(done.contains(&"SessionFlag".to_owned()), "{step}");
            assert!(done.contains(&"NameRules".to_owned()), "{step}");
        }
    }

    #[test]
    fn success_means_that_no_route_of_ours_is_left() {
        let nothing = || Remains::Nothing {
            moved: Err(io::Error::other("held open")),
            routes: Ok(None),
        };
        let (done, error) = restored(Fake::new(Outcome::Works, nothing));
        assert_eq!(error, "");
        assert!(!done.contains(&"LockdownSetting".to_owned()));

        let taken = || Remains::Nothing {
            moved: Ok(()),
            routes: Ok(Some(b"route".to_vec())),
        };
        let (done, error) = restored(Fake::new(Outcome::Works, taken));
        assert_eq!(error, "");
        assert!(done.contains(&"routes 5".to_owned()));
        let mut fake = Fake::new(Outcome::Works, taken);
        fake.fails = Some("routes 5");
        assert_eq!(restored(fake).1, "learned routes: refused");

        let unread = || Remains::Nothing {
            moved: Ok(()),
            routes: Err(io::Error::other("unread")),
        };
        let (done, error) = restored(Fake::new(Outcome::Works, unread));
        assert_eq!(error, "learned routes: unread");
        assert!(!done.contains(&"Record".to_owned()));

        // What may lead elsewhere is not followed, and that is no success.
        let mixed = || Remains::Ours {
            settled: Err(io::Error::other("held open")),
            trusted: true,
        };
        let (done, error) = restored(Fake::new(Outcome::Works, mixed));
        assert_eq!(error, "data directory: held open");
        assert!(done.contains(&"LockdownSetting".to_owned()));
        assert!(!done.contains(&"Phonebook".to_owned()));
    }

    #[test]
    fn a_recovery_keeps_the_record_of_a_trusted_directory_alone() {
        let forgets = |reason, remains: fn() -> Remains, fails| {
            let mut fake = Fake::new(Outcome::Works, remains);
            fake.fails = fails;
            let (done, error) = restored_for(reason, fake);
            assert_eq!(error.is_empty(), fails.is_none(), "{error}");
            done.contains(&"Record".to_owned())
        };
        let let_in = || Remains::Ours {
            settled: Ok(()),
            trusted: false,
        };
        let nothing = || Remains::Nothing {
            moved: Ok(()),
            routes: Ok(None),
        };
        assert!(!forgets(Reason::Recovery, ours, None));
        assert!(forgets(Reason::Recovery, nothing, None));
        for remains in [ours, let_in, nothing] {
            assert!(forgets(Reason::Uninstall, remains, None));
        }
        // Its access list is closed by now, so a second try would trust it.
        for reason in [Reason::Recovery, Reason::Uninstall] {
            for fails in [None, Some("Journal")] {
                assert!(forgets(reason, let_in, fails));
            }
            assert!(!forgets(reason, ours, Some("Journal")));
        }
    }

    #[test]
    fn only_filters_that_are_left_fail_their_step() {
        for session in [false, true] {
            for lockdown in [false, true] {
                for left in [Some(0), Some(3), None] {
                    let removed = |failed| {
                        if failed {
                            Err(io::Error::other("refused"))
                        } else {
                            Ok(())
                        }
                    };
                    let error = filters(
                        [
                            ("the session's", removed(session)),
                            ("lockdown's", removed(lockdown)),
                        ],
                        left.ok_or_else(|| io::Error::other("no engine")),
                    )
                    .err()
                    .map(|error| error.to_string());
                    assert_eq!(error.is_some(), left != Some(0));
                    assert_eq!(
                        error.unwrap_or_default().contains("lockdown's: refused"),
                        lockdown && left != Some(0)
                    );
                }
            }
        }
    }
}
