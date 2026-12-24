//! The macOS window of a web sign-in, without the Mac: what may be let
//! through, who ends it on time, and the order in which it opens and closes.
//! `macos::sign_in` carries it out.
//!
//! pf has no time limit for a table's entries, so one thread of its own, the
//! [`Keeper`], makes every change to the table of admitted addresses and
//! empties it when the time is up, whatever the engine's thread is doing. A
//! daemon that is stopped as a whole cannot: the addresses admitted so far
//! then stay reachable until the next one starts and ends what it finds.
use crate::{
    clock::boot_time,
    names::{
        bind_to_index,
        forwarder::{Apply, Host, RawSock, Upstream, Work},
    },
};
use mastervpn_core::connection::model::FailureCode;
use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError,
        mpsc::{self, RecvTimeoutError},
    },
    time::Duration,
};
use tokio::sync::{oneshot, watch};

/// Addresses of the page's sites, open on TCP 443 during a sign-in.
pub(crate) const SIGN_IN_TABLE: &str = "mvpn_sign_in";

/// How often the keeper looks at the clock, which also counts sleep, and how
/// long it waits before it tries again to empty the table.
const TICK: Duration = Duration::from_secs(1);

/// What the open window lets through; the guard may hold no more.
pub(crate) struct Passes {
    servers: Vec<IpAddr>,
    pages: Mutex<BTreeSet<IpAddr>>,
}

impl Passes {
    /// `servers` are this network's DNS servers, which the window asks.
    pub fn new(servers: Vec<IpAddr>) -> Self {
        Self {
            servers,
            pages: Mutex::default(),
        }
    }

    pub fn servers(&self) -> &[IpAddr] {
        &self.servers
    }

    /// Whether the table's `addresses` were all admitted. One that is missing
    /// was only not let through.
    pub fn cover(&self, addresses: &BTreeSet<IpAddr>) -> bool {
        addresses.is_subset(&self.pages.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn admit(&self, addresses: &[IpAddr]) {
        self.pages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(addresses);
    }
}

/// pf's table of admitted addresses. `false` when pf did not take a change.
pub(crate) trait Table: Send + 'static {
    fn add(&mut self, addresses: &[IpAddr]) -> bool;
    fn empty(&mut self) -> bool;
}

enum Order {
    Admit(Vec<IpAddr>, oneshot::Sender<bool>),
    End(oneshot::Sender<bool>),
}

/// The thread that alone changes the table while the window exists.
pub(crate) struct Keeper {
    orders: mpsc::Sender<Order>,
    ended: watch::Sender<bool>,
}

impl Keeper {
    /// The window ends at `ends`, by [`boot_time`].
    pub fn start(table: impl Table, passes: Arc<Passes>, ends: Duration) -> io::Result<Self> {
        let (orders, received) = mpsc::channel();
        let (ended, over) = watch::channel(false);
        std::thread::Builder::new()
            .name("sign-in window".into())
            .spawn(move || keep(table, &passes, ends, &over, &received))?;
        Ok(Self { orders, ended })
    }

    pub fn door(&self) -> Door {
        Door {
            orders: self.orders.clone(),
            ended: self.ended.subscribe(),
        }
    }

    /// Admits nothing from now on and empties the table. `false` when pf
    /// refused; the thread then goes on trying.
    pub async fn end(&self) -> bool {
        self.ended.send_replace(true);
        let (reply, emptied) = oneshot::channel();
        // The thread is gone only once the table is empty.
        self.orders.send(Order::End(reply)).is_err() || emptied.await.unwrap_or(true)
    }
}

/// However the window went, its table is emptied.
impl Drop for Keeper {
    fn drop(&mut self) {
        self.ended.send_replace(true);
    }
}

/// Nothing is left when the clock cannot be read.
fn remaining(ends: Duration) -> Duration {
    boot_time().map_or(Duration::ZERO, |now| ends.saturating_sub(now))
}

fn keep(
    mut table: impl Table,
    passes: &Passes,
    ends: Duration,
    ended: &watch::Receiver<bool>,
    orders: &mpsc::Receiver<Order>,
) {
    let over = || *ended.borrow() || remaining(ends).is_zero();
    let mut emptied = false;
    loop {
        if over() && !emptied {
            emptied = table.empty();
        }
        if emptied && *ended.borrow() {
            // An order still in the queue is dropped, which refuses it.
            return;
        }
        let wait = match remaining(ends) {
            Duration::ZERO => TICK,
            left => left.min(TICK),
        };
        match orders.recv_timeout(wait) {
            Ok(Order::Admit(addresses, reply)) => {
                let admitted = !over() && {
                    // Listed first: a check meanwhile must know what it finds.
                    passes.admit(&addresses);
                    table.add(&addresses)
                };
                // Adding takes time, and nobody learns an address too late.
                let _ = reply.send(admitted && !over());
            }
            Ok(Order::End(reply)) => {
                emptied = emptied || table.empty();
                let _ = reply.send(emptied);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if !emptied {
                    table.empty();
                }
                return;
            }
        }
    }
}

/// The window as its resolver uses it: asks this network's DNS servers, and
/// lets addresses through before they are answered. Both fail at once when
/// the window ends, so no lookup under way holds the resolver's address, which
/// the tunnel's own forwarder needs next.
pub(crate) struct Door {
    orders: mpsc::Sender<Order>,
    ended: watch::Receiver<bool>,
}

impl Apply for Door {
    async fn apply(&self, work: &Work) -> bool {
        let addresses = work.add.iter().map(|(address, _)| *address).collect();
        let (reply, admitted) = oneshot::channel();
        self.orders.send(Order::Admit(addresses, reply)).is_ok() && admitted.await.unwrap_or(false)
    }
}

impl Host for Door {
    fn prepare_upstream(&self, socket: RawSock, upstream: &Upstream) -> io::Result<()> {
        Uplink.prepare_upstream(socket, upstream)
    }

    async fn exchange(&self, upstream: Upstream, message: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
        let mut ended = self.ended.clone();
        let over = async move {
            let _ = ended.wait_for(|ended| *ended).await;
        };
        tokio::select! {
            biased;
            () = over => Err(io::ErrorKind::Interrupted.into()),
            reply = Uplink.exchange(upstream, message, tcp) => reply,
        }
    }
}

/// Sockets that leave by the interface their server was found on. As root's,
/// the guard lets them reach the window's DNS servers.
struct Uplink;

impl Apply for Uplink {
    async fn apply(&self, _: &Work) -> bool {
        false
    }
}

impl Host for Uplink {
    fn prepare_upstream(&self, socket: RawSock, upstream: &Upstream) -> io::Result<()> {
        bind_to_index(socket, upstream.index, upstream.target.is_ipv6())
    }
}

/// What ending a window does to the Mac, one step each.
pub(crate) trait Ending {
    /// Admits nothing more and takes back every address let through.
    async fn empty(&mut self);
    /// Loads the session's ordinary anchor.
    async fn block(&mut self) -> Result<(), FailureCode>;
    /// Removes the DNS entry of the sites.
    fn withdraw(&mut self) -> Result<(), FailureCode>;
    /// Forgets that there was a window, which a daemon that starts would end.
    /// Only once nothing of it is left.
    fn forget(&mut self) -> Result<(), FailureCode>;
    /// Drops the system's cached answers. Only a stale answer is left if it
    /// fails, so that is no failure.
    async fn flush(&mut self);
}

/// What opening one does besides.
pub(crate) trait Opening: Ending {
    /// The guard is exactly what was loaded last.
    async fn verify(&mut self) -> Result<(), FailureCode>;
    /// Starts the sites' resolver. Nobody asks it yet, and the guard still
    /// blocks what it would ask.
    async fn listen(&mut self) -> Result<(), FailureCode>;
    /// Loads the anchor with the window, its table empty.
    async fn admit(&mut self) -> Result<(), FailureCode>;
    /// Sends the sites' names, and no others, to the resolver.
    fn publish(&mut self) -> Result<(), FailureCode>;
}

/// From a verified blocking guard to a verified open window. After a failure
/// the caller closes what there is of it.
pub(crate) async fn open(mac: &mut impl Opening) -> Result<(), FailureCode> {
    mac.verify().await?;
    mac.listen().await?;
    mac.admit().await?;
    mac.publish()?;
    mac.flush().await;
    mac.verify().await
}

/// Ends a window, whoever opened it. No step waits for another to succeed:
/// without its addresses or without its rule nothing passes.
pub(crate) async fn end(mac: &mut impl Ending) -> Result<(), FailureCode> {
    mac.empty().await;
    let blocked = mac.block().await;
    let withdrawn = mac.withdraw();
    mac.flush().await;
    blocked.and(withdrawn)?;
    mac.forget()
}

/// [`end`], and the ordinary guard is verified.
pub(crate) async fn close(mac: &mut impl Opening) -> Result<(), FailureCode> {
    end(mac).await?;
    mac.verify().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::domain::Placement;
    use std::{sync::atomic::AtomicBool, sync::atomic::Ordering::SeqCst, time::Instant};

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// pf's table, seen from outside the keeper's thread.
    #[derive(Clone, Default)]
    struct Pf {
        held: Arc<Mutex<BTreeSet<IpAddr>>>,
        broken: Arc<AtomicBool>,
        slow: Duration,
    }

    impl Pf {
        fn held(&self) -> Vec<IpAddr> {
            self.held.lock().unwrap().iter().copied().collect()
        }
        fn becomes_empty(&self, within: Duration) -> bool {
            let begun = Instant::now();
            while begun.elapsed() < within {
                if self.held().is_empty() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        }
    }

    impl Table for Pf {
        fn add(&mut self, addresses: &[IpAddr]) -> bool {
            std::thread::sleep(self.slow);
            self.held.lock().unwrap().extend(addresses);
            true
        }
        fn empty(&mut self) -> bool {
            if self.broken.load(SeqCst) {
                return false;
            }
            self.held.lock().unwrap().clear();
            true
        }
    }

    fn window(pf: &Pf, lasts: Duration) -> (Keeper, Door, Arc<Passes>) {
        let passes = Arc::new(Passes::new(vec![ip("192.0.2.53")]));
        let ends = boot_time().unwrap() + lasts;
        let keeper = Keeper::start(pf.clone(), passes.clone(), ends).unwrap();
        let door = keeper.door();
        (keeper, door, passes)
    }

    fn work(address: &str) -> Work {
        Work {
            add: vec![(ip(address), Placement::Direct)],
            ..Default::default()
        }
    }

    const LONG: Duration = Duration::from_secs(300);

    #[tokio::test]
    async fn addresses_pass_until_the_window_ends_and_never_after() {
        let pf = Pf::default();
        let (keeper, door, passes) = window(&pf, LONG);
        assert!(door.apply(&work("203.0.113.9")).await);
        assert_eq!(pf.held(), [ip("203.0.113.9")]);
        assert!(passes.cover(&BTreeSet::from([ip("203.0.113.9")])));
        assert!(passes.cover(&BTreeSet::new()));
        assert!(!passes.cover(&BTreeSet::from([ip("203.0.113.9"), ip("203.0.113.10")])));
        assert!(keeper.end().await);
        assert!(pf.held().is_empty());
        // An answer that comes late admits nothing, also with the keeper gone.
        assert!(!door.apply(&work("203.0.113.10")).await);
        assert!(keeper.end().await);
        drop(keeper);
        assert!(!door.apply(&work("203.0.113.10")).await);
        assert!(pf.held().is_empty());
    }

    /// The engine and the resolver share one thread; here it is stuck.
    #[tokio::test]
    async fn the_time_is_kept_while_the_engines_thread_hangs() {
        let pf = Pf::default();
        let (_keeper, door, _) = window(&pf, Duration::from_millis(300));
        assert!(door.apply(&work("203.0.113.9")).await);
        assert!(!pf.held().is_empty());
        // Blocks the only thread of this runtime.
        assert!(pf.becomes_empty(Duration::from_secs(5)));
        assert!(!door.apply(&work("203.0.113.10")).await);
        assert!(pf.held().is_empty());
    }

    #[tokio::test]
    async fn an_address_that_takes_pf_too_long_is_taken_back_and_not_answered() {
        let pf = Pf {
            slow: Duration::from_millis(400),
            ..Default::default()
        };
        let (_keeper, door, _) = window(&pf, Duration::from_millis(200));
        assert!(!door.apply(&work("203.0.113.9")).await);
        assert!(pf.becomes_empty(Duration::from_secs(5)));
    }

    #[tokio::test]
    async fn a_table_pf_does_not_empty_is_tried_again_also_without_an_owner() {
        let pf = Pf::default();
        let (keeper, door, _) = window(&pf, LONG);
        assert!(door.apply(&work("203.0.113.9")).await);
        pf.broken.store(true, SeqCst);
        assert!(!keeper.end().await);
        assert!(!door.apply(&work("203.0.113.10")).await);
        drop(keeper);
        assert_eq!(pf.held(), [ip("203.0.113.9")]);
        pf.broken.store(false, SeqCst);
        assert!(pf.becomes_empty(Duration::from_secs(5)));
    }

    #[tokio::test]
    async fn a_lookup_under_way_ends_with_the_window() {
        // A DNS server that never answers.
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // SAFETY: a NUL-terminated static name.
        let index = unsafe {
            libc::if_nametoindex(
                if cfg!(target_os = "macos") {
                    c"lo0"
                } else {
                    c"lo"
                }
                .as_ptr(),
            )
        };
        let upstream = Upstream {
            target: server.local_addr().unwrap(),
            index,
            direct: true,
        };
        let (keeper, door, _) = window(&Pf::default(), LONG);
        let lookup = tokio::spawn(async move { door.exchange(upstream, b"query", false).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!lookup.is_finished());
        assert!(keeper.end().await);
        let ended = tokio::time::timeout(Duration::from_secs(1), lookup).await;
        let error = ended.unwrap().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    /// Records the steps and fails at one of them.
    #[derive(Default)]
    struct Mac {
        steps: Vec<&'static str>,
        fails: Option<&'static str>,
    }

    impl Mac {
        fn failing(step: &'static str) -> Self {
            Self {
                fails: Some(step),
                ..Self::default()
            }
        }
        fn step(&mut self, name: &'static str) -> Result<(), FailureCode> {
            self.steps.push(name);
            if self.fails == Some(name) {
                return Err(FailureCode::ProtectionLost);
            }
            Ok(())
        }
    }

    impl Ending for Mac {
        async fn empty(&mut self) {
            let _ = self.step("empty");
        }
        async fn block(&mut self) -> Result<(), FailureCode> {
            self.step("block")
        }
        fn withdraw(&mut self) -> Result<(), FailureCode> {
            self.step("withdraw")
        }
        fn forget(&mut self) -> Result<(), FailureCode> {
            self.step("forget")
        }
        async fn flush(&mut self) {
            let _ = self.step("flush");
        }
    }

    impl Opening for Mac {
        async fn verify(&mut self) -> Result<(), FailureCode> {
            self.step("verify")
        }
        async fn listen(&mut self) -> Result<(), FailureCode> {
            self.step("listen")
        }
        async fn admit(&mut self) -> Result<(), FailureCode> {
            self.step("admit")
        }
        fn publish(&mut self) -> Result<(), FailureCode> {
            self.step("publish")
        }
    }

    const OPENED: [&str; 6] = ["verify", "listen", "admit", "publish", "flush", "verify"];
    const ENDED: [&str; 4] = ["empty", "block", "withdraw", "flush"];

    #[tokio::test]
    async fn a_window_opens_from_a_verified_guard_and_stops_at_the_first_failure() {
        let mut mac = Mac::default();
        assert_eq!(open(&mut mac).await, Ok(()));
        assert_eq!(mac.steps, OPENED);
        for (at, step) in OPENED[..4].iter().enumerate() {
            let mut mac = Mac::failing(step);
            assert_eq!(open(&mut mac).await, Err(FailureCode::ProtectionLost));
            assert_eq!(mac.steps, OPENED[..=at]);
        }
    }

    #[tokio::test]
    async fn a_window_ends_in_full_whatever_fails_and_the_guard_is_verified_last() {
        let mut mac = Mac::default();
        assert_eq!(close(&mut mac).await, Ok(()));
        assert_eq!(mac.steps[..4], ENDED);
        assert_eq!(mac.steps[4..], ["forget", "verify"]);
        // A window that did not end in full stays on record.
        for step in ["block", "withdraw"] {
            let mut mac = Mac::failing(step);
            assert_eq!(close(&mut mac).await, Err(FailureCode::ProtectionLost));
            assert_eq!(mac.steps, ENDED);
        }
        for step in ["forget", "verify"] {
            assert_eq!(
                close(&mut Mac::failing(step)).await,
                Err(FailureCode::ProtectionLost)
            );
        }
        // What the ordinary anchor does without is no failure.
        for step in ["empty", "flush"] {
            assert_eq!(close(&mut Mac::failing(step)).await, Ok(()));
        }
    }

    /// Where `texts` stand in the daemon's start-up, each after the last.
    fn in_order(source: &str, texts: &[&str]) {
        let mut from = 0;
        for text in texts {
            let at = source[from..].find(text);
            from += at.unwrap_or_else(|| panic!("{text} is missing or too early")) + text.len();
        }
    }

    #[test]
    fn a_started_daemon_ends_a_left_window_before_it_has_a_socket() {
        const SERVICE: &str = include_str!("../macos/service.rs");
        const GUARD: &str = include_str!("../macos/guard.rs");
        let (_, recover) = SERVICE.split_once("async fn recover(").unwrap();
        in_order(
            recover,
            &[
                "guard::retained().await?",
                "startup => {",
                "guard::revoke_left_tunnel(directory).await",
            ],
        );
        let (_, run) = SERVICE.split_once("pub fn run()").unwrap();
        in_order(
            run,
            &[
                "recover(&journal, &directory).await?",
                "Executor::with_manager(",
                "= bind()?;",
                "serve(controller, listener)",
            ],
        );
        let (_, revoke) = GUARD.split_once("async fn revoke_left_tunnel(").unwrap();
        in_order(revoke, &["sign_in::end_left(directory).await"]);
    }
}
