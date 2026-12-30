//! Decisions of the Windows web sign-in window (`windows/sign_in.rs`) that
//! need no Windows call: what its filters pass, its rule in the name
//! resolution policy table, who ends it when, and the order in which it opens
//! and closes.
//!
//! Compiled on every platform so its tests run on Linux.
#![cfg_attr(not(windows), allow(dead_code))]
use crate::{
    names::forwarder::{Apply, Host, RawSock, Upstream, Work},
    sign_in::Sites,
};
use mastervpn_core::connection::model::FailureCode;
use std::{
    io,
    net::IpAddr,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};
use tokio::sync::{oneshot, watch};

/// The key of the window's rule, apart from those for other VPNs' names.
pub(crate) const RULE: &str = "{5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a04}";
/// The rule names DNS servers (`ConfigOptions`).
const NAMES_SERVERS: u32 = 8;
/// The deadline is looked at this often: the wait for the next command does
/// not count time asleep.
const TICK: Duration = Duration::from_secs(1);
/// Removing the filters is one call to the filtering engine.
const END_LIMIT: Duration = Duration::from_secs(10);

/// A registry value as a rule holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stored<'a> {
    Number(u32),
    Text(&'a str),
    List(&'a [String]),
}

/// What a rule that sends `names` to the DNS server `server` holds. A name
/// with a leading dot takes in the names below it.
pub(crate) fn rule_values<'a>(
    names: &'a [String],
    server: &'a str,
) -> [(&'static str, Stored<'a>); 4] {
    [
        ("Version", Stored::Number(2)),
        ("Name", Stored::List(names)),
        ("GenericDNSServers", Stored::Text(server)),
        ("ConfigOptions", Stored::Number(NAMES_SERVERS)),
    ]
}

/// The window's names as its rule has them: the page's host and a plain site
/// alone, a wildcard with the names below it.
pub(crate) fn rule_names(sites: &Sites) -> Vec<String> {
    let mut names = vec![sites.host.clone()];
    names.extend(sites.listed.iter().map(|site| {
        let dot = if site.subdomains_only() { "." } else { "" };
        format!("{dot}{}", site.name())
    }));
    names.sort();
    names.dedup();
    names
}

/// What one of the window's filters lets out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pass {
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub udp: bool,
    /// Only this service's own sockets, as LocalSystem.
    pub service_only: bool,
    /// Among the weights in `windows/wfp.rs`.
    pub weight: u8,
}

/// The resolver's lookups at the network's DNS servers: above the guard's
/// block of DNS (12).
pub(crate) fn lookups(servers: &[IpAddr]) -> Pass {
    Pass {
        addresses: servers.to_vec(),
        port: 53,
        udp: true,
        service_only: true,
        weight: 13,
    }
}

/// HTTPS to the sites' addresses, for any program: the guard cannot tell a
/// browser from the others. Below the blocks of learned addresses and DNS (12)
/// and of other VPNs (10), above those of everything else (1, 0).
pub(crate) fn pages(addresses: &[IpAddr]) -> Pass {
    Pass {
        addresses: addresses.to_vec(),
        port: 443,
        udp: false,
        service_only: false,
        weight: 9,
    }
}

/// The window's filters. Dropping them, or the end of this process however it
/// comes, removes them.
pub(crate) trait Filters {
    fn admit(&mut self, addresses: &[IpAddr]) -> io::Result<()>;
    /// Exactly the filters it added are there.
    fn intact(&self) -> bool;
}

enum Command {
    Admit(Vec<IpAddr>, oneshot::Sender<bool>),
    Check(oneshot::Sender<bool>),
    End(oneshot::Sender<()>),
}

/// How an open window stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Health {
    Intact,
    /// Its filters are gone, as when its time is up.
    Over,
    /// Something else changed its filters or its rule.
    Changed,
}

/// Holds the window's filters in a thread of its own, which removes them at
/// the deadline whatever the rest of the service does.
#[derive(Clone)]
pub(crate) struct Keeper(mpsc::Sender<Command>);

pub(crate) struct Orders(mpsc::Receiver<Command>);

impl Keeper {
    pub fn new() -> (Self, Orders) {
        // Without a limit of its own: each sender waits for its answer.
        let (commands, orders) = mpsc::channel();
        (Self(commands), Orders(orders))
    }

    /// `None` once the filters are gone.
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.0.send(command(reply)).ok()?;
        answer.await.ok()
    }

    /// `false` when `addresses` are not let through, as after the window.
    async fn admit(&self, addresses: Vec<IpAddr>) -> bool {
        self.ask(|reply| Command::Admit(addresses, reply))
            .await
            .unwrap_or(false)
    }

    async fn health(&self) -> Health {
        match self.ask(Command::Check).await {
            Some(true) => Health::Intact,
            Some(false) => Health::Changed,
            None => Health::Over,
        }
    }

    /// Returns once the filters are gone.
    async fn end(&self) -> io::Result<()> {
        // No answer: they went at the deadline.
        tokio::time::timeout(END_LIMIT, self.ask(Command::End))
            .await
            .map(drop)
            .map_err(|_| io::Error::other("the sign-in window's filters are not removed yet"))
    }
}

impl Orders {
    /// Adds the first filters with `open` and keeps them until told to end,
    /// until `ends` on `clock`, or until every [`Keeper`] is gone.
    async fn keep<F: Filters>(
        self,
        open: impl FnOnce() -> io::Result<F> + Send + 'static,
        ends: Duration,
        clock: impl Fn() -> Option<Duration> + Send + 'static,
    ) -> io::Result<()> {
        let (opened, answer) = oneshot::channel();
        thread::Builder::new()
            .name("sign-in-window".into())
            .spawn(move || {
                // Nothing is left when the clock cannot be read.
                let left = || clock().map_or(Duration::ZERO, |now| ends.saturating_sub(now));
                match open() {
                    Ok(filters) => {
                        let _ = opened.send(Ok(()));
                        self.serve(filters, left);
                    }
                    Err(error) => {
                        let _ = opened.send(Err(error));
                    }
                }
            })?;
        answer
            .await
            .map_err(|_| io::Error::other("the sign-in window's thread ended"))?
    }

    /// The filters go before this returns, and so before `self` does: who
    /// finds nobody here knows that they are gone.
    fn serve(&self, mut filters: impl Filters, left: impl Fn() -> Duration) {
        loop {
            let remaining = left();
            if remaining.is_zero() {
                return;
            }
            match self.0.recv_timeout(remaining.min(TICK)) {
                Ok(Command::Admit(addresses, reply)) => {
                    // The time may have run out during the wait.
                    let admitted = !left().is_zero() && filters.admit(&addresses).is_ok();
                    let _ = reply.send(admitted);
                }
                Ok(Command::Check(reply)) => {
                    let _ = reply.send(filters.intact());
                }
                Ok(Command::End(reply)) => {
                    drop(filters);
                    let _ = reply.send(());
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// The resolver's way out: it lets addresses through while the window is open,
/// and ends its lookups with it, since one under way holds the listener's
/// socket, which the tunnel's forwarder needs next.
pub(crate) struct Door<H> {
    keeper: Keeper,
    closed: watch::Receiver<bool>,
    sockets: H,
}

impl<H> Door<H> {
    pub fn new(keeper: Keeper, closed: watch::Receiver<bool>, sockets: H) -> Self {
        Self {
            keeper,
            closed,
            sockets,
        }
    }
}

impl<H: Host> Apply for Door<H> {
    async fn apply(&self, work: &Work) -> bool {
        let addresses = work.add.iter().map(|(address, _)| *address).collect();
        self.keeper.admit(addresses).await
    }
}

impl<H: Host> Host for Door<H> {
    fn prepare_upstream(&self, socket: RawSock, upstream: &Upstream) -> io::Result<()> {
        self.sockets.prepare_upstream(socket, upstream)
    }
    async fn exchange(&self, upstream: Upstream, message: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
        let mut closed = self.closed.clone();
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => Err(io::ErrorKind::Interrupted.into()),
            reply = self.sockets.exchange(upstream, message, tcp) => reply,
        }
    }
}

/// What a window does to the computer.
pub(crate) trait Machine {
    /// Answers lookups until dropped.
    type Resolver;
    type Filters: Filters + 'static;

    /// A group policy has name rules, so Windows ignores ours.
    fn policy_rules(&mut self) -> io::Result<bool>;
    /// This network's DNS servers and the interface that leads to each.
    fn servers(&mut self) -> io::Result<Vec<(IpAddr, u32)>>;
    async fn resolve(
        &mut self,
        sites: Sites,
        servers: Vec<(IpAddr, u32)>,
        keeper: Keeper,
        closed: watch::Receiver<bool>,
    ) -> io::Result<Self::Resolver>;
    /// Adds the filters for lookups at `servers`; called on another thread.
    fn filters(
        &mut self,
        servers: Vec<IpAddr>,
    ) -> io::Result<impl FnOnce() -> io::Result<Self::Filters> + Send + 'static>;
    /// Makes Windows ask the resolver for `names`.
    fn send_names(&mut self, names: &[String]) -> io::Result<()>;
    /// The window's rule is there and sends exactly `names`, or is not there
    /// for none.
    fn names_sent(&mut self, names: &[String]) -> io::Result<bool>;
    fn withdraw_names(&mut self) -> io::Result<()>;
    /// Makes Windows read the rules again and forget what it looked up.
    async fn refresh(&mut self) -> io::Result<()>;
    /// Returns once another listener can have the resolver's address.
    async fn listener_gone(&mut self) -> io::Result<()>;
    /// A filter of any window is there.
    fn filters_left(&mut self) -> io::Result<bool>;
}

/// The window of one session's sign-ins, closed at first.
pub(crate) struct Window<M: Machine> {
    machine: M,
    open: Option<Open<M::Resolver>>,
}

/// What may be there of an open window, or of one that did not open whole.
struct Open<R> {
    resolver: Option<R>,
    closed: watch::Sender<bool>,
    keeper: Keeper,
    names: Vec<String>,
}

impl<M: Machine> Window<M> {
    pub fn new(machine: M) -> Self {
        Self {
            machine,
            open: None,
        }
    }

    /// Lets the sites out until `ends` (see [`crate::clock::boot_time`]). On
    /// an error the window can be partly open: [`Self::close`] it.
    pub async fn open(
        &mut self,
        sites: Sites,
        ends: Duration,
        clock: impl Fn() -> Option<Duration> + Send + 'static,
    ) -> Result<(), FailureCode> {
        let failed = |error: io::Error| {
            crate::log_error!("dns", "The sign-in window did not open: {error}");
            FailureCode::PolicyVerificationFailed
        };
        if self.machine.policy_rules().map_err(failed)? {
            crate::log_error!(
                "dns",
                "The sign-in window did not open: a group policy holds this computer's name rules (NRPT), so Windows would ignore the one for the sign-in page."
            );
            // The computer's own state, which no other attempt changes.
            return Err(FailureCode::UnsupportedConfiguration);
        }
        self.open_whole(sites, ends, clock).await.map_err(failed)
    }

    async fn open_whole(
        &mut self,
        sites: Sites,
        ends: Duration,
        clock: impl Fn() -> Option<Duration> + Send + 'static,
    ) -> io::Result<()> {
        if self.open.is_some() {
            return Err(io::Error::other("another one is open"));
        }
        let servers = self.machine.servers()?;
        if servers.is_empty() {
            return Err(io::Error::other(
                "this network has no DNS server to find the sign-in page",
            ));
        }
        let (keeper, orders) = Keeper::new();
        let (closed, closes) = watch::channel(false);
        // From here on something may be there, so closing must see it.
        let open = self.open.insert(Open {
            resolver: None,
            closed,
            keeper: keeper.clone(),
            names: rule_names(&sites),
        });
        let addresses = servers.iter().map(|(address, _)| *address).collect();
        let resolver = self.machine.resolve(sites, servers, keeper, closes);
        open.resolver = Some(resolver.await?);
        let filters = self.machine.filters(addresses)?;
        orders.keep(filters, ends, clock).await?;
        self.machine.send_names(&open.names)?;
        self.machine.refresh().await?;
        match self.check().await? {
            Health::Intact => Ok(()),
            Health::Over => Err(io::Error::other("its time was up")),
            Health::Changed => Err(io::Error::other(
                "its filters or its name rule are not as they were made",
            )),
        }
    }

    /// `Over` also for a window that is closed.
    pub async fn check(&mut self) -> io::Result<Health> {
        let Some(open) = &self.open else {
            return Ok(Health::Over);
        };
        Ok(match open.keeper.health().await {
            Health::Intact if !self.machine.names_sent(&open.names)? => Health::Changed,
            health => health,
        })
    }

    /// Takes everything of the window away and checks that it is gone. After
    /// an error it can be called again.
    pub async fn close(&mut self) -> io::Result<()> {
        let Some(open) = &mut self.open else {
            return Ok(());
        };
        open.resolver = None;
        open.closed.send_replace(true);
        // Each is tried whatever became of the others.
        let ended = open.keeper.end().await;
        let withdrawn = self.machine.withdraw_names();
        let refreshed = self.machine.refresh().await;
        ended.and(withdrawn).and(refreshed)?;
        self.machine.listener_gone().await?;
        if self.machine.filters_left()? || !self.machine.names_sent(&[])? {
            return Err(io::Error::other("something of the sign-in window is left"));
        }
        self.open = None;
        Ok(())
    }
}

impl<M: Machine> Drop for Window<M> {
    fn drop(&mut self) {
        if let Some(open) = self.open.take() {
            // Lookups under way hold keepers too, so say it.
            let _ = open.keeper.0.send(Command::End(oneshot::channel().0));
            let _ = self.machine.withdraw_names();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_core::{domain::Placement, openvpn::web_sign_in::providers};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };
    use std::time::Instant;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn sites() -> Sites {
        Sites {
            host: "login.example.com".into(),
            listed: providers(
                &["*.idp.example", "login.example.com", "sso.example.com"].map(String::from),
            )
            .unwrap(),
        }
    }

    /// What is on the computer, and what was done to it in order.
    #[derive(Default)]
    struct Seen {
        steps: Mutex<Vec<&'static str>>,
        /// The step that fails.
        fails: Mutex<Option<&'static str>>,
        filters: AtomicBool,
        admitted: Mutex<Vec<IpAddr>>,
        foreign_filter: AtomicBool,
        rule: Mutex<Vec<String>>,
        policy: AtomicBool,
        no_server: AtomicBool,
        /// Seconds on the window's clock.
        clock: AtomicU64,
    }

    impl Seen {
        fn step(&self, name: &'static str) -> io::Result<()> {
            self.steps.lock().unwrap().push(name);
            if *self.fails.lock().unwrap() == Some(name) {
                return Err(io::Error::other(name));
            }
            Ok(())
        }
        fn steps(&self) -> Vec<&'static str> {
            std::mem::take(&mut self.steps.lock().unwrap())
        }
        fn fail(&self, step: Option<&'static str>) {
            *self.fails.lock().unwrap() = step;
        }
        fn nothing_left(&self) -> bool {
            !self.filters.load(Ordering::SeqCst) && self.rule.lock().unwrap().is_empty()
        }
        fn gone_within(&self, limit: Duration) -> bool {
            let started = Instant::now();
            while self.filters.load(Ordering::SeqCst) {
                if started.elapsed() > limit {
                    return false;
                }
                thread::sleep(Duration::from_millis(5));
            }
            true
        }
    }

    struct FakeFilters(Arc<Seen>);
    impl Filters for FakeFilters {
        fn admit(&mut self, addresses: &[IpAddr]) -> io::Result<()> {
            self.0.admitted.lock().unwrap().extend(addresses);
            Ok(())
        }
        fn intact(&self) -> bool {
            !self.0.foreign_filter.load(Ordering::SeqCst)
        }
    }
    impl Drop for FakeFilters {
        fn drop(&mut self) {
            self.0.steps.lock().unwrap().push("filters gone");
            self.0.filters.store(false, Ordering::SeqCst);
        }
    }

    struct FakeResolver(Arc<Seen>);
    impl Drop for FakeResolver {
        fn drop(&mut self) {
            self.0.steps.lock().unwrap().push("resolver gone");
        }
    }

    struct Fake {
        seen: Arc<Seen>,
        door: Option<Keeper>,
    }
    impl Machine for Fake {
        type Resolver = FakeResolver;
        type Filters = FakeFilters;
        fn policy_rules(&mut self) -> io::Result<bool> {
            self.seen.step("policy")?;
            Ok(self.seen.policy.load(Ordering::SeqCst))
        }
        fn servers(&mut self) -> io::Result<Vec<(IpAddr, u32)>> {
            self.seen.step("servers")?;
            if self.seen.no_server.load(Ordering::SeqCst) {
                return Ok(Vec::new());
            }
            Ok(vec![(ip("192.0.2.53"), 2)])
        }
        async fn resolve(
            &mut self,
            _: Sites,
            _: Vec<(IpAddr, u32)>,
            keeper: Keeper,
            _: watch::Receiver<bool>,
        ) -> io::Result<FakeResolver> {
            self.seen.step("resolver")?;
            self.door = Some(keeper);
            Ok(FakeResolver(self.seen.clone()))
        }
        fn filters(
            &mut self,
            servers: Vec<IpAddr>,
        ) -> io::Result<impl FnOnce() -> io::Result<FakeFilters> + Send + 'static> {
            let seen = self.seen.clone();
            assert_eq!(servers, [ip("192.0.2.53")]);
            Ok(move || {
                seen.step("filters")?;
                seen.filters.store(true, Ordering::SeqCst);
                Ok(FakeFilters(seen))
            })
        }
        fn send_names(&mut self, names: &[String]) -> io::Result<()> {
            // Part of a rule can be there when writing it fails.
            *self.seen.rule.lock().unwrap() = names.to_vec();
            self.seen.step("rule")
        }
        fn names_sent(&mut self, names: &[String]) -> io::Result<bool> {
            self.seen.step("read rule")?;
            Ok(*self.seen.rule.lock().unwrap() == names)
        }
        fn withdraw_names(&mut self) -> io::Result<()> {
            self.seen.step("rule gone")?;
            self.seen.rule.lock().unwrap().clear();
            Ok(())
        }
        async fn refresh(&mut self) -> io::Result<()> {
            self.seen.step("refresh")
        }
        async fn listener_gone(&mut self) -> io::Result<()> {
            self.seen.step("listener gone")
        }
        fn filters_left(&mut self) -> io::Result<bool> {
            self.seen.step("read filters")?;
            Ok(self.seen.filters.load(Ordering::SeqCst))
        }
    }

    fn window() -> (Window<Fake>, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        let machine = Fake {
            seen: seen.clone(),
            door: None,
        };
        (Window::new(machine), seen)
    }

    async fn open(window: &mut Window<Fake>, seconds: u64) -> Result<(), FailureCode> {
        let seen = window.machine.seen.clone();
        let clock = move || Some(Duration::from_secs(seen.clock.load(Ordering::SeqCst)));
        window
            .open(sites(), Duration::from_secs(seconds), clock)
            .await
    }

    #[test]
    fn the_rule_names_the_sites_alone_and_asks_our_listener() {
        let names = rule_names(&sites());
        assert_eq!(
            names,
            [".idp.example", "login.example.com", "sso.example.com"]
        );
        assert_eq!(
            rule_values(&names, "127.77.77.53"),
            [
                ("Version", Stored::Number(2)),
                ("Name", Stored::List(&names)),
                ("GenericDNSServers", Stored::Text("127.77.77.53")),
                ("ConfigOptions", Stored::Number(8)),
            ]
        );
    }

    #[test]
    fn only_https_opens_to_everyone_and_dns_only_to_the_service() {
        let page = pages(&[ip("203.0.113.9"), ip("2001:db8::9")]);
        assert_eq!(
            (page.port, page.udp, page.service_only),
            (443, false, false)
        );
        assert_eq!(page.addresses.len(), 2);
        let lookup = lookups(&[ip("192.0.2.53")]);
        assert_eq!((lookup.port, lookup.service_only), (53, true));
        // The guard blocks other VPNs at 10, DNS at 12, the rest at 0 and 1.
        assert!((2..10).contains(&page.weight));
        assert!(lookup.weight > 12);
    }

    #[tokio::test]
    async fn it_opens_and_closes_in_order_and_twice() {
        let (mut window, seen) = window();
        window.close().await.unwrap();
        assert!(seen.steps().is_empty());
        for _ in 0..2 {
            open(&mut window, 60).await.unwrap();
            assert_eq!(
                seen.steps(),
                [
                    "policy",
                    "servers",
                    "resolver",
                    "filters",
                    "rule",
                    "refresh",
                    "read rule"
                ]
            );
            assert!(!seen.nothing_left());
            window.close().await.unwrap();
            assert_eq!(
                seen.steps(),
                [
                    "resolver gone",
                    "filters gone",
                    "rule gone",
                    "refresh",
                    "listener gone",
                    "read filters",
                    "read rule"
                ]
            );
            assert!(seen.nothing_left());
            assert_eq!(window.check().await.unwrap(), Health::Over);
        }
    }

    #[tokio::test]
    async fn a_policy_or_a_network_without_dns_refuses_before_anything_opens() {
        let (mut window, seen) = window();
        seen.policy.store(true, Ordering::SeqCst);
        assert_eq!(
            open(&mut window, 60).await,
            Err(FailureCode::UnsupportedConfiguration)
        );
        assert_eq!(seen.steps(), ["policy"]);
        seen.policy.store(false, Ordering::SeqCst);
        seen.no_server.store(true, Ordering::SeqCst);
        // As on Linux.
        assert_eq!(
            open(&mut window, 60).await,
            Err(FailureCode::PolicyVerificationFailed)
        );
        assert_eq!(seen.steps(), ["policy", "servers"]);
        assert!(window.open.is_none());
    }

    #[tokio::test]
    async fn whatever_fails_while_it_opens_closing_leaves_nothing() {
        for step in ["resolver", "filters", "rule", "refresh", "read rule"] {
            let (mut window, seen) = window();
            seen.fail(Some(step));
            assert!(open(&mut window, 60).await.is_err(), "{step}");
            seen.fail(None);
            window.close().await.unwrap();
            assert!(seen.nothing_left(), "{step}");
        }
    }

    #[tokio::test]
    async fn a_close_that_fails_tries_every_part_and_can_be_repeated() {
        for step in [
            "rule gone",
            "refresh",
            "listener gone",
            "read filters",
            "read rule",
        ] {
            let (mut window, seen) = window();
            open(&mut window, 60).await.unwrap();
            seen.steps();
            seen.fail(Some(step));
            assert!(window.close().await.is_err(), "{step}");
            let steps = seen.steps();
            assert!(steps.contains(&"filters gone") && steps.contains(&"rule gone"));
            seen.fail(None);
            window.close().await.unwrap();
            assert!(seen.nothing_left(), "{step}");
        }
    }

    #[tokio::test]
    async fn an_answer_after_the_window_admits_nothing() {
        let (mut window, seen) = window();
        open(&mut window, 60).await.unwrap();
        let door = window.machine.door.clone().unwrap();
        assert!(door.admit(vec![ip("203.0.113.9")]).await);
        window.close().await.unwrap();
        assert!(!door.admit(vec![ip("203.0.113.10")]).await);
        assert_eq!(*seen.admitted.lock().unwrap(), [ip("203.0.113.9")]);
    }

    /// Nothing else of the service runs while this test sleeps.
    #[tokio::test]
    async fn the_filters_go_at_the_deadline_though_the_service_hangs() {
        let (mut window, seen) = window();
        open(&mut window, 60).await.unwrap();
        let door = window.machine.door.clone().unwrap();
        seen.clock.store(59, Ordering::SeqCst);
        thread::sleep(TICK + Duration::from_millis(200));
        assert!(seen.filters.load(Ordering::SeqCst));
        // As after a sleep: the wait under way does not know of it.
        seen.clock.store(3600, Ordering::SeqCst);
        assert!(seen.gone_within(TICK * 3));
        assert!(!door.admit(vec![ip("203.0.113.9")]).await);
        assert_eq!(window.check().await.unwrap(), Health::Over);
        // The rule stays until the service goes on.
        assert!(!seen.nothing_left());
        window.close().await.unwrap();
        assert!(seen.nothing_left());
    }

    #[tokio::test]
    async fn a_window_whose_time_is_up_does_not_open() {
        let (mut window, seen) = window();
        seen.clock.store(60, Ordering::SeqCst);
        assert!(open(&mut window, 60).await.is_err());
        window.close().await.unwrap();
        assert!(seen.nothing_left());
    }

    #[tokio::test]
    async fn a_change_by_something_else_is_seen() {
        let (mut window, seen) = window();
        open(&mut window, 60).await.unwrap();
        assert_eq!(window.check().await.unwrap(), Health::Intact);
        seen.rule.lock().unwrap().pop();
        assert_eq!(window.check().await.unwrap(), Health::Changed);
        window.close().await.unwrap();
        open(&mut window, 60).await.unwrap();
        seen.foreign_filter.store(true, Ordering::SeqCst);
        assert_eq!(window.check().await.unwrap(), Health::Changed);
    }

    #[tokio::test]
    async fn a_dropped_window_goes_though_a_lookup_still_holds_its_keeper() {
        let (mut window, seen) = window();
        open(&mut window, 60).await.unwrap();
        let _under_way = window.machine.door.clone();
        drop(window);
        assert!(seen.gone_within(Duration::from_secs(5)));
        assert!(seen.nothing_left());
    }

    /// A DNS server that never answers.
    struct Silent;
    impl Apply for Silent {
        async fn apply(&self, _: &Work) -> bool {
            unreachable!("the door decides")
        }
    }
    impl Host for Silent {
        fn prepare_upstream(&self, _: RawSock, _: &Upstream) -> io::Result<()> {
            unreachable!("no real sockets")
        }
        async fn exchange(&self, _: Upstream, _: &[u8], _: bool) -> io::Result<Vec<u8>> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn closing_ends_the_lookups_under_way() {
        let (keeper, orders) = Keeper::new();
        let (closing, closed) = watch::channel(false);
        let door = Door::new(keeper, closed, Silent);
        let upstream = Upstream {
            target: "192.0.2.53:53".parse().unwrap(),
            index: 2,
            direct: true,
        };
        let (ended, ()) = tokio::join!(door.exchange(upstream, b"query", false), async {
            tokio::task::yield_now().await;
            closing.send_replace(true);
        });
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::Interrupted);
        drop(orders);
        let work = Work {
            add: vec![(ip("203.0.113.9"), Placement::Direct)],
            ..Default::default()
        };
        assert!(!door.apply(&work).await);
    }
}
