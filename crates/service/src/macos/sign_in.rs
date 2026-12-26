//! The macOS side of a web sign-in: the window that lets the page's sites
//! out through the session's guard while the user signs in. UNVERIFIED on a
//! real Mac: see the module root.
//!
//! While it is open the session's anchor also passes TCP 443 to a table of
//! addresses, and one DNS entry sends the sites' names, and no others, to this
//! service on [`LISTEN`]. The order of the steps and the time limit are in
//! [`crate::guard_macos::sign_in`].
//!
//! A killed daemon leaves the anchor, the table and the DNS entry. The next
//! one ends them ([`end_left`]) before it opens its socket.
use super::{
    commands::{self, PFCTL, run},
    guard::{self, ANCHOR, Guard},
    names, net, other_vpns,
};
use crate::{
    guard_macos::{
        SIGN_IN_TABLE,
        sign_in::{Door, Ending, Keeper, Opening, Passes, Table, close, end, open},
    },
    held_sign_in,
    names::{
        darwin::{DNS_TABLE, LISTEN, TableVerb, table_commands},
        sign_in::{Names, Resolver},
    },
    other_vpns::OtherVpns,
    sign_in::Sites,
};
use mastervpn_core::connection::model::FailureCode;
use std::{
    io,
    net::{IpAddr, TcpListener, UdpSocket},
    path::Path,
    sync::Arc,
    time::Duration,
};

/// How long a closed window's sockets may still hold [`LISTEN`].
const RELEASE: Duration = Duration::from_secs(5);

fn failed(what: &str, error: &io::Error, code: FailureCode) -> FailureCode {
    crate::log_error!("engine", "The sign-in window: {what}: {error}");
    code
}

/// The table, through `pfctl` on a runtime of its own: the keeper must not
/// wait for the engine's.
struct PfTable(tokio::runtime::Runtime);

impl Table for PfTable {
    fn add(&mut self, addresses: &[IpAddr]) -> bool {
        self.0.block_on(async {
            for args in table_commands(ANCHOR, SIGN_IN_TABLE, TableVerb::Add, addresses) {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let added = run(PFCTL, &args).await;
                if !added.is_ok_and(|output| output.success) {
                    crate::log_warn!("firewall", "A sign-in site could not be let through.");
                    return false;
                }
            }
            true
        })
    }

    fn empty(&mut self) -> bool {
        self.0.block_on(empty_table(SIGN_IN_TABLE))
    }
}

/// A table that does not exist is empty.
async fn empty_table(table: &str) -> bool {
    let error = match run(PFCTL, &["-a", ANCHOR, "-t", table, "-T", "flush"]).await {
        Ok(output) if output.success || output.stderr.contains("does not exist") => return true,
        Ok(output) => commands::failed("pfctl -T flush", &output),
        Err(error) => error,
    };
    crate::log_error!(
        "firewall",
        "The sign-in sites could not be taken out of pf: {error}"
    );
    false
}

/// A sign-in window, from before it opens until it is closed.
pub(super) struct Window {
    passes: Arc<Passes>,
    keeper: Keeper,
    /// What the resolver will serve, until it starts.
    names: Option<Names<Door>>,
    resolver: Option<Resolver>,
    /// The domains the system sends to it.
    domains: Vec<String>,
}

impl Window {
    /// Changes nothing yet. The window ends at `ends` whatever happens to it.
    fn new(sites: Sites, ends: Duration, others: Arc<OtherVpns>) -> Result<Self, FailureCode> {
        let refused = FailureCode::PolicyVerificationFailed;
        let (servers, mut advertised) = names::ordinary()
            .map_err(|error| failed("this Mac's DNS servers could not be read", &error, refused))?;
        if servers.is_empty() {
            crate::log_warn!(
                "dns",
                "This network has no DNS server to find the sign-in page."
            );
            return Err(refused);
        }
        // Another VPN's longer domain below a site would win over the site's.
        advertised.extend(others.link_domains().cloned());
        let domains = sites.domains(&advertised);
        let servers: Vec<(IpAddr, u32)> = servers
            .iter()
            .map(|server| (server.address, server.index))
            .collect();
        let passes = Arc::new(Passes::new(
            servers.iter().map(|(address, _)| *address).collect(),
        ));
        let keeper = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .and_then(|runtime| Keeper::start(PfTable(runtime), passes.clone(), ends))
            .map_err(|error| failed("its timer did not start", &error, refused))?;
        Ok(Self {
            names: Some(Names {
                sites,
                others,
                servers,
                host: keeper.door(),
            }),
            passes,
            keeper,
            resolver: None,
            domains,
        })
    }

    /// After a failure the window is closed like an open one.
    async fn open(&mut self, guard: &mut Guard) -> Result<(), FailureCode> {
        open(&mut Change {
            window: self,
            guard,
        })
        .await
    }

    /// The ordinary guard is back, verified, and [`LISTEN`] is free for the
    /// tunnel's own forwarder. After a failure it can be tried again.
    async fn close(&mut self, guard: &mut Guard) -> Result<(), FailureCode> {
        close(&mut Change {
            window: self,
            guard,
        })
        .await?;
        listener_released().await;
        Ok(())
    }

    /// The system still sends the sites' names here, and only those.
    fn published(&self) -> bool {
        net::sign_in_dns_published(LISTEN.into(), &self.domains).unwrap_or(false)
    }
}

/// A session's guard and the window in it.
pub(super) struct Gate<'a> {
    pub window: &'a mut Option<Window>,
    pub guard: &'a mut Option<Guard>,
    pub others: &'a Arc<OtherVpns>,
}

impl held_sign_in::Gate for Gate<'_> {
    async fn check(&mut self) -> Result<(), FailureCode> {
        if !guard::intact(self.guard.as_ref()).await {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            return Err(FailureCode::ProtectionLost);
        }
        if self.window.as_ref().is_some_and(|open| !open.published()) {
            crate::log_error!("dns", "The sign-in's DNS entry differs from the window's.");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        other_vpns::check(self.others, &[], self.guard.as_mut()).await
    }

    async fn open(&mut self, sites: Sites, ends: Duration) -> Result<(), FailureCode> {
        let window = Window::new(sites, ends, self.others.clone())?;
        let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
        self.window.insert(window).open(guard).await
    }

    async fn close(&mut self) -> Result<(), FailureCode> {
        close_window(self.window, self.guard).await.map_err(|_| {
            crate::log_error!("guard", "The sign-in window could not be closed.");
            FailureCode::PolicyVerificationFailed
        })
    }
}

/// Kept after an error, so that cleanup tries again.
pub(super) async fn close_window(
    window: &mut Option<Window>,
    guard: &mut Option<Guard>,
) -> Result<(), FailureCode> {
    if let Some(open) = window {
        let guard = guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
        open.close(guard).await?;
        *window = None;
    }
    Ok(())
}

/// Waits until nothing of the window's resolver holds its address.
async fn listener_released() {
    let address = (LISTEN, 53);
    let deadline = tokio::time::Instant::now() + RELEASE;
    while let Err(error) =
        UdpSocket::bind(address).and_then(|_udp| TcpListener::bind(address).map(drop))
    {
        // Without the lo0 alias the resolver never started.
        if error.kind() == io::ErrorKind::AddrNotAvailable {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            crate::log_warn!("dns", "The sign-in's resolver did not stop: {error}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The steps on a session's guard.
struct Change<'a> {
    window: &'a mut Window,
    guard: &'a mut Guard,
}

impl Ending for Change<'_> {
    async fn empty(&mut self) {
        self.window.keeper.end().await;
        self.window.resolver = None;
        self.window.names = None;
    }

    async fn block(&mut self) -> Result<(), FailureCode> {
        self.guard.close_sign_in().await.map_err(|error| {
            let what = "the ordinary guard could not be loaded";
            failed(what, &error, FailureCode::ProtectionLost)
        })
    }

    fn withdraw(&mut self) -> Result<(), FailureCode> {
        withdraw()
    }

    fn forget(&mut self) -> Result<(), FailureCode> {
        self.guard.forget_sign_in().map_err(still_recorded)
    }

    async fn flush(&mut self) {
        flush().await;
    }
}

impl Opening for Change<'_> {
    async fn verify(&mut self) -> Result<(), FailureCode> {
        if self.guard.verify().await {
            Ok(())
        } else {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            Err(FailureCode::ProtectionLost)
        }
    }

    async fn listen(&mut self) -> Result<(), FailureCode> {
        let refused = FailureCode::PolicyVerificationFailed;
        let names = self.window.names.take().ok_or(refused)?;
        let started = async {
            names::add_listener().await?;
            let loopback = net::interface_index("lo0")?.get();
            Resolver::start(names, LISTEN.into(), loopback).await
        };
        let resolver = started
            .await
            .map_err(|error| failed("its resolver did not start", &error, refused))?;
        self.window.resolver = Some(resolver);
        Ok(())
    }

    async fn admit(&mut self) -> Result<(), FailureCode> {
        let passes = self.window.passes.clone();
        self.guard.open_sign_in(passes).await.map_err(|error| {
            let what = "the guard could not be loaded";
            failed(what, &error, FailureCode::ProtectionLost)
        })
    }

    fn publish(&mut self) -> Result<(), FailureCode> {
        net::set_sign_in_dns(LISTEN.into(), &self.window.domains).map_err(|error| {
            let what = "the sites' names could not be sent to its resolver";
            failed(what, &error, FailureCode::PolicyVerificationFailed)
        })
    }
}

fn withdraw() -> Result<(), FailureCode> {
    net::remove_dns().map_err(|error| {
        let what = "its DNS entry could not be removed";
        failed(what, &error, FailureCode::PolicyVerificationFailed)
    })
}

fn still_recorded(error: io::Error) -> FailureCode {
    let what = "its record could not be removed";
    failed(what, &error, FailureCode::PolicyVerificationFailed)
}

async fn flush() {
    if let Err(error) = names::flush_caches().await {
        crate::log_warn!("dns", "Cached DNS answers could not be dropped: {error}");
    }
}

/// The steps on the guard that a stopped daemon left.
struct Left<'a>(&'a Path);

impl Ending for Left<'_> {
    async fn empty(&mut self) {
        // Nothing asks the network's DNS servers now either.
        for table in [SIGN_IN_TABLE, DNS_TABLE] {
            empty_table(table).await;
        }
    }

    async fn block(&mut self) -> Result<(), FailureCode> {
        guard::reload_ordinary(self.0).await.map_err(|error| {
            let what = "the ordinary guard could not be loaded";
            failed(what, &error, FailureCode::ProtectionLost)
        })
    }

    fn withdraw(&mut self) -> Result<(), FailureCode> {
        withdraw()
    }

    fn forget(&mut self) -> Result<(), FailureCode> {
        guard::forget_window(self.0).map_err(still_recorded)
    }

    async fn flush(&mut self) {
        flush().await;
    }
}

/// Ends the window a killed daemon left open.
pub(super) async fn end_left(directory: &Path) -> io::Result<()> {
    crate::log_warn!("engine", "A web sign-in was open when the service stopped.");
    end(&mut Left(directory))
        .await
        .map_err(|_| io::Error::other("the last session's sign-in window is not closed"))
}
