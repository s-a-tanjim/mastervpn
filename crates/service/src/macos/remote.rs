//! IKEv2, L2TP/IPsec, PPTP, SSTP, AnyConnect, GlobalProtect and Fortinet for
//! the macOS controller. PPTP runs in CI
//! against a test peer; the others have never connected to a server. See
//! the module root and `docs/remote-access.md`.
//!
//! [`MacRemote`] implements the executor's `Platform` trait with the same pf
//! guard, endpoint routes, routes, DNS entry and journal as WireGuard
//! ([`super::tunnel`]). IKEv2 runs the bundled strongSwan charon
//! ([`charon`]); L2TP runs a System Configuration L2TP service ([`l2tp`]);
//! PPTP, which macOS dropped, and SSTP, which it never had, run our own
//! clients on a utun ([`pptp`], [`crate::sstp`]); the last three run the
//! bundled OpenConnect helper as a user of its own ([`openconnect`]).
//!
//! Sequence per attempt:
//!
//! 1. `Prepare`: refuse what this controller does not build (names alone
//!    over IKEv2) and a guard an earlier session left (`cleanupIncomplete`);
//!    pin other VPN software ([`super::other_vpns`]); look the server up once when the user approved it, before any guard;
//!    journal the session with its protocol.
//! 2. `ArmProtection`: the pf anchor, passing UDP 500 and 4500 to the server,
//!    for L2TP also UDP 1701 and ESP; for PPTP only TCP 1723 and GRE,
//!    for SSTP only its TCP port, for the OpenConnect protocols theirs, and
//!    only from the helper's user.
//! 3. `StartTunnel`: IKEv2 routes the server through the physical default
//!    route, starts charon, loads credentials and the connection over VICI
//!    and initiates. L2TP creates the service and starts it with the
//!    credentials and shared secret as user options. What starts is recorded
//!    first ([`Leftovers`]). PPTP and SSTP route the server like IKEv2 and
//!    start a thread; nothing of it outlives the process. OpenConnect does
//!    both and starts the helper, after ending any that is left.
//! 4. `VerifyPolicy`: AnyConnect may first wait for a web sign-in, whose
//!    window ([`super::sign_in`]) is closed before anything else here. Once the link is up (IKEv2: the hook's report and the
//!    utun holding each virtual address; L2TP: the service connected and its
//!    `State:` entities; PPTP and SSTP: IPCP done, then the utun addressed), route the
//!    server around it and the selection into it (all but IKEv2, where
//!    kernel-libipsec routes what was negotiated), start the DNS forwarder
//!    for name rules or split DNS, publish DNS, permit the link in the guard
//!    and check the routes. IKEv2 carries only its selectors, so a
//!    tunnel-ruled address outside them is held, never routed.
//! 5. `CancelAndReconcile`: stop charon, the helper or the service and remove the
//!    service, then the endpoint routes, DNS entry and permit; the guard goes
//!    only when the state machine asks.
use super::{
    guard::{self, Guard, GuardError, Names, Policy, Scope},
    names::{self, MacHost},
    net, other_vpns,
    sign_in::Window,
};
use crate::{
    executor::Depth,
    names::{darwin::LISTEN, forwarder::Forwarder, state::DomainState},
    other_vpns::Yield,
    remote_access::Request,
    remote_access_macos::{self as plan, Leftovers},
    session_journal::{Journal, Record},
    sign_in::SignIn,
    web_sign_in_step::{self, Standing, Step, step},
};
use ipnet::IpNet;
use mastervpn_core::{
    connection::{
        Action, CounterSample, Effect, Event, ProfileRef, RetryPolicy, Verification,
        model::{FailureCode, ProtectionState, ResolverActivity, SessionDns, SessionRouting},
    },
    domain::Carriable,
    model::Protocol,
    openvpn::web_sign_in::SignInRequest,
    remote_access::RemoteProtocol,
};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::{sync::watch, task::JoinHandle};

mod charon;
mod l2tp;
mod openconnect;
mod pptp;
mod sstp;

/// How long a link may take to come up.
const NEGOTIATION: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(250);
/// How often the guard and other VPNs are checked during a web sign-in.
const HELD_CHECK: Duration = Duration::from_secs(1);

/// The protocols this Mac can run: IKEv2 only when the bundled charon and
/// its hook are installed, the OpenConnect protocols only with their helper; L2TP (System Configuration), PPTP and SSTP (built
/// in) always.
pub(super) fn availability() -> crate::Availability {
    use mastervpn_core::model::{UnavailableProtocol, UnavailableReason};
    let mut result = crate::Availability::default();
    if charon::available() {
        result.available.push(Protocol::IKEv2);
    } else {
        result.unavailable.push(UnavailableProtocol {
            protocol: Protocol::IKEv2,
            reason: if charon::installed() {
                UnavailableReason::EngineNotLoaded
            } else {
                UnavailableReason::NotInBuild
            },
        });
    }
    result.available.push(Protocol::L2TP);
    result.available.push(Protocol::PPTP);
    result.available.push(Protocol::SSTP);
    if plan::OPENCONNECT {
        let protocols = [
            Protocol::AnyConnect,
            Protocol::GlobalProtect,
            Protocol::Fortinet,
        ];
        match openconnect::unavailable() {
            None => result.available.extend(protocols),
            Some(reason) => {
                result
                    .unavailable
                    .extend(protocols.map(|protocol| UnavailableProtocol {
                        protocol,
                        reason: reason.clone(),
                    }))
            }
        }
    }
    result
}

/// Removes what a session left outside the guard: a recorded charon (only
/// if its PID still has the recorded start time), its session directory,
/// our L2TP services and every OpenConnect helper. For recovery and "restore networking".
pub(super) async fn remove_leftovers(directory: &Path) -> std::io::Result<()> {
    let leftovers = Leftovers::read(directory)?;
    if let Some(record) = leftovers.charon {
        charon::terminate(record).await?;
    }
    if let Some(dir) = &leftovers.run_directory {
        charon::remove_dir(dir)?;
    }
    // Services with our name go even without a record.
    l2tp::remove_services(leftovers.l2tp_service.as_slice())?;
    end_left_helpers().await?;
    Leftovers::default().write(directory)
}

/// Kills every process of the OpenConnect helper's user.
pub(super) async fn end_left_helpers() -> std::io::Result<()> {
    openconnect::end_left().await
}

fn policy(config: &Request, server: IpAddr) -> Result<Policy, FailureCode> {
    let transport = plan::transport(config.protocol(), server, config.profile.tls_port())?;
    Ok(Policy {
        scope: if config.routes.is_full_tunnel() {
            Scope::Full
        } else {
            Scope::Protected(
                config
                    .routes
                    .destinations()
                    .iter()
                    .chain(config.routes.blocked())
                    .copied()
                    .collect(),
            )
        },
        endpoints: transport.udp,
        tcp_endpoints: transport.tcp,
        esp: transport.esp,
        gre: transport.gre,
        local: config.local.clone(),
        // The tunnel always has DNS: without any, the session fails.
        block_dns: true,
        names: config.domains.as_ref().map(|_| Names {
            split: config.lookup.asks_direct(),
        }),
        others: other_vpns::guarded(&config.other_vpns),
        dns_only: Vec::new(),
    })
}

enum Engine {
    Ikev2(Box<charon::Charon>),
    L2tp(l2tp::L2tp),
    /// The client, and whether its utun is addressed yet.
    Pptp(pptp::Pptp, bool),
    Sstp(sstp::Sstp),
    OpenConnect(Box<openconnect::OpenConnect>),
}

/// Each tunnel address with the interface that holds it: one ppp link for
/// L2TP, one utun for PPTP, SSTP and OpenConnect; for IKEv2 the utun of each virtual address,
/// which kernel-pfroute may give a utun of its own.
type Links = Vec<(String, IpAddr)>;

/// The interface carrying one address family.
fn interface_for(links: &Links, ipv4: bool) -> Option<&str> {
    links
        .iter()
        .find(|(_, address)| address.is_ipv4() == ipv4)
        .map(|(interface, _)| interface.as_str())
}

/// The distinct interfaces of `links`.
fn interfaces(links: &Links) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (interface, _) in links {
        if !names.contains(interface) {
            names.push(interface.clone());
        }
    }
    names
}

/// A link that came up, before the controller has configured it.
struct Up {
    links: Links,
    dns: Vec<IpAddr>,
}

/// A configured link.
struct Link {
    // Field order is drop order: the forwarder relays through the link.
    forwarder: Option<Forwarder<MacHost>>,
    /// Ruled names looked up once the link is permitted.
    priming: Option<JoinHandle<()>>,
    links: Links,
    /// The selection narrowed to the families the link carries, less what
    /// other VPNs take.
    routes: Vec<IpNet>,
    /// What is published: the forwarder, else the tunnel's servers.
    dns: Vec<IpAddr>,
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(priming) = self.priming.take() {
            priming.abort();
        }
    }
}

pub struct MacRemote {
    directory: PathBuf,
    journal: Option<Journal>,
    guard: Option<Guard>,
    /// Hosts routed around the tunnel, so they can be removed again.
    endpoint_routes: Vec<IpAddr>,
    engine: Option<Engine>,
    link: Option<Link>,
    /// The session's name rules and lookups, kept across its attempts.
    domains: Option<Arc<DomainState>>,
    /// The window of a web sign-in, until the ordinary guard is back.
    window: Option<Window>,
    /// When this attempt's sign-in page came, and when it was last checked.
    held: Option<Instant>,
    held_check: Option<Instant>,
}

impl MacRemote {
    /// `journal` is absent only in tests that have no data directory.
    pub fn new(directory: PathBuf, journal: Option<Journal>) -> Self {
        Self {
            directory,
            journal,
            guard: None,
            endpoint_routes: Vec::new(),
            engine: None,
            link: None,
            domains: None,
            window: None,
            held: None,
            held_check: None,
        }
    }

    /// The server's address: the profile's, or one approved lookup made
    /// before any guard exists and kept for every retry.
    async fn resolve(
        &self,
        config: &Request,
        cancel: &watch::Receiver<bool>,
    ) -> Result<IpAddr, FailureCode> {
        if let Some(address) = config.server.get() {
            return Ok(*address);
        }
        if self.guard.is_some() {
            // Never resolve through, or weaken, a retained policy.
            return Err(FailureCode::CleanupIncomplete);
        }
        if !config.allow_bootstrap_dns {
            return Err(FailureCode::EndpointResolutionFailed);
        }
        let reaches_ipv6 = config.protocol().reaches_ipv6();
        let address = crate::bootstrap::resolve_host(
            &config.profile.server().host(),
            |answer| answer.is_ipv4() || reaches_ipv6,
            cancel,
        )
        .await?;
        Ok(*config.server.get_or_init(|| address))
    }

    async fn prepare(
        &mut self,
        session: uuid::Uuid,
        profile: &ProfileRef,
        config: &Request,
        cancel: &watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        if let Some(reason) = plan::unsupported(config) {
            crate::log_warn!("engine", "Refused: {reason}");
            return Err(FailureCode::UnsupportedConfiguration);
        }
        config
            .profile
            .validate_at(SystemTime::now())
            .map_err(|_| FailureCode::CertificateRejected)?;
        if config.protocol() == RemoteProtocol::Ikev2 && !charon::available() {
            crate::log_error!("engine", "The bundled strongSwan charon is not installed.");
            return Err(FailureCode::EngineFailed);
        }
        if config.protocol().is_openconnect() {
            openconnect::check()?;
        }
        if self.guard.is_none()
            && guard::retained()
                .await
                .map_err(|_| FailureCode::EngineFailed)?
        {
            // An earlier session's guard is still loaded: an explicit
            // Disconnect (or "restore networking") must release it first.
            return Err(FailureCode::CleanupIncomplete);
        }
        other_vpns::pin_found(&config.other_vpns).await?;
        let server = self.resolve(config, cancel).await?;
        plan::transport(config.protocol(), server, config.profile.tls_port())?;
        if let Some(journal) = &self.journal {
            let record = Record::for_protocol(session, profile, config.protocol().model())
                .map_err(|_| FailureCode::CleanupIncomplete)?;
            journal
                .write(&record)
                .map_err(|_| FailureCode::CleanupIncomplete)?;
        }
        Ok(Event::Prepared)
    }

    async fn arm(&mut self, config: &Request) -> Result<Event, FailureCode> {
        if self.guard.is_none() {
            let server = *config.server.get().ok_or(FailureCode::EngineFailed)?;
            let policy = policy(config, server)?;
            let guard = if config.protocol().is_openconnect() {
                Guard::arm_for_user(&policy, plan::openconnect::USER, &self.directory).await
            } else {
                Guard::arm(&policy, &self.directory).await
            };
            let guard = guard.map_err(|error| match error {
                GuardError::Retained => FailureCode::CleanupIncomplete,
                GuardError::Platform(error) => {
                    crate::log_error!("guard", "The pf guard could not be loaded: {error}");
                    FailureCode::ProtectionLost
                }
            })?;
            let guard = self.guard.insert(guard);
            // A fresh session: what the tunnel carries is known once it is up.
            self.domains = config.domains.clone().map(|rules| {
                let state = DomainState::with_lookup(
                    rules,
                    config.routes.clone(),
                    None,
                    config.lookup.clone(),
                );
                state.set_other_vpns(config.other_vpns.clone());
                state
            });
            if let Some(state) = &self.domains {
                guard.attach_domains(state.clone()).await.map_err(|error| {
                    crate::log_error!("guard", "The pf tables could not be filled: {error}");
                    FailureCode::ProtectionLost
                })?;
            }
            super::lockdown::session_armed().await.map_err(|error| {
                crate::log_error!(
                    "lockdown",
                    "The standing guard could not let the session's guard decide: {error}"
                );
                FailureCode::ProtectionLost
            })?;
        }
        Ok(Event::ProtectionArmed)
    }

    /// Routes the server through the current physical default route, so the
    /// tunnel's own packets never enter the tunnel. Recorded before it exists.
    async fn route_server(&mut self, server: IpAddr) -> Result<(), FailureCode> {
        if !net::needs_endpoint_route(server) || self.endpoint_routes.contains(&server) {
            return Ok(());
        }
        // An address of this Mac's own (a test peer on an lo0 alias) is
        // delivered locally; a route to the gateway would only break it.
        if net::route_to(server)
            .await
            .ok()
            .flatten()
            .is_some_and(|route| route.interface == "lo0")
        {
            return Ok(());
        }
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Routing the server failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        let via = net::physical_default(server.is_ipv6())
            .await
            .map_err(|_| FailureCode::PeerUnreachable)?
            .ok_or(FailureCode::PeerUnreachable)?;
        net::add_endpoint_route(&self.directory, server, &via)
            .await
            .map_err(failed)?;
        self.endpoint_routes.push(server);
        Ok(())
    }

    async fn start(&mut self, config: &Request) -> Result<Event, FailureCode> {
        let Some(guard) = self.guard.as_mut() else {
            return Err(FailureCode::ProtectionLost);
        };
        // A retained engine from a failed attempt is replaced, never reused,
        // and its link's number may go to another program.
        guard
            .revoke_tunnel()
            .await
            .map_err(|_| FailureCode::ProtectionLost)?;
        self.stop_engine()
            .await
            .map_err(|_| FailureCode::CleanupIncomplete)?;
        self.link = None;
        let server = *config.server.get().ok_or(FailureCode::EngineFailed)?;
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Starting the link failed: {error}");
            FailureCode::EngineFailed
        };
        let mut leftovers =
            Leftovers::read(&self.directory).map_err(|_| FailureCode::CleanupIncomplete)?;
        match config.protocol() {
            RemoteProtocol::Ikev2 => {
                self.route_server(server).await?;
                let mut charon =
                    charon::Charon::spawn(&self.directory, &mut leftovers, config.profile.mtu())
                        .await?;
                let loaded = charon.load(config, server).await;
                // Kept even when loading failed, so reconcile stops it.
                self.engine = Some(Engine::Ikev2(Box::new(charon)));
                loaded?;
            }
            RemoteProtocol::L2tp => {
                let IpAddr::V4(server) = server else {
                    return Err(FailureCode::UnsupportedConfiguration);
                };
                let psk = config
                    .profile
                    .l2tp_psk()
                    .ok_or(FailureCode::UnsupportedConfiguration)?;
                let directory = self.directory.clone();
                let mut service = l2tp::L2tp::create(server, config.profile.mtu(), |id| {
                    leftovers.l2tp_service = Some(id.to_owned());
                    leftovers.write(&directory)
                })
                .map_err(failed)?;
                let started = service.start(&config.username, &config.password, psk);
                self.engine = Some(Engine::L2tp(service));
                started.map_err(failed)?;
            }
            RemoteProtocol::Pptp => {
                let IpAddr::V4(server) = server else {
                    return Err(FailureCode::UnsupportedConfiguration);
                };
                self.route_server(IpAddr::V4(server)).await?;
                let client = pptp::Pptp::start(
                    server,
                    &config.username,
                    &config.password,
                    config.profile.mtu(),
                )
                .map_err(failed)?;
                self.engine = Some(Engine::Pptp(client, false));
            }
            RemoteProtocol::Sstp => {
                let IpAddr::V4(address) = server else {
                    return Err(FailureCode::UnsupportedConfiguration);
                };
                self.route_server(server).await?;
                self.engine = Some(Engine::Sstp(sstp::Sstp::start(config, address)?));
            }
            RemoteProtocol::AnyConnect
            | RemoteProtocol::GlobalProtect
            | RemoteProtocol::Fortinet => {
                // One that hangs would hold the port of a browser sign-in.
                openconnect::end_left().await.map_err(|error| {
                    crate::log_error!("engine", "An earlier helper still runs: {error}");
                    FailureCode::CleanupIncomplete
                })?;
                self.route_server(server).await?;
                let client = openconnect::OpenConnect::start(config, server).await?;
                self.engine = Some(Engine::OpenConnect(Box::new(client)));
            }
        }
        Ok(Event::TunnelStarted)
    }

    /// The link once it is up; `None` while negotiating.
    async fn poll(&mut self) -> Result<Option<Up>, FailureCode> {
        match self.engine.as_mut().ok_or(FailureCode::EngineFailed)? {
            Engine::Ikev2(charon) => {
                let Some(report) = charon.poll()? else {
                    return Ok(None);
                };
                // One virtual address per family.
                let addresses: Vec<IpAddr> = [true, false]
                    .into_iter()
                    .filter_map(|ipv4| {
                        report
                            .addresses
                            .iter()
                            .copied()
                            .find(|a| a.is_ipv4() == ipv4)
                    })
                    .collect();
                if addresses.is_empty() {
                    return Err(FailureCode::UnsupportedConfiguration);
                }
                let text = net::all_interfaces()
                    .await
                    .map_err(|_| FailureCode::EngineFailed)?;
                let mut links = Links::new();
                for address in addresses {
                    // kernel-pfroute may still be adding the virtual addresses.
                    let Some(interface) = plan::utun_holding(&text, address) else {
                        return Ok(None);
                    };
                    links.push((interface, address));
                }
                Ok(Some(Up {
                    links,
                    dns: report.dns,
                }))
            }
            Engine::L2tp(service) => Ok(service.poll()?.map(|up| Up {
                links: up
                    .addresses
                    .iter()
                    .map(|address| (up.interface.clone(), *address))
                    .collect(),
                dns: up.dns,
            })),
            Engine::Pptp(client, addressed) => {
                let Some(up) = client.poll()? else {
                    return Ok(None);
                };
                let address = up.link.address;
                if !*addressed {
                    let host = IpNet::from(IpAddr::V4(address));
                    net::configure_interface(&up.interface, &[host], up.link.mtu)
                        .await
                        .map_err(|error| {
                            crate::log_error!(
                                "engine",
                                "Addressing {} failed: {error}",
                                up.interface
                            );
                            FailureCode::EngineFailed
                        })?;
                    *addressed = true;
                }
                Ok(Some(Up {
                    links: vec![(up.interface, IpAddr::V4(address))],
                    dns: up.link.dns.into_iter().map(IpAddr::V4).collect(),
                }))
            }
            Engine::Sstp(client) => client.poll().await,
            Engine::OpenConnect(client) => client.poll().await,
        }
    }

    /// Routes, DNS and the guard's permit for a link that came up.
    async fn configure(&mut self, config: &Request, up: Up) -> Result<(), FailureCode> {
        let protocol = config.protocol();
        let carries_v4 = interface_for(&up.links, true).is_some();
        let carries_v6 = protocol.carries_ipv6() && interface_for(&up.links, false).is_some();
        // The request's replacements, else the profile's own, replace the
        // server's.
        let dns = plan::dns_servers(config.requested_dns(), &up.dns, carries_v4, carries_v6)
            .inspect_err(|_| {
                crate::log_error!(
                    "engine",
                    "The server assigned no DNS server the tunnel carries."
                )
            })?;
        let routes = config
            .routes
            .clone()
            .carried_by(carries_v4, carries_v6)
            .and_then(|routes| routes.with_resolvers(&dns))
            .map_err(|_| FailureCode::UnsupportedConfiguration)?;
        if protocol == RemoteProtocol::Ikev2 {
            // charon tunnels and routes only what it proposed: a resolver
            // outside that is unreachable.
            let proposed: Vec<IpNet> = plan::proposed(config)
                .iter()
                .filter_map(|selector| selector.parse().ok())
                .collect();
            if let Some(server) = dns
                .iter()
                .find(|server| !plan::covered(&proposed, **server))
            {
                crate::log_error!(
                    "engine",
                    "DNS server {server} is outside the selected destinations; the profile needs DNS servers of its own."
                );
                return Err(FailureCode::DnsMissing);
            }
        }
        if protocol == RemoteProtocol::L2tp {
            // macOS's own host route to the server goes with the link; ours
            // stays until reconciled. (The others routed it before connecting.)
            let server = *config.server.get().ok_or(FailureCode::EngineFailed)?;
            self.route_server(server).await?;
        }
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Setting up the link failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        let yielded = Yield::to(&config.other_vpns, &dns, self.domains.as_deref());
        let routes = yielded.destinations(&routes);
        let permitted = interfaces(&up.links);
        self.link = Some(Link {
            forwarder: None,
            priming: None,
            links: up.links.clone(),
            routes: routes.clone(),
            dns: dns.clone(),
        });
        // kernel-libipsec routes what was negotiated into each utun; the
        // check below confirms it. The others add no routes.
        if protocol != RemoteProtocol::Ikev2 {
            for destination in &routes {
                let interface = interface_for(&up.links, destination.addr().is_ipv4())
                    .ok_or(FailureCode::PolicyVerificationFailed)?;
                net::add_route(interface, *destination)
                    .await
                    .map_err(failed)?;
            }
        } else {
            // Inside a wider selector, so charon gave it no route of its own.
            for server in yielded.dns_only() {
                let interface = interface_for(&up.links, server.is_ipv4())
                    .ok_or(FailureCode::PolicyVerificationFailed)?;
                net::add_tunnel_host(interface, server, false)
                    .await
                    .map_err(failed)?;
            }
        }
        let mut published = dns.clone();
        if let Some(state) = &self.domains {
            let addresses: Vec<IpNet> = up
                .links
                .iter()
                .map(|(_, address)| IpNet::from(*address))
                .collect();
            // charon tunnels only what it proposed.
            let authorized = (protocol == RemoteProtocol::Ikev2).then(|| {
                plan::proposed(config)
                    .iter()
                    .filter_map(|selector| selector.parse().ok())
                    .collect()
            });
            state.set_carriable(Carriable::new(&addresses, authorized));
            if let Some(Engine::OpenConnect(client)) = &self.engine {
                state.set_vpn_names(client.domains()?);
            }
            let host = MacHost::new(
                interface_for(&up.links, true),
                interface_for(&up.links, false).filter(|_| carries_v6),
                &self.directory,
            )
            .map_err(failed)?;
            let forwarder = names::start_forwarder(state, &dns, host)
                .await
                .map_err(failed)?;
            published = vec![IpAddr::V4(LISTEN)];
            let link = self.link.as_mut().ok_or(FailureCode::EngineFailed)?;
            link.forwarder = Some(forwarder);
            link.dns = published.clone();
        }
        net::set_dns(&published, &[], &self.claims(), &permitted).map_err(failed)?;
        self.guard
            .as_mut()
            .ok_or(FailureCode::ProtectionLost)?
            .permit(guard::Tunnel::of_links(&up.links), yielded.dns_only())
            .await
            .map_err(|error| {
                crate::log_error!("guard", "The guard could not permit the link: {error}");
                FailureCode::ProtectionLost
            })?;
        if let (Some(state), Some(link)) = (&self.domains, self.link.as_mut()) {
            link.priming = Some(names::prime(state.clone()));
        }
        Ok(())
    }

    /// Brings the link up. However that ends, a web sign-in is over then and
    /// its window closed.
    async fn verify(
        &mut self,
        config: &Request,
        cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let result = self.connect(config, cancel).await;
        let held = self.held.take().map(|since| since.elapsed());
        self.held_check = None;
        let standing = Standing::of(config.sign_in.as_deref(), held);
        let result =
            result.map_err(
                |code| match step(standing, web_sign_in_step::Event::Ended(code)) {
                    Step::End(code) => code,
                    _ => code,
                },
            );
        self.close_sign_in(config).await?;
        result
    }

    async fn connect(
        &mut self,
        config: &Request,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Event, FailureCode> {
        let mut deadline = tokio::time::Instant::now() + NEGOTIATION;
        loop {
            self.review_sign_in(config).await?;
            if let Some(up) = self.poll().await? {
                self.configure(config, up).await?;
                break;
            }
            if config
                .sign_in
                .as_ref()
                .is_some_and(|sign_in| sign_in.waiting())
            {
                // The user has a time limit of their own.
                deadline = tokio::time::Instant::now() + NEGOTIATION;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(match &self.engine {
                    Some(Engine::OpenConnect(client)) => client.too_late(),
                    _ => FailureCode::PeerUnreachable,
                });
            }
            tokio::select! {
                _ = cancel.changed() => return Err(FailureCode::ControllerStopped),
                _ = tokio::time::sleep(POLL) => {}
            }
        }
        self.check_others(config).await?;
        self.check().await?;
        Ok(Event::Verified(Verification {
            tunnel_established: true,
            routes_verified: true,
            // The entry is published and the guard blocks every other
            // resolver; whether macOS prefers it is qualified separately.
            dns_verified: true,
            ipv6_verified: true,
            protection: ProtectionState::Enforcing,
            statistics: self.sample().await,
        }))
    }

    /// One look at whether the server wants the user at a web page, as for
    /// OpenVPN ([`super::openvpn`]). The page's sites are blocked again
    /// before anything of the tunnel is set up.
    async fn review_sign_in(&mut self, config: &Request) -> Result<(), FailureCode> {
        let Some(Engine::OpenConnect(client)) = &self.engine else {
            return Ok(());
        };
        if client.assigned()? {
            return self.follow(config, web_sign_in_step::Event::Released).await;
        }
        let request = match client.page() {
            None => return Ok(()),
            Some(Ok(page)) => SignInRequest::Page {
                page,
                timeout: None,
            },
            Some(Err(reason)) => {
                crate::log_warn!("engine", "The server's sign-in page was refused: {reason}.");
                SignInRequest::Refused(reason)
            }
        };
        self.held.get_or_insert_with(Instant::now);
        if self
            .held_check
            .is_none_or(|checked| checked.elapsed() >= HELD_CHECK)
        {
            self.check_held(config).await?;
            self.held_check = Some(Instant::now());
        }
        self.follow(config, web_sign_in_step::Event::Held(&request))
            .await?;
        self.follow(config, web_sign_in_step::Event::Asked).await
    }

    /// What ends a sign-in besides its server: a changed guard or DNS entry,
    /// and another VPN that would refuse Connect.
    async fn check_held(&mut self, config: &Request) -> Result<(), FailureCode> {
        if !self.guard_intact().await {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            return Err(FailureCode::ProtectionLost);
        }
        if self.window.as_ref().is_some_and(|open| !open.published()) {
            crate::log_error!("dns", "The sign-in's DNS entry differs from the window's.");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        other_vpns::check(&config.other_vpns, &[], self.guard.as_mut()).await
    }

    /// Carries out what [`step`] decides for `event`. A failure ends the
    /// attempt, and [`Self::verify`] then closes the window.
    async fn follow(
        &mut self,
        config: &Request,
        event: web_sign_in_step::Event<'_>,
    ) -> Result<(), FailureCode> {
        let sign_in = config.sign_in.as_deref();
        let held = self.held.map(|since| since.elapsed());
        let asked = matches!(event, web_sign_in_step::Event::Asked);
        let request = match sign_in {
            Some(sign_in) if asked => sign_in.requested(),
            _ => None,
        };
        if asked && request.is_none() {
            return Ok(());
        }
        let decided = step(Standing::of(sign_in, held), event);
        match (decided, sign_in, event, request) {
            (Step::Wait | Step::Proceed, ..) => Ok(()),
            (
                Step::Show,
                Some(sign_in),
                web_sign_in_step::Event::Held(SignInRequest::Page { page, timeout }),
                _,
            ) => sign_in
                .begin(page.clone(), *timeout)
                .ok_or(FailureCode::Transport),
            (Step::Open, Some(sign_in), _, Some(request)) => {
                let others = config.other_vpns.clone();
                let window = Window::new(request.sites, request.ends, others)?;
                let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
                self.window.insert(window).open(guard).await?;
                // Opening takes time, and no page is handed out late.
                if sign_in.expired() {
                    return Err(FailureCode::SignInTimedOut);
                }
                sign_in.opened(request.reply);
                Ok(())
            }
            (Step::Answer, Some(sign_in), _, Some(request)) => {
                sign_in.opened(request.reply);
                Ok(())
            }
            (Step::Close, ..) => self.close_sign_in(config).await,
            (Step::End(code), ..) => Err(code),
            // No other step comes without what it needs.
            _ => Err(FailureCode::PolicyVerificationFailed),
        }
    }

    /// Ends the sign-in and its window. The guard is the ordinary one,
    /// verified, before anything of the tunnel is set up.
    async fn close_sign_in(&mut self, config: &Request) -> Result<(), FailureCode> {
        if let Some(sign_in) = &config.sign_in {
            sign_in.end();
        }
        self.close_window().await.map_err(|_| {
            crate::log_error!("guard", "The sign-in window could not be closed.");
            FailureCode::PolicyVerificationFailed
        })
    }

    async fn close_window(&mut self) -> Result<(), FailureCode> {
        if let Some(window) = self.window.as_mut() {
            let guard = self.guard.as_mut().ok_or(FailureCode::ProtectionLost)?;
            window.close(guard).await?;
            self.window = None;
        }
        Ok(())
    }

    async fn guard_intact(&self) -> bool {
        match &self.guard {
            Some(guard) => guard.verify().await,
            None => guard::retained().await.unwrap_or(false),
        }
    }

    /// Guard, link, routes and DNS, as asked of the live session.
    async fn check(&self) -> Result<(), FailureCode> {
        if !self.guard_intact().await {
            crate::log_error!("guard", "The pf guard no longer matches what was loaded.");
            return Err(FailureCode::ProtectionLost);
        }
        let link = self.link.as_ref().ok_or(FailureCode::EngineFailed)?;
        if let Some(Engine::Ikev2(_)) = &self.engine {
            let text = net::all_interfaces()
                .await
                .map_err(|_| FailureCode::PolicyVerificationFailed)?;
            for (interface, address) in &link.links {
                if plan::utun_holding(&text, *address).as_ref() != Some(interface) {
                    crate::log_error!("engine", "{interface} lost its virtual address.");
                    return Err(FailureCode::Transport);
                }
            }
        }
        for ipv4 in [true, false] {
            let destinations: Vec<IpNet> = link
                .routes
                .iter()
                .filter(|destination| destination.addr().is_ipv4() == ipv4)
                .copied()
                .collect();
            if destinations.is_empty() {
                continue;
            }
            let interface =
                interface_for(&link.links, ipv4).ok_or(FailureCode::PolicyVerificationFailed)?;
            let routed = net::routes_on(interface, &destinations)
                .await
                .map_err(|_| FailureCode::PolicyVerificationFailed)?;
            if !routed {
                crate::log_error!("engine", "Traffic is not routed through {interface}.");
                return Err(FailureCode::PolicyVerificationFailed);
            }
        }
        if let Some(state) = &self.domains {
            names::check(state, link.forwarder.as_ref()).await?;
        }
        let published = net::dns_published(&link.dns, &self.claims())
            .map_err(|_| FailureCode::PolicyVerificationFailed)?;
        if !published {
            crate::log_error!("engine", "The published DNS differs from the session's.");
            return Err(FailureCode::PolicyVerificationFailed);
        }
        Ok(())
    }

    async fn check_others(&mut self, config: &Request) -> Result<(), FailureCode> {
        let link = self.link.as_ref().ok_or(FailureCode::EngineFailed)?;
        let links = interfaces(&link.links);
        other_vpns::check(&config.other_vpns, &links, self.guard.as_mut()).await
    }

    /// The domains other VPNs claim, sent to the forwarder.
    fn claims(&self) -> Vec<String> {
        self.domains
            .as_ref()
            .map(|state| state.other_vpn_domains())
            .unwrap_or_default()
    }

    async fn sample(&mut self) -> Option<CounterSample> {
        let (received_bytes, sent_bytes) = match self.engine.as_mut()? {
            Engine::Ikev2(charon) => charon.counters().await?,
            Engine::L2tp(service) => service.counters()?,
            Engine::Pptp(client, _) => client.counters()?,
            Engine::Sstp(client) => client.counters(),
            Engine::OpenConnect(client) => client.counters(),
        };
        Some(CounterSample {
            received_bytes,
            sent_bytes,
            handshake: None,
            latency: None,
            direct: None,
        })
    }

    /// The link is still the one configured: charon runs and reports no
    /// `down`, or the service is still connected on the same ppp link.
    fn alive(&mut self) -> Result<(), FailureCode> {
        let interface = self
            .link
            .as_ref()
            .and_then(|link| interface_for(&link.links, true))
            .map(str::to_owned);
        match self.engine.as_mut().ok_or(FailureCode::Transport)? {
            Engine::Ikev2(charon) => charon.poll().map(|_| ()),
            Engine::L2tp(service) => match service.poll()? {
                Some(up) if Some(&up.interface) == interface.as_ref() => Ok(()),
                _ => Err(FailureCode::Transport),
            },
            Engine::Pptp(client, _) => match client.poll()? {
                Some(up) if Some(&up.interface) == interface.as_ref() => Ok(()),
                _ => Err(FailureCode::Transport),
            },
            Engine::Sstp(client) => client.alive(),
            Engine::OpenConnect(client) => client.alive(),
        }
    }

    /// Points each endpoint route at the current physical default route
    /// again after a network change, as WireGuard does.
    async fn keep_endpoint_routes(&self) -> Result<(), FailureCode> {
        let failed = |error: std::io::Error| {
            crate::log_error!("engine", "Repairing the server route failed: {error}");
            FailureCode::PolicyVerificationFailed
        };
        for &endpoint in &self.endpoint_routes {
            let Some(physical) = net::physical_default(endpoint.is_ipv6())
                .await
                .map_err(failed)?
            else {
                continue;
            };
            if net::route_to(endpoint).await.map_err(failed)?.as_ref() != Some(&physical) {
                crate::log_info!(
                    "engine",
                    "The network changed; routing {endpoint} through {} again.",
                    physical.interface
                );
                net::add_endpoint_route(&self.directory, endpoint, &physical)
                    .await
                    .map_err(failed)?;
            }
        }
        Ok(())
    }

    async fn stop_engine(&mut self) -> std::io::Result<()> {
        match self.engine.take() {
            Some(Engine::Ikev2(mut charon)) => charon.stop().await,
            Some(Engine::L2tp(mut service)) => service.stop(),
            Some(Engine::Pptp(mut client, _)) => client.stop().await,
            Some(Engine::Sstp(mut client)) => client.stop().await,
            Some(Engine::OpenConnect(mut client)) => client.stop().await,
            None => Ok(()),
        }
    }

    /// Remove owned link resources; keep the guard unless told to release.
    async fn reconcile(&mut self, release_protection: bool) -> std::io::Result<ProtectionState> {
        // Before anything that can fail, and before the utun or ppp link closes.
        if let Some(guard) = self.guard.as_mut() {
            guard.revoke_tunnel().await?;
        }
        self.link = None;
        self.stop_engine().await?;
        if release_protection {
            // The whole anchor goes below, its tables with it.
            self.window = None;
        } else if self.close_window().await.is_err() {
            return Err(std::io::Error::other("the sign-in window is still open"));
        }
        // Includes what a killed controller recorded before this one started.
        remove_leftovers(&self.directory).await?;
        self.endpoint_routes.clear();
        net::delete_recorded_endpoint_routes(&self.directory).await?;
        net::remove_dns()?;
        names::remove_owned(&self.directory).await?;
        if release_protection {
            // A restarted controller has no guard object, only rules.
            super::lockdown::release_session(self.guard.take(), &self.directory).await?;
            self.domains = None;
            self.forget_session()?;
            return Ok(ProtectionState::Off);
        }
        if self.guard.is_some() || guard::retained().await.unwrap_or(true) {
            return Ok(ProtectionState::Blocking);
        }
        self.domains = None;
        self.forget_session()?;
        Ok(ProtectionState::Off)
    }

    fn forget_session(&self) -> std::io::Result<()> {
        match &self.journal {
            Some(journal) => journal.clear(),
            None => Ok(()),
        }
    }
}

impl crate::executor::Platform for MacRemote {
    type Configuration = Request;

    fn routing(config: &Request) -> Option<SessionRouting> {
        let mut routing = config.routes.summary();
        routing.other_vpns = config.other_vpns.summary();
        routing.dns = Some(SessionDns {
            tunnel: config
                .requested_dns()
                .iter()
                .map(|address| ResolverActivity {
                    address: address.to_string(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
        Some(routing)
    }

    fn retry_policy(config: &Request) -> RetryPolicy {
        config.retry_policy()
    }

    fn sign_in(config: &Request) -> Option<&SignIn> {
        config.sign_in.as_deref()
    }

    async fn execute(
        &mut self,
        effect: &Effect,
        config: Option<&Request>,
        cancel: watch::Receiver<bool>,
    ) -> Event {
        if let Action::CancelAndReconcile { release_protection } = effect.action {
            return match self.reconcile(release_protection).await {
                Ok(protection) => Event::Reconciled {
                    resources_removed: true,
                    protection,
                },
                Err(error) => {
                    crate::log_error!("engine", "Cleanup failed: {error}");
                    Event::Failed(FailureCode::CleanupIncomplete)
                }
            };
        }
        let Some(config) = config else {
            return Event::Failed(FailureCode::UnsupportedConfiguration);
        };
        let result = match &effect.action {
            Action::Prepare { profile } => {
                self.prepare(effect.attempt.session_id(), profile, config, &cancel)
                    .await
            }
            Action::ArmProtection => self.arm(config).await,
            Action::StartTunnel => self.start(config).await,
            Action::VerifyPolicy => self.verify(config, cancel).await,
            // The executor owns timers and response dispatch; there are no prompts.
            _ => Err(FailureCode::UnsupportedConfiguration),
        };
        if let (Err(_), Action::Prepare { .. }) = (&result, &effect.action)
            && self.guard.is_none()
            && !guard::retained().await.unwrap_or(true)
        {
            // Failed before anything was loaded: leave no trace of the session.
            let _ = self.forget_session();
        }
        result.unwrap_or_else(Event::Failed)
    }

    async fn inspect(
        &mut self,
        connected: bool,
        depth: Depth,
        config: Option<&Request>,
        _cancel: watch::Receiver<bool>,
    ) -> Result<Option<CounterSample>, FailureCode> {
        if (depth == Depth::Full || !connected) && !self.guard_intact().await {
            return Err(FailureCode::ProtectionLost);
        }
        if !connected {
            return Ok(None);
        }
        self.alive()?;
        if depth == Depth::Full {
            // First: a conflict explains whatever else it breaks, and the
            // server must not be routed through another VPN.
            self.check_others(config.ok_or(FailureCode::CleanupIncomplete)?)
                .await?;
            self.keep_endpoint_routes().await?;
            self.check().await?;
        }
        Ok(self.sample().await)
    }
}
