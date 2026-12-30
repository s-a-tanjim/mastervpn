use super::{
    Backend, EngineError, LinkIdentity,
    dns::current::CurrentResolver,
    domains::{self, DomainState, LinkDomains},
    firewall::{Firewall, GuardPolicy},
    routing::{AppRoutes, HelperRoute, Inventory, LinuxRoutes},
    stats::{DeviceStats, parse_stats},
};
use crate::{
    other_vpns::{OtherVpn, OtherVpns, Yield},
    sign_in::Sites,
};
use futures_util::{TryFutureExt, TryStreamExt};
use mastervpn_core::{
    app_rules::AppRules, domain::DomainExit, other_vpn::Detected, policy::RoutePlan,
};
use rtnetlink::{
    Handle, LinkUnspec, LinkWireguard,
    packet_route::{
        address::{AddressAttribute, AddressFlags, AddressMessage},
        link::{InfoKind, LinkAttribute, LinkInfo},
    },
};
use std::{
    fs,
    future::Future,
    net::IpAddr,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;
use zeroize::Zeroizing;

const DEADLINE: Duration = Duration::from_secs(5);

pub(super) struct LinuxBackend {
    pub(super) handle: Handle,
    connection: JoinHandle<()>,
    helper: Option<PathBuf>,
    pub(super) cancelled: watch::Receiver<bool>,
    pub(super) resolver: CurrentResolver,
    pub(super) domains: Option<Arc<DomainState>>,
    pub(super) others: Option<Arc<OtherVpns>>,
    apps: Option<AppRules>,
    /// The policy rule of a helper with its own user, while it is in place.
    helper_route: Option<HelperRoute>,
    /// Whether the tunnel has an IPv4 and an IPv6 address, for the apps.
    app_families: (bool, bool),
    /// Every other VPN's interface at the last look: none of their DNS
    /// servers are this computer's own.
    pub(super) other_links: Vec<u32>,
    forwarder: Option<crate::names::forwarder::Forwarder<super::names_host::Kernel>>,
    priming: Option<JoinHandle<()>>,
    latency: Option<crate::latency::Probe>,
    pub(super) sign_in: Option<super::sign_in::Window>,
}

impl Drop for LinuxBackend {
    fn drop(&mut self) {
        self.forwarder = None;
        if let Some(task) = self.priming.take() {
            task.abort();
        }
        self.connection.abort();
    }
}

impl LinuxBackend {
    pub(super) fn enable_configuration(&mut self) -> Result<(), EngineError> {
        self.helper = Some(trusted_helper()?);
        Ok(())
    }
    pub(super) fn set_cancellation(&mut self, cancelled: watch::Receiver<bool>) {
        self.cancelled = cancelled;
    }
    pub(super) fn new(cancelled: watch::Receiver<bool>) -> Result<Self, EngineError> {
        Self::connect(cancelled, Some(trusted_helper()?))
    }

    pub(super) fn for_recovery(cancelled: watch::Receiver<bool>) -> Result<Self, EngineError> {
        // Removing a journaled link must still work if wg was uninstalled.
        Self::connect(cancelled, None)
    }

    fn connect(
        cancelled: watch::Receiver<bool>,
        helper: Option<PathBuf>,
    ) -> Result<Self, EngineError> {
        // With strict checking a route dump lists configured routes alone, not
        // what the kernel noted about single destinations (see `configured`).
        let (mut connection, handle, _) =
            rtnetlink::new_connection_with_strict_check().map_err(|_| EngineError::Netlink)?;
        // Routing inspection must observe NLMSG_DONE and interrupted-dump flags.
        connection.set_forward_done(true);
        Ok(Self {
            handle,
            connection: tokio::spawn(connection),
            helper,
            cancelled,
            resolver: CurrentResolver::new(super::dns::Bus),
            domains: None,
            others: None,
            apps: None,
            helper_route: None,
            app_families: (false, false),
            other_links: Vec::new(),
            forwarder: None,
            priming: None,
            latency: None,
            sign_in: None,
        })
    }

    /// A firewall seeded with the live session's learned addresses. The
    /// caller holds the domain lock for the whole operation.
    pub(super) fn firewall(&self, learned: Option<&mastervpn_core::domain::Learned>) -> Firewall {
        let elements = match (learned, &self.domains) {
            (Some(learned), Some(state)) => Some(domains::guard_sets(learned, state)),
            _ => None,
        };
        Firewall::new(self.cancelled.clone()).with_elements(elements)
    }

    pub(super) async fn netlink<T>(
        &self,
        future: impl Future<Output = Result<T, rtnetlink::Error>>,
        cancellable: bool,
    ) -> Result<T, EngineError> {
        tokio::select! {
            result = tokio::time::timeout(DEADLINE, future) => result.map_err(|_| EngineError::Timeout)?.map_err(|_| EngineError::Netlink),
            _ = cancelled(self.cancelled.clone()), if cancellable => Err(EngineError::Cancelled),
        }
    }

    /// Split DNS: brings the guard's set and the forwarder's list of this
    /// computer's own DNS servers, and its search domains, up to date. The
    /// guard admits new servers before the forwarder uses them and drops old
    /// ones only after it stopped. A failed read keeps the current list.
    async fn refresh_direct_dns(
        &mut self,
        id: uuid::Uuid,
        policy: &GuardPolicy,
        tunnel: u32,
    ) -> Result<(), EngineError> {
        let Some(state) = self.domains.clone() else {
            return Ok(());
        };
        if !state.lookup().asks_direct() || !policy.domains().is_some_and(|domains| domains.split())
        {
            return Ok(());
        }
        let mut excluded = self.other_links.clone();
        excluded.push(tunnel);
        // An unreadable list keeps the last one.
        let ordinary = if state.lookup().split {
            match self.resolver.get().await {
                Ok(resolver) => resolver.ordinary(&excluded).await.ok(),
                Err(_) => None,
            }
        } else {
            None
        };
        let (servers, names) = match ordinary {
            Some((servers, names)) => (servers, Some(names)),
            None => (state.direct_servers(), None),
        };
        let resolvers: Vec<IpAddr> = state.lookup().routes.servers(DomainExit::Direct).collect();
        let added = self.routes().physical_links(&resolvers, &excluded).await?;
        let change = state.direct_change(&servers, &added);
        let elements = |values: Vec<IpAddr>| super::firewall::DomainElements {
            resolvers: values,
            ..Default::default()
        };
        let firewall = Firewall::new(self.cancelled.clone());
        if !change.add.is_empty() {
            firewall
                .add_elements(id, policy, &elements(change.add))
                .await?;
        }
        state.set_direct_servers(servers);
        state.set_added_direct(added);
        if !change.remove.is_empty() {
            firewall
                .remove_elements(id, policy, &elements(change.remove))
                .await?;
        }
        if let Some(names) = names {
            state.set_network_names(names);
        }
        Ok(())
    }

    fn routes(&self) -> LinuxRoutes {
        LinuxRoutes::new(self.handle.clone(), self.cancelled.clone()).with_helper(self.helper_route)
    }

    /// What the session's table leaves to other VPNs the user keeps
    /// reachable.
    fn yielded(&self) -> Yield {
        let networks: Vec<_> = self
            .others
            .iter()
            .filter_map(|others| others.pinned())
            .flatten()
            .flat_map(|vpn| vpn.handed_back().iter().copied())
            .collect();
        Yield {
            networks: ipnet::IpNet::aggregate(&networks),
            resolvers: self
                .domains
                .as_ref()
                .map(|state| {
                    let mut servers = state.tunnel_servers();
                    servers.extend(state.lookup().routes.servers(DomainExit::Tunnel));
                    servers
                })
                .unwrap_or_default(),
        }
    }

    fn app_routes(&self) -> Option<AppRoutes> {
        let apps = self.apps.as_ref()?;
        let (ipv4, ipv6) = self.app_families;
        Some(AppRoutes {
            mode: apps.mode,
            ipv4,
            ipv6,
            thrown: ipnet::IpNet::aggregate(&apps.local),
        })
    }

    /// Other VPN software among `inventory`'s routes and rules.
    async fn detect(&mut self, inventory: &Inventory) -> Result<Vec<Detected>, EngineError> {
        let links = self.routes().links().await?;
        let found = inventory.other_vpns(&links);
        self.other_links = found.iter().map(|vpn| vpn.index).collect();
        Ok(found)
    }

    /// Domains the tunnel link takes beyond the root while the forwarder runs
    /// (see [`DomainState::link_domains`]).
    async fn link_domains(&self) -> LinkDomains {
        match (&self.domains, &self.forwarder) {
            (Some(state), Some(_)) => state.link_domains().await,
            _ => LinkDomains::default(),
        }
    }

    async fn wg(
        &self,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        super::process::run_helper(
            self.helper
                .as_deref()
                .ok_or(EngineError::HelperUnavailable)?,
            args,
            input,
            self.cancelled.clone(),
            DEADLINE,
        )
        .await
    }
}

pub(super) async fn cancelled(mut receiver: watch::Receiver<bool>) {
    while !*receiver.borrow() {
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

fn trusted_helper() -> Result<PathBuf, EngineError> {
    trusted_program(&["/usr/bin/wg", "/usr/sbin/wg"])
}

pub(crate) fn trusted_program(candidates: &[&str]) -> Result<PathBuf, EngineError> {
    trusted_program_with(candidates, false)
}

/// Like `trusted_program`, but a set-user-ID root program is accepted too:
/// distributions install pppd that way. The service runs it as root already.
pub(super) fn trusted_setuid_program(candidates: &[&str]) -> Result<PathBuf, EngineError> {
    trusted_program_with(candidates, true)
}

fn trusted_program_with(candidates: &[&str], set_uid: bool) -> Result<PathBuf, EngineError> {
    let forbidden = if set_uid { 0o2022 } else { 0o6022 };
    for candidate in candidates {
        let Ok(path) = fs::canonicalize(candidate) else {
            continue;
        };
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|_| EngineError::HelperUnavailable)?;
        let metadata = file
            .metadata()
            .map_err(|_| EngineError::HelperUnavailable)?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & forbidden != 0
            || metadata.mode() & 0o111 == 0
        {
            return Err(EngineError::HelperUnavailable);
        }
        // Set-ID and file-capability executables can clear the parent-death
        // signal on exec. Root already has the lab's required privileges.
        // SAFETY: a live fd and constant name; null/zero queries attribute size.
        let capabilities = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                c"security.capability".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if capabilities >= 0
            || !matches!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENODATA | libc::ENOTSUP)
            )
        {
            return Err(EngineError::HelperUnavailable);
        }
        for parent in path.ancestors().skip(1) {
            let metadata =
                fs::symlink_metadata(parent).map_err(|_| EngineError::HelperUnavailable)?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(EngineError::HelperUnavailable);
            }
        }
        return Ok(path);
    }
    Err(EngineError::HelperUnavailable)
}

impl super::remote::LinkBackend for LinuxBackend {
    fn set_cancellation(&mut self, cancellation: watch::Receiver<bool>) {
        self.cancelled = cancellation;
    }

    async fn create_xfrm(&mut self, name: &str, if_id: u32, mtu: u16) -> Result<u32, EngineError> {
        // No underlying device: the SAs' marks and routes pick the path.
        let message = rtnetlink::LinkMessageBuilder::<rtnetlink::LinkXfrm>::new(name)
            .if_id(if_id)
            .mtu(mtu.into())
            .build();
        self.netlink(self.handle.link().add(message).execute(), true)
            .await?;
        let identity = self.find(name, None).await?.ok_or(EngineError::Netlink)?;
        if identity.name != name || identity.wireguard {
            return Err(EngineError::OwnershipChanged);
        }
        self.without_link_local(identity.index).await?;
        Ok(identity.index)
    }

    async fn create_device(&mut self, name: &str, mtu: u16) -> Result<OwnedFd, EngineError> {
        Ok(self.create_named_tun(name, mtu).await?.0)
    }

    async fn limit_mtu(&mut self, index: u32, mtu: u16) -> Result<(), EngineError> {
        let message = rtnetlink::LinkUnspec::new_with_index(index)
            .mtu(mtu.into())
            .build();
        self.netlink(self.handle.link().set(message).execute(), true)
            .await
    }

    async fn inspect_link(
        &mut self,
        name: &str,
        index: Option<u32>,
    ) -> Result<Option<(u32, Option<(u64, u64)>)>, EngineError> {
        match self.find(name, index).await? {
            None => Ok(None),
            Some(identity) if identity.name == name && !identity.wireguard => {
                Ok(Some((identity.index, identity.counters)))
            }
            Some(_) => Err(EngineError::OwnershipChanged),
        }
    }

    async fn route_helper(&mut self, route: HelperRoute) -> Result<(), EngineError> {
        // Known before it is added: a failed attempt may still leave it.
        self.helper_route = Some(route);
        self.routes().add_helper(route).await
    }

    async fn verify_helper_route(&mut self, route: HelperRoute) -> Result<(), EngineError> {
        self.routes().verify_helper(route).await
    }

    async fn open_sign_in(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        sites: Sites,
        ends: Duration,
    ) -> Result<(), EngineError> {
        LinuxBackend::open_sign_in(self, id, policy, sites, ends).await
    }

    async fn close_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError> {
        LinuxBackend::close_sign_in(self, id, policy).await
    }

    async fn end_left_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) {
        LinuxBackend::end_left_sign_in(self, id, policy).await
    }

    async fn flush_ipsec(&mut self, reqid: u32) -> Result<(), EngineError> {
        let ip = trusted_program(&["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"])?;
        let reqid_text = reqid.to_string();
        run_cleanup(&ip, &["xfrm", "state", "deleteall", "reqid", &reqid_text]).await?;
        // Policies outlive a charon that was killed rather than terminated:
        // IKEv2's tunnel-mode ones on our xfrm interface and L2TP's
        // transport-mode ones. Only those of our reqid go; another program's
        // policies, for the same server too, stay.
        let listing = run_cleanup(&ip, &["-o", "xfrm", "policy", "list"]).await?;
        let listing = std::str::from_utf8(&listing).map_err(|_| EngineError::CleanupIncomplete)?;
        for delete in owned_policies(listing, reqid) {
            let delete: Vec<&str> = delete.iter().map(String::as_str).collect();
            run_cleanup(&ip, &delete).await?;
        }
        Ok(())
    }
}

async fn run_cleanup(
    ip: &std::path::Path,
    args: &[&str],
) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    // Cancellation never suppresses cleanup.
    let (_never, uncancelled) = watch::channel(false);
    super::process::run_helper(ip, args, None, uncancelled, DEADLINE)
        .await
        .map_err(|_| EngineError::CleanupIncomplete)
}

/// `ip xfrm policy delete` arguments for each policy of `ip -o xfrm policy
/// list` output (a policy a line, `\` between its parts) whose template
/// carries `reqid`, with its `if_id` when it has one. A policy whose
/// selector cannot be repeated is skipped.
fn owned_policies(listing: &str, reqid: u32) -> Vec<Vec<String>> {
    const SELECTOR: &[&str] = &["src", "dst", "proto", "sport", "dport", "dev"];
    let reqid = reqid.to_string();
    let value = |tokens: &[&str], key: &str| {
        tokens
            .windows(2)
            .find(|pair| pair[0] == key)
            .map(|pair| pair[1].to_owned())
    };
    let mut deletes = Vec::new();
    for line in listing.lines() {
        let tokens: Vec<&str> = line
            .split(['\\', ' ', '\t'])
            .filter(|token| !token.is_empty())
            .collect();
        let (Some(dir), Some(tmpl)) = (
            tokens.iter().position(|&token| token == "dir"),
            tokens.iter().position(|&token| token == "tmpl"),
        ) else {
            continue;
        };
        if tmpl < dir {
            continue;
        }
        let (selector, info, templates) = (&tokens[..dir], &tokens[dir..tmpl], &tokens[tmpl..]);
        let keys: Vec<&str> = selector.iter().step_by(2).copied().collect();
        let owned = templates
            .windows(2)
            .any(|pair| pair[0] == "reqid" && pair[1] == reqid);
        let repeatable = selector.len() % 2 == 0
            && keys.iter().all(|key| SELECTOR.contains(key))
            && keys.contains(&"src")
            && keys.contains(&"dst")
            && selector
                .iter()
                .skip(1)
                .step_by(2)
                .all(|v| !v.starts_with('-'));
        let direction =
            value(info, "dir").filter(|dir| ["in", "out", "fwd"].contains(&dir.as_str()));
        let (true, true, Some(direction)) = (owned, repeatable, direction) else {
            continue;
        };
        let mut args: Vec<String> = ["xfrm", "policy", "delete", "dir", &direction]
            .map(str::to_owned)
            .to_vec();
        args.extend(selector.iter().map(|&token| token.to_owned()));
        if let Some(ptype) = value(info, "ptype").filter(|ptype| !ptype.starts_with('-')) {
            args.extend(["ptype".to_owned(), ptype]);
        }
        // IKEv2's policies belong to our xfrm interface: the delete must name it.
        if let Some(if_id) = value(templates, "if_id").filter(|id| {
            id.strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        }) {
            args.extend(["if_id".to_owned(), if_id]);
        }
        deletes.push(args);
    }
    deletes
}

fn suppress_prefix_route(message: &mut AddressMessage) {
    if let Some(AddressAttribute::Flags(flags)) = message
        .attributes
        .iter_mut()
        .find(|attribute| matches!(attribute, AddressAttribute::Flags(_)))
    {
        flags.insert(AddressFlags::Noprefixroute);
    } else {
        let flags = AddressFlags::from_bits_retain(u32::from(message.header.flags.bits()))
            | AddressFlags::Noprefixroute;
        message.attributes.push(AddressAttribute::Flags(flags));
    }
}

impl Backend for LinuxBackend {
    async fn verify_addresses(
        &mut self,
        index: u32,
        addresses: &[ipnet::IpNet],
        alone: bool,
    ) -> Result<(), EngineError> {
        self.routes()
            .verify_addresses(index, addresses, alone)
            .await
    }
    async fn verify_routes(
        &mut self,
        index: Option<u32>,
        table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        let (routes, yielded) = (self.routes(), self.yielded());
        let apps = self.app_routes();
        let apps = apps.as_ref();
        let inventory = match &self.domains {
            Some(state) => {
                state
                    .read_consistent(|learned| {
                        let (routes, yielded) = (&routes, &yielded);
                        async move {
                            let learned = domains::learned_routes(&learned);
                            routes
                                .verify(index, table, plan, Some(&learned), yielded, apps)
                                .await
                        }
                    })
                    .await
            }
            None => {
                routes
                    .verify(index, table, plan, None, &yielded, apps)
                    .await
            }
        }?;
        // What is new or different stays as the guard has it, and is reported.
        if let Some(others) = self.others.clone() {
            let found = self.detect(&inventory).await?;
            others.set_changed(crate::other_vpns::changed(
                others.pinned().unwrap_or_default(),
                &found,
            ));
        }
        Ok(())
    }
    async fn dns_available(&mut self) -> Result<(), EngineError> {
        let lan = self.routes().lan_links().await?;
        super::dns::Resolver::context(self.resolver.get().await?, 0, &lan).await?;
        Ok(())
    }
    async fn apply_dns(
        &mut self,
        index: u32,
        plan: &mastervpn_core::policy::DnsPlan,
    ) -> Result<(), EngineError> {
        let cancelled = self.cancelled.clone();
        let extra = self.link_domains().await;
        let lan = self.routes().lan_links().await?;
        self.resolver
            .apply(index, &lan, plan, &extra, &cancelled)
            .await
    }
    async fn verify_dns(
        &mut self,
        index: u32,
        plan: &mastervpn_core::policy::DnsPlan,
    ) -> Result<(), EngineError> {
        let cancelled = self.cancelled.clone();
        let extra = self.link_domains().await;
        let lan = self.routes().lan_links().await?;
        self.resolver
            .verify(index, &lan, plan, &extra, &cancelled)
            .await
    }
    fn dns_settled(&mut self) {
        self.resolver.settled();
    }
    async fn clear_dns(&mut self, index: u32, plan: &mastervpn_core::policy::DnsPlan) {
        self.resolver.clear(index, plan).await
    }
    async fn dns_removed(&mut self, index: u32) {
        self.resolver.removed(index).await
    }
    fn set_domains(&mut self, state: Option<Arc<DomainState>>) {
        self.domains = state;
    }
    fn set_other_vpns(&mut self, others: Arc<OtherVpns>) {
        self.others = Some(others);
        self.other_links.clear();
    }
    fn set_app_rules(&mut self, rules: Option<AppRules>) {
        self.apps = rules;
    }
    fn app_rules(&self) -> Option<AppRules> {
        self.apps.clone()
    }
    fn app_families(&mut self, addresses: &[ipnet::IpNet]) {
        let of = |ipv4| {
            addresses
                .iter()
                .any(|address| address.addr().is_ipv4() == ipv4)
        };
        self.app_families = (of(true), of(false));
    }
    async fn pin_other_vpns(&mut self) -> Result<Vec<OtherVpn>, EngineError> {
        let Some(others) = self.others.clone() else {
            return Ok(Vec::new());
        };
        if let Some(pinned) = others.pinned() {
            self.other_links = pinned.iter().map(|vpn| vpn.index).collect();
            return Ok(pinned.to_vec());
        }
        // An exit node, or a DNS server that answers every name, refuses the
        // connection. The exit node goes first: it may be what answers all
        // DNS.
        let inventory = self.routes().inventory().await?;
        inventory.exit_node()?;
        self.dns_available().await?;
        let found = self.detect(&inventory).await?;
        let names = if found.is_empty() {
            Vec::new()
        } else {
            self.resolver.get().await?.links().await?
        };
        let pinned = crate::other_vpns::pin(others.allowed(), found, &names)?;
        others.pin(pinned.clone());
        others.log_pinned();
        Ok(pinned)
    }
    async fn resolver_user(&mut self) -> Result<Option<u32>, EngineError> {
        let user = self.resolver.user().await?;
        if user == 0 {
            crate::log_warn!(
                "dns",
                "systemd-resolved runs as root, so the guard cannot tell its lookups apart."
            );
            return Err(EngineError::DnsUnavailable);
        }
        Ok(Some(user))
    }
    async fn start_forwarder(
        &mut self,
        id: uuid::Uuid,
        policy: &GuardPolicy,
        index: u32,
    ) -> Result<(), EngineError> {
        self.stop_forwarder().await;
        let (Some(state), Some(listen), Some(dns)) = (
            self.domains.clone(),
            policy.domains().map(|domains| domains.listen()),
            policy.dns(),
        ) else {
            return Ok(());
        };
        self.refresh_direct_dns(id, policy, index).await?;
        self.forwarder = Some(
            crate::names::forwarder::Forwarder::start(crate::names::forwarder::Context {
                state: state.clone(),
                upstream: dns.servers().to_vec(),
                listen,
                index,
                host: super::names_host::Kernel {
                    index,
                    table: super::routing::table_id(id).get(),
                    guard: id,
                    policy: policy.clone(),
                    handle: self.handle.clone(),
                },
            })
            .await
            .map_err(|error| match error {
                crate::names::forwarder::StartError::InvalidConfiguration => {
                    EngineError::InvalidConfiguration
                }
                crate::names::forwarder::StartError::Unavailable => EngineError::DnsUnavailable,
            })?,
        );
        Ok(())
    }
    async fn stop_forwarder(&mut self) {
        if let Some(task) = self.priming.take() {
            task.abort();
        }
        if let Some(forwarder) = self.forwarder.take() {
            forwarder.stop().await;
        }
    }
    fn start_latency(&mut self, policy: &GuardPolicy, index: u32) {
        self.latency = policy
            .dns()
            .and_then(|dns| crate::latency::Probe::start(index, dns.servers()));
    }
    fn stop_latency(&mut self) {
        self.latency = None;
    }
    fn latency(&self) -> Option<mastervpn_core::connection::LatencySample> {
        self.latency.as_ref().and_then(|probe| probe.latest())
    }
    fn tunnel_addresses(&mut self, addresses: &[ipnet::IpNet]) {
        self.app_families(addresses);
        if let Some(state) = &self.domains {
            state.set_carriable(mastervpn_core::domain::Carriable::new(addresses, None));
        }
    }
    fn vpn_names(&mut self, names: &[String]) {
        if let Some(state) = &self.domains {
            state.set_vpn_names(names.to_vec());
        }
    }
    fn prime_domains(&mut self) {
        if let (Some(state), Some(_)) = (&self.domains, &self.forwarder) {
            self.priming = Some(super::names_host::prime(state.clone()));
        }
    }
    async fn guard_available(&mut self, id: uuid::Uuid) -> Result<(), EngineError> {
        let firewall = Firewall::new(self.cancelled.clone());
        firewall.available(id).await?;
        firewall.supported(id).await
    }
    async fn arm_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
    ) -> Result<(), EngineError> {
        let state = self.domains.clone();
        let learned = match &state {
            Some(state) => Some(state.lock().await),
            None => None,
        };
        if let Some(apps) = policy.app_rules() {
            super::app_rules::start(apps)?;
        }
        self.firewall(learned.as_deref()).arm(id, policy).await?;
        // Only now may lockdown's standing guard let this session's traffic on.
        super::lockdown::session_armed(id).await
    }
    async fn permit_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
        index: u32,
    ) -> Result<(), EngineError> {
        let state = self.domains.clone();
        let learned = match &state {
            Some(state) => Some(state.lock().await),
            None => None,
        };
        self.firewall(learned.as_deref())
            .permit(id, policy, index)
            .await
    }
    async fn verify_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError> {
        // Every full check also follows the apps' slice, and changes to this
        // computer's networks.
        if let Some(apps) = policy.app_rules() {
            super::app_rules::hold(apps)?;
        }
        if let Some(index) = index
            && let Some(forwarder) = &self.forwarder
        {
            if !forwarder.is_running() {
                crate::log_error!("dns", "The DNS forwarder is not running.");
                return Err(EngineError::DnsUnavailable);
            }
            self.refresh_direct_dns(id, policy, index).await?;
        }
        let passes = self.sign_in.as_ref().map(super::sign_in::Window::passes);
        let verify = |firewall: Firewall| async move {
            match passes {
                Some(passes) => firewall.verify_sign_in(id, policy, passes).await,
                None => firewall.verify(id, policy, index).await,
            }
        };
        match self.domains.clone() {
            Some(state) => {
                state
                    .read_consistent(|learned| verify(self.firewall(Some(&learned))))
                    .await
            }
            None => verify(self.firewall(None)).await,
        }
    }
    async fn block_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError> {
        // Its passes go with its table, which cannot match `policy`.
        self.sign_in = None;
        let state = self.domains.clone();
        let learned = match &state {
            Some(state) => Some(state.lock().await),
            None => None,
        };
        self.firewall(learned.as_deref())
            .block(id, policy, index)
            .await
    }
    async fn release_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
    ) -> Result<(), EngineError> {
        self.sign_in = None;
        // Lockdown's standing guard blocks again before this guard goes.
        super::lockdown::session_releasing(id).await?;
        super::firewall::Firewall::new(self.cancelled.clone())
            .release(id)
            .await?;
        // Last: while a guard stays, so do the marks it goes by.
        if let Some(apps) = policy.app_rules() {
            super::app_rules::stop(apps);
        }
        Ok(())
    }
    async fn direct_counters(
        &mut self,
        id: uuid::Uuid,
    ) -> Option<mastervpn_core::connection::DirectSample> {
        let (received_bytes, sent_bytes) = super::firewall::Firewall::new(self.cancelled.clone())
            .direct_counters(id)
            .await
            .ok()
            .flatten()?;
        Some(mastervpn_core::connection::DirectSample {
            received_bytes,
            sent_bytes,
        })
    }
    async fn find(
        &mut self,
        name: &str,
        index: Option<u32>,
    ) -> Result<Option<LinkIdentity>, EngineError> {
        let request = self.handle.link().get();
        let mut responses = match index {
            Some(index) => request.match_index(index),
            None => request.match_name(name.to_owned()),
        }
        .execute();
        let message = match tokio::time::timeout(DEADLINE, responses.try_next())
            .await
            .map_err(|_| EngineError::Timeout)?
        {
            Ok(Some(message)) => Some(message),
            Ok(None) => return Err(EngineError::Netlink),
            Err(rtnetlink::Error::NetlinkError(error)) if error.raw_code() == -libc::ENODEV => None,
            Err(_) => return Err(EngineError::Netlink),
        };
        Ok(message.map(|message| {
            let mut identity = LinkIdentity {
                index: message.header.index,
                name: String::new(),
                alias: String::new(),
                wireguard: false,
                counters: None,
                up: message
                    .header
                    .flags
                    .contains(rtnetlink::packet_route::link::LinkFlags::Up),
            };
            for attribute in message.attributes {
                match attribute {
                    LinkAttribute::IfName(name) => identity.name = name,
                    LinkAttribute::IfAlias(alias) => identity.alias = alias,
                    LinkAttribute::Stats64(stats) => {
                        identity.counters = Some((stats.rx_bytes, stats.tx_bytes))
                    }
                    LinkAttribute::LinkInfo(info) => {
                        identity.wireguard = info
                            .iter()
                            .any(|value| matches!(value, LinkInfo::Kind(InfoKind::Wireguard)))
                    }
                    _ => {}
                }
            }
            identity
        }))
    }

    async fn create(&mut self, name: &str, alias: &str, mtu: u16) -> Result<(), EngineError> {
        // `EngineError` does not carry the kernel's own error.
        let not_created = |error: &rtnetlink::Error| {
            crate::log_error!("engine", "Creating the tunnel interface failed: {error}");
        };
        self.netlink(
            self.handle
                .link()
                .add(
                    LinkWireguard::new(name)
                        .alias(alias)
                        .mtu(mtu.into())
                        .build(),
                )
                .execute()
                .inspect_err(not_created),
            true,
        )
        .await?;
        // Some kernels (for example Ubuntu 24.04's 6.8) ignore IFLA_IFALIAS in an
        // RTM_NEWLINK create, which would leave the device without its ownership
        // mark. The exclusive create above makes this link ours, so set the alias
        // on it by index; if that fails, remove it rather than leave it unowned.
        let identity = self.find(name, None).await?.ok_or(EngineError::Netlink)?;
        if !identity.wireguard || identity.name != name {
            return Err(EngineError::OwnershipChanged);
        }
        if identity.alias == alias {
            return Ok(());
        }
        let labelled = self
            .netlink(
                self.handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(identity.index)
                            .alias(alias)
                            .build(),
                    )
                    .execute()
                    .inspect_err(not_created),
                false,
            )
            .await;
        if let Err(error) = labelled {
            let _ = self.delete(identity.index).await;
            return Err(error);
        }
        Ok(())
    }

    async fn configure(
        &mut self,
        name: &str,
        payload: Zeroizing<String>,
    ) -> Result<(), EngineError> {
        self.wg(&["setconf", name, "/dev/stdin"], Some(payload.as_bytes()))
            .await?;
        Ok(())
    }

    async fn address(
        &mut self,
        index: u32,
        address: IpAddr,
        prefix: u8,
    ) -> Result<(), EngineError> {
        let mut request = self.handle.address().add(index, address, prefix);
        // Address prefixes must not silently broaden a destination-split policy
        // through automatic connected routes in the shared main table.
        suppress_prefix_route(request.message_mut());
        self.netlink(request.execute(), true).await
    }

    async fn activate(&mut self, index: u32) -> Result<(), EngineError> {
        self.netlink(
            self.handle
                .link()
                .set(LinkUnspec::new_with_index(index).up().build())
                .execute()
                .inspect_err(|error| {
                    crate::log_error!("engine", "Bringing the tunnel interface up failed: {error}");
                }),
            true,
        )
        .await
    }

    async fn delete(&mut self, index: u32) -> Result<(), EngineError> {
        // Cancellation never suppresses cleanup of an owned interface.
        self.netlink(self.handle.link().del(index).execute(), false)
            .await
    }

    async fn stats(&mut self, name: &str, peers: &[String]) -> Result<DeviceStats, EngineError> {
        // Never use `wg show dump`: it includes private and preshared keys.
        let handshakes = self.wg(&["show", name, "latest-handshakes"], None).await?;
        let transfer = self.wg(&["show", name, "transfer"], None).await?;
        parse_stats(&handshakes, &transfer, peers)
    }

    async fn routes_available(&mut self, table: u32, plan: &RoutePlan) -> Result<(), EngineError> {
        self.routes()
            .available(table, plan, self.apps.is_some())
            .await
    }

    async fn apply_routes(
        &mut self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        let (routes, yielded) = (self.routes(), self.yielded());
        let apps = self.app_routes();
        let apps = apps.as_ref();
        match &self.domains {
            // Re-adds learned host routes on a guarded retry's new link.
            Some(state) => {
                let learned = state.lock().await;
                let learned = domains::learned_routes(&learned);
                routes
                    .apply(index, table, plan, Some(&learned), &yielded, apps)
                    .await
            }
            None => routes.apply(index, table, plan, None, &yielded, apps).await,
        }
    }

    async fn remove_rules(&mut self, table: u32) -> Result<(), EngineError> {
        self.routes().remove_rules(table).await?;
        self.helper_route = None;
        Ok(())
    }

    async fn verify_routes_removed(&mut self, table: u32) -> Result<(), EngineError> {
        self.routes().verify_removed(table).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_prefix_routes_without_losing_existing_address_flags() {
        let mut message = AddressMessage::default();
        message.header.flags = rtnetlink::packet_route::address::AddressHeaderFlags::Permanent;
        suppress_prefix_route(&mut message);
        suppress_prefix_route(&mut message);
        assert_eq!(
            message.attributes,
            [AddressAttribute::Flags(
                AddressFlags::Permanent | AddressFlags::Noprefixroute
            )]
        );
    }

    #[test]
    fn only_l2tp_policies_of_our_reqid_are_deleted() {
        // `ip -o xfrm policy list dst 203.0.113.10/32 proto udp dport 1701`
        // and its `src` counterpart, joined: ours (reqid 4242) out and in,
        // another program's (reqid 7) for the same server.
        let listing = concat!(
            "src 192.0.2.5/32 dst 203.0.113.10/32 proto udp sport 1701 dport 1701 \\",
            "\tdir out priority 367231 ptype main \\",
            "\ttmpl src 0.0.0.0 dst 0.0.0.0\\",
            "\t\tproto esp reqid 4242 mode transport\n",
            "src 203.0.113.10/32 dst 192.0.2.5/32 proto udp sport 1701 dport 1701 \\",
            "\tdir in priority 367231 ptype main \\",
            "\ttmpl src 0.0.0.0 dst 0.0.0.0\\",
            "\t\tproto esp reqid 4242 mode transport\n",
            "src 198.51.100.4/32 dst 203.0.113.10/32 proto udp sport 1701 dport 1701 \\",
            "\tdir out priority 367231 ptype main \\",
            "\ttmpl src 0.0.0.0 dst 0.0.0.0\\",
            "\t\tproto esp reqid 7 mode transport\n",
        );
        let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            owned_policies(listing, 4242),
            [
                words(
                    "xfrm policy delete dir out src 192.0.2.5/32 dst 203.0.113.10/32 \
                     proto udp sport 1701 dport 1701 ptype main"
                ),
                words(
                    "xfrm policy delete dir in src 203.0.113.10/32 dst 192.0.2.5/32 \
                     proto udp sport 1701 dport 1701 ptype main"
                ),
            ]
        );
        assert_eq!(owned_policies(listing, 7).len(), 1);
        // IKEv2's tunnel-mode policies carry the xfrm interface's id (iproute2
        // 6.1 output): the delete names it, and an odd id is not repeated.
        let ikev2 = concat!(
            "src 10.201.0.1/32 dst 0.0.0.0/0 \\\tdir out priority 383615 \\\ttmpl src 192.0.2.5 dst 203.0.113.10\t\tproto esp spi 0xc7b4feb0 reqid 99 mode tunnel\tif_id 0x6d1cdbde\n",
            "src 0.0.0.0/0 dst 10.201.0.1/32 \\\tdir fwd priority 383615 \\\ttmpl src 203.0.113.10 dst 192.0.2.5\t\tproto esp reqid 99 mode tunnel\tif_id 0x6d1cdbde\n",
            "src 0.0.0.0/0 dst 10.201.0.2/32 \\\tdir in priority 383615 \\\ttmpl src 203.0.113.10 dst 192.0.2.5\t\tproto esp reqid 98 mode tunnel\tif_id 0x6d1cdbde\n",
        );
        assert_eq!(
            owned_policies(ikev2, 99),
            [
                words(
                    "xfrm policy delete dir out src 10.201.0.1/32 dst 0.0.0.0/0 if_id 0x6d1cdbde"
                ),
                words(
                    "xfrm policy delete dir fwd src 0.0.0.0/0 dst 10.201.0.1/32 if_id 0x6d1cdbde"
                ),
            ]
        );
        assert!(
            owned_policies(&ikev2.replace("0x6d1cdbde", "bad;id"), 99)
                .iter()
                .all(|args| !args.iter().any(|arg| arg == "if_id"))
        );
        // A reqid is matched whole, never as a prefix.
        assert!(owned_policies(listing, 42).is_empty());
        assert!(owned_policies("", 4242).is_empty());
        // Without a template or a repeatable selector nothing is deleted.
        for odd in [
            "src 192.0.2.5/32 dst 203.0.113.10/32 \\\tdir out priority 1 ptype main \\",
            "src 192.0.2.5/32 dst 203.0.113.10/32 mark 0x1/0xffffffff \\\tdir out \\\ttmpl reqid 4242",
            "src 192.0.2.5/32 proto udp \\\tdir out \\\ttmpl reqid 4242",
            "src -x dst 203.0.113.10/32 \\\tdir out \\\ttmpl reqid 4242",
            "src 192.0.2.5/32 dst 203.0.113.10/32 \\\tdir sideways \\\ttmpl reqid 4242",
        ] {
            assert!(owned_policies(odd, 4242).is_empty(), "{odd}");
        }
    }

    #[tokio::test]
    async fn cancellation_notification_handles_already_cancelled_and_closed_senders() {
        let (sender, receiver) = watch::channel(false);
        sender.send(true).unwrap();
        tokio::time::timeout(Duration::from_millis(100), cancelled(receiver))
            .await
            .unwrap();
        let (sender, receiver) = watch::channel(false);
        drop(sender);
        tokio::time::timeout(Duration::from_millis(100), cancelled(receiver))
            .await
            .unwrap();
    }
}
