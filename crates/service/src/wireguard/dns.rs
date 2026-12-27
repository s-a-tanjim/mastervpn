//! Per-link resolved settings only; ordinary-link and global settings are read-only.
pub(crate) mod changes;
pub(super) mod current;
use super::{EngineError, domains::LinkDomains};
use mastervpn_core::{
    other_vpn::{self, Conflict, named_program},
    policy::DnsPlan,
};
use std::{
    fs,
    future::Future,
    io::ErrorKind,
    net::IpAddr,
    num::NonZeroUsize,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::Duration,
};
use tokio::sync::watch;
use zbus::{
    Connection, DBusError, OwnedObjectPath, Proxy, names::ErrorName, proxy::CacheProperties,
};

const BUS: &str = "/run/dbus/system_bus_socket";
/// Messages a connection holds until they are read.
const MAX_QUEUED: NonZeroUsize = NonZeroUsize::new(16).unwrap();
const SERVICE: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";
const DEADLINE: Duration = Duration::from_secs(5);
type HostnameReply = (Vec<(i32, i32, Vec<u8>)>, String, u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LinkDns {
    servers: Vec<IpAddr>,
    domains: Vec<(String, bool)>,
    default_route: bool,
    llmnr: String,
    mdns: String,
    tls: String,
}

impl LinkDns {
    fn pristine(&self) -> bool {
        self.servers.is_empty() && self.domains.is_empty()
    }
    fn belongs_to(&self, plan: &DnsPlan) -> bool {
        (self.servers.is_empty() || self.servers == plan.servers()) && self.owned_domains()
    }
    /// The root, route-only, and any others, as `link_domains` sets.
    fn owned_domains(&self) -> bool {
        self.domains.is_empty()
            || self
                .domains
                .iter()
                .any(|(name, route_only)| name == "." && *route_only)
    }
    fn settings_match(&self, plan: &DnsPlan) -> bool {
        self.servers == plan.servers()
            && self.default_route
            && self.llmnr == "no"
            && self.mdns == "no"
            && self.tls == "no"
    }
    fn matches(&self, plan: &DnsPlan, domains: &[(String, bool)]) -> bool {
        let sorted = |domains: &[(String, bool)]| {
            let mut domains = domains.to_vec();
            domains.sort_unstable();
            domains
        };
        self.settings_match(plan) && sorted(&self.domains) == sorted(domains)
    }
}

/// What systemd-resolved takes for one link (`LINK_SEARCH_DOMAINS_MAX`).
const MAX_LINK_DOMAINS: usize = 256;

/// The tunnel link's domains, each with whether it is route-only: every name,
/// those of `extra`, and those the local networks' links claim. resolved sends
/// a name to every link whose longest matching domain ties, so those names also
/// reach the tunnel's server or the forwarder instead of only the network's
/// server, which the guard refuses. It completes a single word with search
/// domains alone, link by link: a local network's stays one here only when that
/// network answers its names, or it would decide what single words mean to the
/// VPN's resolver.
fn link_domains(extra: &LinkDomains, lan: &[(String, bool)]) -> Vec<(String, bool)> {
    let mut domains = vec![(".".to_owned(), true)];
    let names = extra.names.iter().map(|name| (name, true));
    let lan = lan
        .iter()
        .map(|(name, route_only)| (name, *route_only || !extra.completing.contains(name)));
    for (name, route_only) in names.chain(lan) {
        // resolved keeps one of two names that differ in case.
        match domains
            .iter_mut()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            Some((known, known_route_only)) => *known_route_only &= route_only || known == ".",
            None => domains.push((name.clone(), route_only)),
        }
    }
    domains.truncate(MAX_LINK_DOMAINS);
    domains
}

#[derive(Clone, Debug)]
pub(super) enum Change {
    Servers(Vec<IpAddr>),
    /// Each with whether it is route-only.
    Domains(Vec<(String, bool)>),
    DefaultRoute(bool),
    Llmnr,
    Mdns,
    Revert,
}

pub(super) trait Resolver {
    /// Checks everything but the tunnel's own link, `index` (see
    /// [`check_context`]), and returns the domains the `lan` links claim, each
    /// with whether it is route-only.
    async fn context(&self, index: u32, lan: &[u32]) -> Result<Vec<(String, bool)>, EngineError>;
    async fn read(&self, index: u32) -> Result<Option<LinkDns>, EngineError>;
    async fn change(&self, index: u32, change: Change) -> Result<(), EngineError>;
}

/// Waits until the resolver knows a new link, which must have no settings yet.
async fn pristine(
    resolver: &impl Resolver,
    index: u32,
    cancellation: &watch::Receiver<bool>,
) -> Result<(), EngineError> {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    let state = loop {
        if *cancellation.borrow() {
            return Err(EngineError::Cancelled);
        }
        if let Some(state) = resolver.read(index).await? {
            break state;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(EngineError::DnsUnavailable);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    if !state.pristine() || state.tls != "no" {
        return Err(EngineError::DnsConflict);
    }
    Ok(())
}

/// `lan`: the links to local networks. Their domains go on the tunnel's link
/// after those of `extra`.
async fn apply(
    resolver: &impl Resolver,
    index: u32,
    lan: &[u32],
    plan: &DnsPlan,
    extra: &LinkDomains,
    cancellation: &watch::Receiver<bool>,
) -> Result<(), EngineError> {
    let domains = link_domains(extra, &resolver.context(index, lan).await?);
    pristine(resolver, index, cancellation).await?;
    for change in [
        Change::Llmnr,
        Change::Mdns,
        Change::Servers(plan.servers().to_vec()),
        Change::DefaultRoute(true),
        Change::Domains(domains),
    ] {
        // A cancellation never abandons a sent mutation while its reply is pending.
        if *cancellation.borrow() {
            return Err(EngineError::Cancelled);
        }
        resolver.change(index, change).await?;
    }
    verify(resolver, index, lan, plan, extra).await
}

/// Sends lookups under `names`, and no others, to `server` through a link made
/// for that; the settings go with the link.
async fn apply_names(
    resolver: &impl Resolver,
    index: u32,
    server: IpAddr,
    mut names: Vec<String>,
    cancellation: &watch::Receiver<bool>,
) -> Result<(), EngineError> {
    names.truncate(MAX_LINK_DOMAINS);
    pristine(resolver, index, cancellation).await?;
    for change in [
        Change::Llmnr,
        Change::Mdns,
        Change::DefaultRoute(false),
        Change::Domains(names.into_iter().map(|name| (name, true)).collect()),
        Change::Servers(vec![server]),
    ] {
        resolver.change(index, change).await?;
    }
    Ok(())
}

/// Checks the link. When only its routing domains differ, because this
/// computer's search domains changed, they are set again and checked once more.
async fn verify(
    resolver: &impl Resolver,
    index: u32,
    lan: &[u32],
    plan: &DnsPlan,
    extra: &LinkDomains,
) -> Result<(), EngineError> {
    let domains = link_domains(extra, &resolver.context(index, lan).await?);
    let Some(state) = resolver.read(index).await? else {
        return Err(EngineError::DnsVerification);
    };
    if state.matches(plan, &domains) {
        return Ok(());
    }
    if !state.settings_match(plan) || !state.owned_domains() || state.domains.is_empty() {
        return Err(EngineError::DnsVerification);
    }
    // resolved counts the old domains against its limit until the new ones are
    // all in, so they go first.
    for change in [link_domains(&LinkDomains::default(), &[]), domains.clone()] {
        resolver.change(index, Change::Domains(change)).await?;
    }
    if resolver
        .read(index)
        .await?
        .is_some_and(|state| state.matches(plan, &domains))
    {
        Ok(())
    } else {
        Err(EngineError::DnsVerification)
    }
}

/// After a restart of the resolver: what it still has of the link's settings
/// is kept if it is all there, else set anew.
async fn restore(
    resolver: &impl Resolver,
    index: u32,
    lan: &[u32],
    plan: &DnsPlan,
    extra: &LinkDomains,
    cancellation: &watch::Receiver<bool>,
) -> Result<(), EngineError> {
    match verify(resolver, index, lan, plan, extra).await {
        Err(EngineError::DnsVerification) => {}
        result => return result,
    }
    clear(resolver, index, plan).await?;
    apply(resolver, index, lan, plan, extra, cancellation).await
}

async fn clear(resolver: &impl Resolver, index: u32, plan: &DnsPlan) -> Result<(), EngineError> {
    let Some(state) = resolver.read(index).await? else {
        return Ok(());
    };
    if !state.belongs_to(plan) {
        return Err(EngineError::DnsConflict);
    }
    resolver.change(index, Change::Revert).await?;
    if resolver
        .read(index)
        .await?
        .is_none_or(|state| state.pristine())
    {
        Ok(())
    } else {
        Err(EngineError::DnsVerification)
    }
}

async fn removed(resolver: &impl Resolver, index: u32) -> Result<(), EngineError> {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        if resolver.read(index).await?.is_none() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(EngineError::DnsVerification);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub(super) struct Resolved {
    connection: Connection,
    owner: String,
    pid: u32,
    user: u32,
}

/// The real resolver, on the system bus.
pub(super) struct Bus;

impl current::Source for Bus {
    type Found = Resolved;
    async fn find(&self) -> Result<Option<Resolved>, EngineError> {
        Resolved::find().await
    }
}

impl current::Running for Resolved {
    async fn is_current(&self) -> bool {
        self.stable_owner().await.is_ok()
    }
    fn user(&self) -> u32 {
        self.user
    }
}

impl Resolved {
    pub(super) async fn resolve_hostname(
        &self,
        hostname: &str,
    ) -> Result<Vec<IpAddr>, EngineError> {
        self.stable_owner().await?;
        let manager = self.proxy(PATH, MANAGER).await?;
        // DNS only, without search expansion, synthetic records or local mDNS/LLMNR zones.
        // Leave configured DNSSEC validation enabled.
        const FLAGS: u64 = 1 | (1 << 8) | (1 << 11) | (1 << 13);
        let (answers, canonical, flags): HostnameReply =
            read_call(manager.call("ResolveHostname", &(0i32, hostname, libc::AF_UNSPEC, FLAGS)))
                .await?;
        self.stable_owner().await?;
        decode_lookup(answers, &canonical, flags)
    }

    /// This computer's own DNS servers and search domains (see
    /// [`ordinary_from`]), every link but `excluded`.
    pub(super) async fn ordinary(
        &self,
        excluded: &[u32],
    ) -> Result<(Vec<super::domains::DirectServer>, Vec<String>), EngineError> {
        let manager = self.link_settings().await?;
        Ok(ordinary_from(
            manager.servers,
            manager.domains,
            excluded,
            interface_name,
        ))
    }

    /// The DNS servers and domains of every link that has any.
    pub(super) async fn links(&self) -> Result<Vec<crate::other_vpns::LinkNames>, EngineError> {
        let manager = self.link_settings().await?;
        Ok(links_from(manager.servers, manager.domains))
    }

    async fn link_settings(&self) -> Result<OrdinaryProperties, EngineError> {
        self.stable_owner().await?;
        let manager = self.properties(PATH, MANAGER).await?;
        self.stable_owner().await?;
        Ok(manager)
    }

    /// Drops cached answers, so names looked up before a session started are
    /// resolved again under its domain rules.
    pub(super) async fn flush_caches(&self) -> Result<(), EngineError> {
        self.stable_owner().await?;
        let manager = self.proxy(PATH, MANAGER).await?;
        read_call(manager.call::<_, _, ()>("FlushCaches", &())).await
    }

    pub async fn connect() -> Result<Self, EngineError> {
        Self::find().await?.ok_or(EngineError::DnsUnavailable)
    }

    /// `None` when no resolver is on the bus, or there is no bus.
    async fn find() -> Result<Option<Self>, EngineError> {
        tokio::time::timeout(DEADLINE, async {
            let Some(connection) = open_bus(Path::new(BUS)).await? else {
                return Ok(None);
            };
            let Some(owner) = current_owner(&connection).await? else {
                return Ok(None);
            };
            let bus = zbus::fdo::DBusProxy::new(&connection)
                .await
                .map_err(|_| EngineError::DnsUnavailable)?;
            let name: zbus::names::BusName = owner
                .as_str()
                .try_into()
                .map_err(|_| EngineError::DnsUnavailable)?;
            let pid = bus
                .get_connection_unix_process_id(name.clone())
                .await
                .map_err(|_| EngineError::DnsUnavailable)?;
            let user = bus
                .get_connection_unix_user(name)
                .await
                .map_err(|_| EngineError::DnsUnavailable)?;
            same_namespace(pid, "net")?;
            Ok(Some(Self {
                connection,
                owner,
                pid,
                user,
            }))
        })
        .await
        .map_err(|_| EngineError::DnsUnavailable)?
    }

    async fn proxy<'a>(
        &'a self,
        path: &'a str,
        interface: &'a str,
    ) -> Result<Proxy<'a>, EngineError> {
        zbus::proxy::Builder::new(&self.connection)
            .destination(self.owner.as_str())
            .path(path)
            .interface(interface)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(|_| EngineError::DnsUnavailable)
    }

    /// Every property of `interface` in one round trip.
    async fn properties<T>(&self, path: &str, interface: &str) -> Result<T, EngineError>
    where
        T: for<'de> serde::Deserialize<'de> + zbus::Type,
    {
        let properties = self.proxy(path, "org.freedesktop.DBus.Properties").await?;
        read_call(properties.call("GetAll", &(interface,))).await
    }

    async fn stable_owner(&self) -> Result<(), EngineError> {
        if current_owner(&self.connection).await?.as_ref() == Some(&self.owner) {
            same_namespace(self.pid, "net")
        } else {
            Err(EngineError::DnsUnavailable)
        }
    }
}

fn decode_lookup(
    answers: Vec<(i32, i32, Vec<u8>)>,
    canonical: &str,
    flags: u64,
) -> Result<Vec<IpAddr>, EngineError> {
    if answers.is_empty() || answers.len() > 64 || canonical.len() > 254 || flags & 31 != 1 {
        return Err(EngineError::DnsUnavailable);
    }
    answers
        .into_iter()
        .map(|(index, family, bytes)| {
            if index < 0 {
                return Err(EngineError::DnsUnavailable);
            }
            match family {
                libc::AF_INET => <[u8; 4]>::try_from(bytes)
                    .map(IpAddr::from)
                    .map_err(|_| EngineError::DnsUnavailable),
                libc::AF_INET6 => <[u8; 16]>::try_from(bytes)
                    .map(IpAddr::from)
                    .map_err(|_| EngineError::DnsUnavailable),
                _ => Err(EngineError::DnsUnavailable),
            }
        })
        .collect()
}

/// The system bus, only if its socket and every parent are root-owned and not
/// writable by others, the listening peer is root, and it shares our PID
/// namespace. Shared by resolver control, polkit authorization and edits of
/// this computer's connections.
pub(crate) async fn system_bus() -> Result<Connection, EngineError> {
    open_bus(Path::new(BUS))
        .await?
        .ok_or(EngineError::DnsUnavailable)
}

/// `None` when nothing listens there.
async fn open_bus(socket: &Path) -> Result<Option<Connection>, EngineError> {
    let metadata = match fs::symlink_metadata(socket) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        metadata => metadata.map_err(|_| EngineError::DnsUnavailable)?,
    };
    if !metadata.file_type().is_socket() || metadata.uid() != 0 {
        return Err(EngineError::DnsUnavailable);
    }
    for parent in socket.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent).map_err(|_| EngineError::DnsUnavailable)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(EngineError::DnsUnavailable);
        }
    }
    tokio::time::timeout(DEADLINE, async {
        let stream = match tokio::net::UnixStream::connect(socket).await {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            stream => stream.map_err(|_| EngineError::DnsUnavailable)?,
        };
        let peer = stream
            .peer_cred()
            .map_err(|_| EngineError::DnsUnavailable)?;
        if peer.uid() != 0 {
            return Err(EngineError::DnsUnavailable);
        }
        let peer_pid = peer
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or(EngineError::DnsUnavailable)?;
        same_namespace(peer_pid, "pid")?;
        let stream = stream.into_std().map_err(|_| EngineError::DnsUnavailable)?;
        zbus::connection::Builder::unix_stream(stream)
            .max_queued(MAX_QUEUED)
            .build()
            .await
            .map(Some)
            .map_err(|_| EngineError::DnsUnavailable)
    })
    .await
    .map_err(|_| EngineError::DnsUnavailable)?
}

/// The name of the D-Bus error a service answered with, `None` when `error` is
/// no answer. zbus keeps the errors D-Bus itself defines apart, as `FDO`.
pub(crate) fn error_reply(error: &zbus::Error) -> Option<ErrorName<'_>> {
    match error {
        zbus::Error::MethodError(name, _, _) => Some(name.as_ref()),
        zbus::Error::FDO(error) => Some(error.name()),
        _ => None,
    }
}

pub(crate) fn same_namespace(pid: u32, namespace: &str) -> Result<(), EngineError> {
    let ours = fs::metadata(format!("/proc/self/ns/{namespace}"))
        .map_err(|_| EngineError::DnsUnavailable)?;
    let theirs = fs::metadata(format!("/proc/{pid}/ns/{namespace}"))
        .map_err(|_| EngineError::DnsUnavailable)?;
    if namespace_identity(&ours) == namespace_identity(&theirs) {
        Ok(())
    } else {
        Err(EngineError::DnsUnavailable)
    }
}

fn namespace_identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

/// The resolver's unique bus name; `None` when none is running.
async fn current_owner(connection: &Connection) -> Result<Option<String>, EngineError> {
    let bus = zbus::fdo::DBusProxy::new(connection)
        .await
        .map_err(|_| EngineError::DnsUnavailable)?;
    match tokio::time::timeout(DEADLINE, bus.get_name_owner(SERVICE.try_into().unwrap())).await {
        Ok(Ok(name)) => Ok(Some(name.to_string())),
        Ok(Err(zbus::fdo::Error::NameHasNoOwner(_))) => Ok(None),
        _ => Err(EngineError::DnsUnavailable),
    }
}

/// The resolver-wide settings a session depends on.
#[derive(zbus::DeserializeDict, zbus::Type)]
#[zbus(signature = "a{sv}")]
struct ManagerProperties {
    #[zbus(rename = "ResolvConfMode")]
    mode: String,
    #[zbus(rename = "DNSStubListener")]
    stub: String,
    #[zbus(rename = "DNSOverTLS")]
    tls: String,
    #[zbus(rename = "Domains")]
    domains: Vec<(i32, String, bool)>,
}

/// Every link's DNS servers and domains, for split DNS.
#[derive(zbus::DeserializeDict, zbus::Type)]
#[zbus(signature = "a{sv}")]
struct OrdinaryProperties {
    #[zbus(rename = "DNSEx")]
    servers: Vec<(i32, i32, Vec<u8>, u16, String)>,
    #[zbus(rename = "Domains")]
    domains: Vec<(i32, String, bool)>,
}

/// One DNS server the resolver lists: (link, address), for plain DNS on port
/// 53 at an address a query can be sent to.
fn plain_server(
    (link, family, bytes, port, name): (i32, i32, Vec<u8>, u16, String),
) -> Option<(u32, IpAddr)> {
    let link = u32::try_from(link).ok().filter(|link| *link > 0)?;
    if !matches!(port, 0 | 53) || !name.is_empty() {
        return None;
    }
    let address = match family {
        libc::AF_INET => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
        libc::AF_INET6 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
        _ => return None,
    };
    (!address.is_loopback() && !address.is_unspecified() && !address.is_multicast())
        .then_some((link, address))
}

fn links_from(
    servers: Vec<(i32, i32, Vec<u8>, u16, String)>,
    domains: Vec<(i32, String, bool)>,
) -> Vec<crate::other_vpns::LinkNames> {
    let mut links = std::collections::BTreeMap::<u32, crate::other_vpns::LinkNames>::new();
    for (link, address) in servers.into_iter().filter_map(plain_server) {
        links.entry(link).or_default().servers.push(address);
    }
    for (link, domain, _) in domains {
        if let Ok(link) = u32::try_from(link)
            && link > 0
            && domain != "."
            && domain.len() <= 253
        {
            links.entry(link).or_default().domains.push(domain);
        }
    }
    links
        .into_iter()
        .map(|(index, link)| crate::other_vpns::LinkNames { index, ..link })
        .collect()
}

/// This computer's own DNS servers and search domains: those of every link
/// but the tunnel's and other VPNs', whose servers answer for them alone
/// (`excluded`). Global servers (resolved.conf `DNS=`) belong to no link,
/// so the forwarder could not bind to one; they are left out.
pub(super) fn ordinary_from(
    servers: Vec<(i32, i32, Vec<u8>, u16, String)>,
    domains: Vec<(i32, String, bool)>,
    excluded: &[u32],
    interface: impl Fn(u32) -> Option<String>,
) -> (Vec<super::domains::DirectServer>, Vec<String>) {
    // By name too, for one started since the last look.
    let other = |link: u32| {
        link > 0
            && !excluded.contains(&link)
            && interface(link).is_none_or(|name| named_program(&name).is_none())
    };
    let mut found = Vec::new();
    for (link, address) in servers.into_iter().filter_map(plain_server) {
        if !other(link) {
            continue;
        }
        let Some(interface) = interface(link) else {
            continue;
        };
        let server = super::domains::DirectServer {
            address,
            index: link,
            interface,
        };
        if !found.contains(&server) && found.len() < 16 {
            found.push(server);
        }
    }
    let mut names: Vec<String> = domains
        .into_iter()
        .filter(|(link, domain, _)| {
            u32::try_from(*link).is_ok_and(other) && domain != "." && domain.len() <= 253
        })
        .map(|(_, domain, _)| domain)
        .collect();
    names.sort();
    names.dedup();
    names.truncate(256);
    (found, names)
}

pub(super) fn interface_name(index: u32) -> Option<String> {
    let mut buffer = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer holds IF_NAMESIZE bytes, as if_indextoname requires.
    let name = unsafe { libc::if_indextoname(index, buffer.as_mut_ptr()) };
    if name.is_null() {
        return None;
    }
    // SAFETY: on success the buffer holds a NUL-terminated name.
    let name = unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

/// One link's resolver settings.
#[derive(zbus::DeserializeDict, zbus::Type)]
#[zbus(signature = "a{sv}")]
struct LinkProperties {
    #[zbus(rename = "DNSEx")]
    servers: Vec<(i32, Vec<u8>, u16, String)>,
    #[zbus(rename = "Domains")]
    domains: Vec<(String, bool)>,
    #[zbus(rename = "DefaultRoute")]
    default_route: bool,
    #[zbus(rename = "LLMNR")]
    llmnr: String,
    #[zbus(rename = "MulticastDNS")]
    mdns: String,
    #[zbus(rename = "DNSOverTLS")]
    tls: String,
}

async fn read_call<T>(call: impl Future<Output = zbus::Result<T>>) -> Result<T, EngineError> {
    tokio::time::timeout(DEADLINE, call)
        .await
        .map_err(|_| EngineError::DnsUnavailable)?
        .map_err(|_| EngineError::DnsUnavailable)
}

impl Resolver for Resolved {
    async fn context(&self, index: u32, lan: &[u32]) -> Result<Vec<(String, bool)>, EngineError> {
        self.stable_owner().await?;
        let manager: ManagerProperties = self.properties(PATH, MANAGER).await?;
        check_context(
            &manager.mode,
            &manager.stub,
            &manager.tls,
            &manager.domains,
            index,
            lan,
            interface_name,
        )?;
        self.stable_owner().await?;
        Ok(lan_domains(&manager.domains, index, lan))
    }

    async fn read(&self, index: u32) -> Result<Option<LinkDns>, EngineError> {
        let index = checked_index(index)?;
        self.stable_owner().await?;
        let manager = self.proxy(PATH, MANAGER).await?;
        let path: OwnedObjectPath =
            match tokio::time::timeout(DEADLINE, manager.call("GetLink", &(index,))).await {
                Ok(Ok(path)) => path,
                Ok(Err(error))
                    if error_reply(&error)
                        .is_some_and(|name| name == "org.freedesktop.resolve1.NoSuchLink") =>
                {
                    self.stable_owner().await?;
                    return Ok(None);
                }
                _ => return Err(EngineError::DnsUnavailable),
            };
        let link: LinkProperties = self
            .properties(path.as_str(), "org.freedesktop.resolve1.Link")
            .await?;
        let servers = decode_servers(link.servers)?;
        let domains = link.domains;
        if domains.len() > 256 || domains.iter().any(|(name, _)| name.len() > 253) {
            return Err(EngineError::DnsConflict);
        }
        let state = LinkDns {
            servers,
            domains,
            default_route: link.default_route,
            llmnr: link.llmnr,
            mdns: link.mdns,
            tls: link.tls,
        };
        self.stable_owner().await?;
        Ok(Some(state))
    }

    async fn change(&self, index: u32, change: Change) -> Result<(), EngineError> {
        let index = checked_index(index)?;
        self.stable_owner().await?;
        let manager = self.proxy(PATH, MANAGER).await?;
        let result = tokio::time::timeout(DEADLINE, async {
            match change {
                Change::Servers(servers) => {
                    let addresses: Vec<(i32, Vec<u8>)> = servers
                        .into_iter()
                        .map(|address| match address {
                            IpAddr::V4(address) => (libc::AF_INET, address.octets().to_vec()),
                            IpAddr::V6(address) => (libc::AF_INET6, address.octets().to_vec()),
                        })
                        .collect();
                    manager
                        .call::<_, _, ()>("SetLinkDNS", &(index, addresses))
                        .await
                }
                Change::Domains(domains) => manager.call("SetLinkDomains", &(index, domains)).await,
                Change::DefaultRoute(on) => manager.call("SetLinkDefaultRoute", &(index, on)).await,
                Change::Llmnr => manager.call("SetLinkLLMNR", &(index, "no")).await,
                Change::Mdns => manager.call("SetLinkMulticastDNS", &(index, "no")).await,
                Change::Revert => manager.call("RevertLink", &(index,)).await,
            }
        })
        .await;
        // A transport error or timeout cannot establish whether the server mutated.
        match result {
            Ok(Ok(())) => self
                .stable_owner()
                .await
                .map_err(|_| EngineError::DnsUncertain),
            Ok(Err(error)) => {
                Err(error_reply(&error)
                    .map_or(EngineError::DnsUncertain, |name| mutation_error(&name)))
            }
            Err(_) => Err(EngineError::DnsUncertain),
        }
    }
}

fn mutation_error(name: &str) -> EngineError {
    match name {
        "org.freedesktop.DBus.Error.AccessDenied"
        | "org.freedesktop.DBus.Error.AuthFailed"
        | "org.freedesktop.DBus.Error.UnknownMethod"
        | "org.freedesktop.DBus.Error.UnknownObject"
        | "org.freedesktop.DBus.Error.UnknownInterface"
        | "org.freedesktop.DBus.Error.InvalidArgs"
        | "org.freedesktop.DBus.Error.NotSupported"
        | "org.freedesktop.resolve1.NoSuchLink"
        | "org.freedesktop.resolve1.LinkBusy" => EngineError::DnsConflict,
        // A broker's NoReply/Timeout is not an acknowledgement from resolved.
        _ => EngineError::DnsUncertain,
    }
}

fn checked_index(index: u32) -> Result<i32, EngineError> {
    i32::try_from(index)
        .ok()
        .filter(|index| *index > 0)
        .ok_or(EngineError::InvalidConfiguration)
}

/// The domains the `lan` links claim, as the tunnel's link takes them. Names
/// resolved could store in another spelling are left out.
fn lan_domains(domains: &[(i32, String, bool)], index: u32, lan: &[u32]) -> Vec<(String, bool)> {
    domains
        .iter()
        .filter(|(link, name, _)| {
            let link = *link as u32;
            link != index
                && lan.contains(&link)
                && name != "."
                && name.len() <= 253
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
        .map(|(_, name, route_only)| (name.to_ascii_lowercase(), *route_only))
        .collect()
}

fn check_context(
    mode: &str,
    stub: &str,
    tls: &str,
    domains: &[(i32, String, bool)],
    index: u32,
    lan: &[u32],
    interface: impl Fn(u32) -> Option<String>,
) -> Result<(), EngineError> {
    if !matches!(mode, "stub" | "static")
        || stub != "yes"
        || tls != "no"
        || domains.len() > 1024
        || domains.iter().any(|(link, _, _)| *link < 0)
    {
        return Err(EngineError::DnsConflict);
    }
    // A catch-all globally or on another VPN's link would compete with the
    // tunnel for every name. One on a local network's link is only what that
    // network advertised: resolved then asks both links, and the guard refuses
    // the network's. Nor can more specific search or routing domains leak:
    // the guard drops off-tunnel DNS ports, so another VPN's names fail while
    // connected unless the forwarder may ask that VPN's own server.
    for (link, _, route_only) in domains.iter().filter(|(_, domain, _)| domain == ".") {
        let link = *link as u32;
        if link == 0 || (link == index && !route_only) {
            return Err(EngineError::DnsConflict);
        }
        if link == index || lan.contains(&link) {
            continue;
        }
        // Without a name the link is gone.
        if let Some(name) = interface(link) {
            return Err(match other_vpn::answers_all(&name) {
                Conflict::TailscaleDns => EngineError::TailscaleDns,
                _ => EngineError::OtherDns,
            });
        }
    }
    Ok(())
}

fn decode_servers(servers: Vec<(i32, Vec<u8>, u16, String)>) -> Result<Vec<IpAddr>, EngineError> {
    if servers.len() > 16 {
        return Err(EngineError::DnsConflict);
    }
    servers
        .into_iter()
        .map(|(family, bytes, port, name)| {
            if !matches!(port, 0 | 53) || !name.is_empty() {
                return Err(EngineError::DnsConflict);
            }
            match family {
                libc::AF_INET => <[u8; 4]>::try_from(bytes).map(|bytes| IpAddr::V4(bytes.into())),
                libc::AF_INET6 => <[u8; 16]>::try_from(bytes).map(|bytes| IpAddr::V6(bytes.into())),
                _ => return Err(EngineError::DnsVerification),
            }
            .map_err(|_| EngineError::DnsVerification)
        })
        .collect()
}

#[cfg(test)]
mod tests;
