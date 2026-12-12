//! Per-link resolved settings only; ordinary-link and global settings are read-only.
pub(crate) mod changes;
use super::EngineError;
use mastervpn_core::policy::DnsPlan;
use std::{
    fs,
    future::Future,
    net::IpAddr,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::Duration,
};
use tokio::sync::watch;
use zbus::{Connection, Proxy, proxy::CacheProperties, zvariant::OwnedObjectPath};

const BUS: &str = "/run/dbus/system_bus_socket";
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
        (self.servers.is_empty() || self.servers == plan.servers())
            && (self.domains.is_empty() || self.domains == [(".".into(), true)])
    }
    fn matches(&self, plan: &DnsPlan) -> bool {
        self.servers == plan.servers()
            && self.domains == [(".".into(), true)]
            && self.default_route
            && self.llmnr == "no"
            && self.mdns == "no"
            && self.tls == "no"
    }
}

#[derive(Clone, Debug)]
pub(super) enum Change {
    Servers(Vec<IpAddr>),
    Domains,
    DefaultRoute,
    Llmnr,
    Mdns,
    Revert,
}

pub(super) trait Resolver {
    async fn context(&self, index: u32) -> Result<(), EngineError>;
    async fn read(&self, index: u32) -> Result<Option<LinkDns>, EngineError>;
    async fn change(&self, index: u32, change: Change) -> Result<(), EngineError>;
}

pub(super) async fn apply(
    resolver: &impl Resolver,
    index: u32,
    plan: &DnsPlan,
    cancellation: &watch::Receiver<bool>,
) -> Result<(), EngineError> {
    resolver.context(index).await?;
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
    for change in [
        Change::Llmnr,
        Change::Mdns,
        Change::Servers(plan.servers().to_vec()),
        Change::DefaultRoute,
        Change::Domains,
    ] {
        // A cancellation never abandons a sent mutation while its reply is pending.
        if *cancellation.borrow() {
            return Err(EngineError::Cancelled);
        }
        resolver.change(index, change).await?;
    }
    verify(resolver, index, plan).await
}

pub(super) async fn verify(
    resolver: &impl Resolver,
    index: u32,
    plan: &DnsPlan,
) -> Result<(), EngineError> {
    resolver.context(index).await?;
    if resolver
        .read(index)
        .await?
        .is_some_and(|state| state.matches(plan))
    {
        Ok(())
    } else {
        Err(EngineError::DnsVerification)
    }
}

pub(super) async fn clear(
    resolver: &impl Resolver,
    index: u32,
    plan: &DnsPlan,
) -> Result<(), EngineError> {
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

pub(super) async fn removed(resolver: &impl Resolver, index: u32) -> Result<(), EngineError> {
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

    /// Drops cached answers, so names looked up before a session started are
    /// resolved again under its domain rules.
    pub(super) async fn flush_caches(&self) -> Result<(), EngineError> {
        self.stable_owner().await?;
        let manager = self.proxy(PATH, MANAGER).await?;
        read_call(manager.call::<_, _, ()>("FlushCaches", &())).await
    }

    pub async fn connect() -> Result<Self, EngineError> {
        tokio::time::timeout(DEADLINE, async {
            let connection = system_bus().await?;
            let owner = current_owner(&connection).await?;
            let bus = zbus::fdo::DBusProxy::new(&connection)
                .await
                .map_err(|_| EngineError::DnsUnavailable)?;
            let pid = bus
                .get_connection_unix_process_id(
                    owner
                        .as_str()
                        .try_into()
                        .map_err(|_| EngineError::DnsUnavailable)?,
                )
                .await
                .map_err(|_| EngineError::DnsUnavailable)?;
            same_namespace(pid, "net")?;
            Ok(Self {
                connection,
                owner,
                pid,
            })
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
            .and_then(|builder| builder.path(path))
            .and_then(|builder| builder.interface(interface))
            .map_err(|_| EngineError::DnsUnavailable)?
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(|_| EngineError::DnsUnavailable)
    }

    /// Every property of `interface` in one round trip.
    async fn properties<T>(&self, path: &str, interface: &str) -> Result<T, EngineError>
    where
        T: for<'de> serde::Deserialize<'de> + zbus::zvariant::Type,
    {
        let properties = self.proxy(path, "org.freedesktop.DBus.Properties").await?;
        read_call(properties.call("GetAll", &(interface,))).await
    }

    async fn stable_owner(&self) -> Result<(), EngineError> {
        if current_owner(&self.connection).await? == self.owner {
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
/// namespace. Shared by resolver control and polkit authorization.
pub(crate) async fn system_bus() -> Result<Connection, EngineError> {
    let metadata = fs::symlink_metadata(BUS).map_err(|_| EngineError::DnsUnavailable)?;
    if !metadata.file_type().is_socket() || metadata.uid() != 0 {
        return Err(EngineError::DnsUnavailable);
    }
    for parent in Path::new(BUS).ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent).map_err(|_| EngineError::DnsUnavailable)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(EngineError::DnsUnavailable);
        }
    }
    tokio::time::timeout(DEADLINE, async {
        let stream = tokio::net::UnixStream::connect(BUS)
            .await
            .map_err(|_| EngineError::DnsUnavailable)?;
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
        zbus::connection::Builder::unix_stream(stream)
            .max_queued(16)
            .build()
            .await
            .map_err(|_| EngineError::DnsUnavailable)
    })
    .await
    .map_err(|_| EngineError::DnsUnavailable)?
}

fn same_namespace(pid: u32, namespace: &str) -> Result<(), EngineError> {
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

async fn current_owner(connection: &Connection) -> Result<String, EngineError> {
    let bus = zbus::fdo::DBusProxy::new(connection)
        .await
        .map_err(|_| EngineError::DnsUnavailable)?;
    tokio::time::timeout(DEADLINE, bus.get_name_owner(SERVICE.try_into().unwrap()))
        .await
        .map_err(|_| EngineError::DnsUnavailable)?
        .map(|name| name.to_string())
        .map_err(|_| EngineError::DnsUnavailable)
}

/// The resolver-wide settings a session depends on.
#[derive(zbus::zvariant::DeserializeDict, zbus::zvariant::Type)]
#[zvariant(signature = "a{sv}")]
struct ManagerProperties {
    #[zvariant(rename = "ResolvConfMode")]
    mode: String,
    #[zvariant(rename = "DNSStubListener")]
    stub: String,
    #[zvariant(rename = "DNSOverTLS")]
    tls: String,
    #[zvariant(rename = "Domains")]
    domains: Vec<(i32, String, bool)>,
}

/// One link's resolver settings.
#[derive(zbus::zvariant::DeserializeDict, zbus::zvariant::Type)]
#[zvariant(signature = "a{sv}")]
struct LinkProperties {
    #[zvariant(rename = "DNSEx")]
    servers: Vec<(i32, Vec<u8>, u16, String)>,
    #[zvariant(rename = "Domains")]
    domains: Vec<(String, bool)>,
    #[zvariant(rename = "DefaultRoute")]
    default_route: bool,
    #[zvariant(rename = "LLMNR")]
    llmnr: String,
    #[zvariant(rename = "MulticastDNS")]
    mdns: String,
    #[zvariant(rename = "DNSOverTLS")]
    tls: String,
}

async fn read_call<T>(call: impl Future<Output = zbus::Result<T>>) -> Result<T, EngineError> {
    tokio::time::timeout(DEADLINE, call)
        .await
        .map_err(|_| EngineError::DnsUnavailable)?
        .map_err(|_| EngineError::DnsUnavailable)
}

impl Resolver for Resolved {
    async fn context(&self, index: u32) -> Result<(), EngineError> {
        self.stable_owner().await?;
        let manager: ManagerProperties = self.properties(PATH, MANAGER).await?;
        check_context(
            &manager.mode,
            &manager.stub,
            &manager.tls,
            &manager.domains,
            index,
        )?;
        self.stable_owner().await
    }

    async fn read(&self, index: u32) -> Result<Option<LinkDns>, EngineError> {
        let index = checked_index(index)?;
        self.stable_owner().await?;
        let manager = self.proxy(PATH, MANAGER).await?;
        let path: OwnedObjectPath =
            match tokio::time::timeout(DEADLINE, manager.call("GetLink", &(index,))).await {
                Ok(Ok(path)) => path,
                Ok(Err(zbus::Error::MethodError(name, _, _)))
                    if name.as_str() == "org.freedesktop.resolve1.NoSuchLink" =>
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
                Change::Domains => {
                    manager
                        .call("SetLinkDomains", &(index, vec![(".", true)]))
                        .await
                }
                Change::DefaultRoute => manager.call("SetLinkDefaultRoute", &(index, true)).await,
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
            Ok(Err(zbus::Error::MethodError(name, _, _))) => Err(mutation_error(name.as_str())),
            _ => Err(EngineError::DnsUncertain),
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

fn check_context(
    mode: &str,
    stub: &str,
    tls: &str,
    domains: &[(i32, String, bool)],
    index: u32,
) -> Result<(), EngineError> {
    if !matches!(mode, "stub" | "static")
        || stub != "yes"
        || tls != "no"
        || domains.len() > 1024
        // A catch-all on another link or globally would compete with the tunnel
        // for every name. More specific search or routing domains elsewhere, as
        // DHCP and NetworkManager set on ordinary networks, cannot leak: the guard
        // drops off-tunnel DNS ports, so their names only fail while connected.
        || domains.iter().any(|(link, domain, route_only)| {
            *link < 0 || (domain == "." && (*link as u32 != index || !route_only))
        })
    {
        Err(EngineError::DnsConflict)
    } else {
        Ok(())
    }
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
