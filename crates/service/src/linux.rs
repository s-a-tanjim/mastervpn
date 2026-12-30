//! Authenticated Linux transport. Networking is restricted to the isolated lab.
use crate::Controller;
use mastervpn_ipc::frame;
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};

const RUN_DIRECTORY: &str = "/run/mastervpn";
/// A connection's request must arrive within this, so a silent client does
/// not hold a slot for the whole request deadline.
const READ_DEADLINE: Duration = Duration::from_secs(1);
/// Handling one request and writing its reply.
const REQUEST_LIMIT: Duration = Duration::from_secs(5);
pub mod polkit;
mod startup;
pub const MAINTENANCE_PROTOCOL: u32 = startup::MAINTENANCE_PROTOCOL;

pub use crate::unix_socket::require_root;
use crate::{
    slots::{Rank, Slots},
    unix_socket::validate_directory,
    vital,
};

pub async fn serve(controller: Controller) -> io::Result<()> {
    Runtime::new()?.serve(controller).await
}

/// The caller retains this lease until transport AND executor cleanup have joined.
pub(crate) struct Runtime {
    _startup: fs::File,
    // Declared second, so it is released before the startup lease.
    _listener: fs::File,
}

impl Runtime {
    pub(crate) fn new() -> io::Result<Self> {
        require_root()?;
        ensure_run_directory()?;
        let startup = startup::acquire(Path::new(RUN_DIRECTORY), 0)?;
        Ok(Self {
            _listener: startup::acquire_listener(Path::new(RUN_DIRECTORY), 0)?,
            _startup: startup,
        })
    }

    pub(crate) async fn serve(&self, controller: Controller) -> io::Result<()> {
        serve_locked(controller).await
    }
}

fn ensure_run_directory() -> io::Result<()> {
    validate_directory(Path::new("/run"))?;
    match fs::DirBuilder::new().mode(0o755).create(RUN_DIRECTORY) {
        Ok(()) => fs::set_permissions(RUN_DIRECTORY, fs::Permissions::from_mode(0o755))?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    validate_directory(Path::new(RUN_DIRECTORY))
}

/// `mastervpn-service lockdown off` without a controller: turns lockdown off,
/// and refuses while one runs. It takes no startup lease, which package removal
/// holds meanwhile.
pub async fn turn_lockdown_off() -> Result<(), Box<dyn std::error::Error>> {
    require_root()?;
    let _instance = crate::instance::unless_running(crate::instance::wait_for(|| {
        ensure_run_directory()?;
        startup::acquire_listener(Path::new(RUN_DIRECTORY), 0)
    }))?;
    let state = Path::new(crate::lockdown::STATE_DIRECTORY);
    crate::wireguard::lockdown::turn_off(state).await
}

async fn serve_locked(controller: Controller) -> io::Result<()> {
    // The listener lock is held: see `unix_socket::bind`.
    let (listener, _socket_file) = crate::unix_socket::bind()?;
    let controller = Arc::new(controller);
    let slots = Slots::default();
    let mut tasks = JoinSet::new();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    loop {
        tokio::select! {
            _ = terminate.recv() => { crate::log_info!("controller", "Stopping: terminate signal."); break }
            _ = interrupt.recv() => { crate::log_info!("controller", "Stopping: interrupt signal."); break }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept() => {
                let (mut stream, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        // Such as EMFILE: wait for descriptors to free up rather than stop.
                        crate::log_warn!("request", "A connection could not be accepted: {error}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(credentials) = stream.peer_cred() else { continue };
                let peer = crate::Peer {
                    uid: credentials.uid(),
                    pid: credentials.pid().and_then(|pid| u32::try_from(pid).ok()),
                };
                if !controller.permits(peer.uid) { continue; }
                let Some(slot) = slots.take(peer.uid, Rank::of_user(peer.uid)) else { continue };
                let controller = controller.clone();
                tasks.spawn(async move {
                    let _slot = slot;
                    // Before reading anything: bind polkit's answer to the process that connected.
                    let started = peer.pid.and_then(|pid| polkit::stamp(pid, peer.uid));
                    // One bounded request per connection. No request bodies enter logs.
                    let request = match tokio::time::timeout(
                        READ_DEADLINE,
                        frame::read_bounded(&mut stream, controller.request_limit()),
                    ).await {
                        Ok(Ok(request)) => request,
                        Ok(Err(error)) => {
                            controller.log_refusal(peer, format_args!("A request from UID {} was not answered: {error}", peer.uid));
                            return;
                        }
                        Err(_) => {
                            controller.log_refusal(peer, format_args!("A request from UID {} did not arrive within 1 s.", peer.uid));
                            return;
                        }
                    };
                    let outcome = tokio::time::timeout(REQUEST_LIMIT, polkit::CALLER_START.scope(started, async {
                        frame::write(&mut stream, &controller.handle_peer(peer, request).await).await
                    })).await;
                    match outcome {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => controller.log_refusal(
                            peer, format_args!("A request from UID {} was not answered: {error}", peer.uid)),
                        Err(_) => controller.log_refusal(
                            peer, format_args!("A request from UID {} timed out after 5 s.", peer.uid)),
                    }
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

/// The normal system service remains read-only until native qualification passes.
pub async fn serve_lab(uid: u32) -> Result<(), Box<dyn std::error::Error>> {
    crate::wireguard::require_isolation()?;
    let mut controller = Controller::new(uid)?;
    let runtime = Runtime::new()?;
    let (handle, mut worker) =
        crate::wireguard::controller(uid, crate::wireguard::Deployment::Lab)?;
    controller.networks.wireguard = Some(handle);
    controller.networks.changes = Some(crate::changes::NetworkCounter::start());
    let result = vital::while_running(runtime.serve(controller), [&mut worker]).await;
    // All transport handles have dropped. Join cancellation/reconciliation even
    // after a listener failure; never abandon an in-flight network operation.
    let stopped = worker
        .await
        .map_err(|_| "The executor stopped unexpectedly; journaled recovery is required.")?;
    result?;
    if stopped.cleanup_required {
        return Err(
            "The saved session still requires explicit recovery; its journal was preserved.".into(),
        );
    }
    Ok(())
}

/// The networking controller: WireGuard, plus OpenVPN when linked with the
/// native adapter. `Deployment::System` changes the host's own networking.
/// Without `allowed_uid`, polkit authorizes each change and sessions are shared
/// (see [`crate::SHARED_OWNER`]); with it, only that ordinary user may connect.
pub async fn serve_network(
    allowed_uid: Option<u32>,
    deployment: crate::wireguard::Deployment,
) -> Result<(), Box<dyn std::error::Error>> {
    deployment.require()?;
    let mut controller = match allowed_uid {
        Some(uid) => Controller::new(uid)?,
        None => Controller::shared(|peer| Box::pin(polkit::authorized(peer))),
    };
    let uid = controller.executor_owner();
    let runtime = Runtime::new()?;
    crate::logging::log_panics();
    crate::watchdog::start()?;
    // The host's own networking only: lab controllers never enforce lockdown.
    if deployment == crate::wireguard::Deployment::System {
        crate::wireguard::lockdown::start(crate::lockdown::STATE_DIRECTORY.into()).await;
    }
    crate::wireguard::process::check_capabilities();
    crate::wireguard::app_rules::probe();
    let (handle, mut worker) = crate::wireguard::controller(uid, deployment)?;
    controller.networks.wireguard = Some(handle);
    controller.networks.changes = Some(crate::changes::NetworkCounter::start());
    // Always attached, so a saved session is recovered even when its
    // helpers have been uninstalled since.
    let (handle, mut remote_worker) = crate::wireguard::remote::controller(uid, deployment).await?;
    controller.networks.remote = Some(handle);
    controller.networks.remote_protocols =
        crate::RemoteProtocols::Detected(crate::wireguard::remote::availability);
    #[cfg(feature = "openvpn-native")]
    controller
        .networks
        .unavailable
        .extend(crate::openvpn::unavailable(
            crate::openvpn::native::abi_version(),
        ));
    let openvpn_engine = if !cfg!(feature = "openvpn-native") {
        "not linked"
    } else if controller
        .networks
        .lacks_engine(&mastervpn_core::model::Protocol::OpenVPN)
    {
        "linked but unusable"
    } else {
        "linked"
    };
    crate::log_info!(
        "controller",
        "Started version {}, IPC protocol {}, {:?} networking, OpenVPN {}, remote access {:?}; {}.",
        env!("CARGO_PKG_VERSION"),
        mastervpn_ipc::PROTOCOL_VERSION,
        deployment,
        openvpn_engine,
        controller.networks.remote_protocols.current().available,
        match allowed_uid {
            Some(uid) => format!("only UID {uid} may connect"),
            None => "polkit authorizes each change".into(),
        }
    );
    // Native OpenVPN objects are not Send: that executor runs on this task.
    // It is attached even when its engine is refused, to recover a saved session.
    #[cfg(feature = "openvpn-native")]
    let (result, openvpn_retained) = {
        let (handle, executor) =
            crate::openvpn::executor(uid, deployment, crate::openvpn::native::Native::configured)
                .await?;
        controller.networks.openvpn = Some(handle);
        let (result, stopped) = tokio::join!(
            serve_with_edits(
                &runtime,
                controller,
                deployment,
                [&mut worker, &mut remote_worker],
            ),
            vital::run("OpenVPN executor", executor)
        );
        (result, stopped.cleanup_required)
    };
    #[cfg(not(feature = "openvpn-native"))]
    let (result, openvpn_retained) = (
        serve_with_edits(
            &runtime,
            controller,
            deployment,
            [&mut worker, &mut remote_worker],
        )
        .await,
        false,
    );
    // Join cancellation/reconciliation even after a listener failure.
    let stopped = worker
        .await
        .map_err(|_| "The executor stopped unexpectedly; journaled recovery is required.")?;
    let remote_stopped = remote_worker
        .await
        .map_err(|_| "The executor stopped unexpectedly; journaled recovery is required.")?;
    result?;
    if stopped.cleanup_required || remote_stopped.cleanup_required || openvpn_retained {
        return Err(
            "A saved session still requires explicit recovery; its journal was preserved.".into(),
        );
    }
    Ok(())
}

/// Serves `controller`, with edits of this computer's own connections where
/// polkit can ask for an administrator and the connections are the host's.
/// `executors` must run while it serves. They end with it, so an unkept edit is
/// reverted without them.
async fn serve_with_edits<S, const N: usize>(
    runtime: &Runtime,
    mut controller: Controller,
    deployment: crate::wireguard::Deployment,
    executors: [&mut tokio::task::JoinHandle<S>; N],
) -> io::Result<()> {
    if matches!(controller.access, crate::Access::User(_))
        || deployment != crate::wireguard::Deployment::System
    {
        return vital::while_running(runtime.serve(controller), executors).await;
    }
    let host = crate::host_network::HostNetwork::start(
        Path::new(crate::lockdown::STATE_DIRECTORY),
        controller.networks.connect.clone(),
        controller.networks.engagement(),
    );
    controller.networks.host = Some(host.clone());
    let result = vital::while_running(runtime.serve(controller), executors).await;
    host.stop().await;
    result
}

/// `mastervpn-service restore-host-network` while the controller is stopped:
/// puts back the connection settings from before the first edit. Returns the
/// connections it could not restore.
pub async fn restore_host_network() -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let _runtime = Runtime::new()?;
    require_no_saved_session()?;
    let state = Path::new(crate::lockdown::STATE_DIRECTORY);
    Ok(crate::host_network::restore_directly(state).await?)
}

/// `mastervpn-service restore-host-network --unkept` while the controller is
/// stopped: reverts only the change that nobody kept.
pub async fn revert_unkept_host_change() -> Result<(), Box<dyn std::error::Error>> {
    let _runtime = Runtime::new()?;
    require_no_saved_session()?;
    let state = Path::new(crate::lockdown::STATE_DIRECTORY);
    Ok(crate::host_network::revert_directly(state).await?)
}

fn require_no_saved_session() -> Result<(), Box<dyn std::error::Error>> {
    use crate::wireguard::Deployment;
    let system = Deployment::System;
    for journal in [
        system.wireguard_journal(),
        system.openvpn_journal(),
        system.remote_journal(),
    ] {
        if journal.join("device.json").try_exists()? {
            return Err(
                "A saved session holds networking. Start mastervpn.service and disconnect first."
                    .into(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_writable_runtime_parent() {
        // /tmp is writable even in a root-run test; the controller must reject it.
        assert!(validate_directory(Path::new("/tmp")).is_err());
    }
}

/// The links that attach this computer to a local network, by index.
fn local_links() -> Vec<u32> {
    links_or_none(crate::wireguard::lockdown::lan_links)
}

/// What `read` finds; no link when it finds out nothing. The callers are inside
/// a runtime and cannot wait on it.
fn links_or_none<F>(read: impl FnOnce() -> F + Send) -> Vec<u32>
where
    F: Future<Output = Option<Vec<u32>>>,
{
    std::thread::scope(|scope| {
        let links = scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            runtime.block_on(read())
        });
        links.join().ok().flatten()
    })
    .unwrap_or_default()
}

/// Addresses (with prefix lengths) on this computer's own local networks, for
/// "allow local network access": those of links that attach it to one. A
/// tunnel's address was assigned by a VPN's server, which could name any
/// network. Read when a connection is requested; later network changes do not
/// widen the exemption.
pub fn interface_addresses() -> Vec<(std::net::IpAddr, u8)> {
    addresses_on(&local_links())
}

fn addresses_on(links: &[u32]) -> Vec<(std::net::IpAddr, u8)> {
    use std::{ffi::CStr, net::IpAddr};
    let mut addresses = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes `list` on success; it is freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return addresses;
    }
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: cursor walks the list getifaddrs returned and has not freed.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL-terminated interface name; an interface that
        // is gone has index 0, which is no link's.
        let index = unsafe { libc::if_nametoindex(CStr::from_ptr(entry.ifa_name).as_ptr()) };
        if !links.contains(&index) {
            continue;
        }
        // SAFETY: the address and netmask share the family in sa_family.
        let parsed = unsafe {
            match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let address = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    let mask = &*(entry.ifa_netmask as *const libc::sockaddr_in);
                    Some((
                        IpAddr::from(u32::from_be(address.sin_addr.s_addr).to_be_bytes()),
                        u32::from_be(mask.sin_addr.s_addr).count_ones() as u8,
                    ))
                }
                libc::AF_INET6 => {
                    let address = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                    let mask = &*(entry.ifa_netmask as *const libc::sockaddr_in6);
                    Some((
                        IpAddr::from(address.sin6_addr.s6_addr),
                        u128::from_be_bytes(mask.sin6_addr.s6_addr).count_ones() as u8,
                    ))
                }
                _ => None,
            }
        };
        addresses.extend(parsed);
    }
    // SAFETY: list came from a successful getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(list) };
    addresses
}

#[cfg(test)]
mod interface_tests {
    const LOOPBACK: u32 = 1;

    #[test]
    fn reads_the_addresses_of_the_named_links_with_their_prefixes() {
        let loopback = ("127.0.0.1".parse().unwrap(), 8);
        let addresses = super::addresses_on(&[LOOPBACK]);
        assert!(addresses.contains(&loopback), "{addresses:?}");
        assert!(super::addresses_on(&[]).is_empty());
    }

    #[test]
    fn links_that_cannot_be_read_make_no_network_local() {
        let found = super::links_or_none(|| async { Some(vec![LOOPBACK]) });
        assert_eq!(found, [LOOPBACK]);
        let unread = super::links_or_none(|| async { None });
        assert!(super::addresses_on(&unread).is_empty());
        let crashed = super::links_or_none(|| async { panic!("the reading failed") });
        assert!(super::addresses_on(&crashed).is_empty());
    }

    #[tokio::test]
    async fn loopback_is_no_local_network_and_a_runtime_does_not_stop_the_reading() {
        assert!(!super::local_links().contains(&LOOPBACK));
        let addresses = super::interface_addresses();
        assert!(addresses.iter().all(|(address, _)| !address.is_loopback()));
    }
}
