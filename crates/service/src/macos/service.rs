//! The LaunchDaemon: serves the controller on a Unix socket and drives the
//! shared executor with the [`MacTunnel`], [`MacOpenVpn`] and [`MacRemote`]
//! adapters. UNVERIFIED on a real Mac.
use super::{
    authorization,
    guard::{self, standing::remove_standing},
    names, net,
    openvpn::{self, MacOpenVpn, Owner},
    remote::{self, MacRemote},
    steps::Steps,
    store,
    tunnel::MacTunnel,
};
use crate::{
    Controller, SHARED_OWNER,
    executor::Executor,
    instance,
    session_journal::{Journal, Record, Startup},
    slots::{Rank, Slots},
    unix_socket::{bind, require_root, validate_directory},
    vital,
};
use mastervpn_core::{connection::ConnectionManager, model::Protocol};
use mastervpn_ipc::frame;
use std::{
    error::Error,
    fs, io,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
};

const RUN_DIRECTORY: &str = "/var/run/mastervpn";
/// One request per connection, answered within this or dropped.
const REQUEST_LIMIT: Duration = Duration::from_secs(5);
/// The request itself must arrive within this, so a silent client does not
/// hold a slot for the whole request deadline.
const READ_DEADLINE: Duration = Duration::from_secs(1);

/// The parent of the runtime directory. macOS's `/var/run` is owned by root
/// and group-writable by the `daemon` group, whose members are system accounts
/// rather than people. Anyone else able to rename entries there could swap our
/// directory, so refuse a parent that is not root-owned, is world-writable
/// without the sticky bit, or is writable by any other group.
fn validate_parent(path: &Path) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    let mode = metadata.mode();
    let sticky = mode & 0o1000 != 0;
    let system_group = matches!(metadata.gid(), 0 | 1);
    if !metadata.is_dir()
        || metadata.uid() != 0
        || (mode & 0o002 != 0 && !sticky)
        || (mode & 0o020 != 0 && !sticky && !system_group)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a root-owned directory that only root and system groups can rename entries in (found owner {}, group {}, mode {:o}).",
                path.display(),
                metadata.uid(),
                metadata.gid(),
                mode & 0o7777
            ),
        ));
    }
    Ok(())
}

/// One controller per machine: a second start must not replace the live socket.
/// `AddrInUse` while another process holds it.
fn lock_instance() -> io::Result<fs::File> {
    match fs::DirBuilder::new().mode(0o755).create(RUN_DIRECTORY) {
        Ok(()) => fs::set_permissions(RUN_DIRECTORY, fs::Permissions::from_mode(0o755))?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    validate_parent(Path::new("/var/run"))?;
    validate_directory(Path::new(RUN_DIRECTORY))?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode_private()
        .open(Path::new(RUN_DIRECTORY).join("controller.lock"))?;
    // SAFETY: flock takes a valid descriptor owned by `file` and an operation flag.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                "Another MasterVPN controller is already running.",
            )
        } else {
            error
        });
    }
    Ok(file)
}

trait PrivateMode {
    fn mode_private(&mut self) -> &mut Self;
}

impl PrivateMode for fs::OpenOptions {
    fn mode_private(&mut self) -> &mut Self {
        std::os::unix::fs::OpenOptionsExt::mode(self, 0o600)
    }
}

async fn serve(controller: Controller, listener: UnixListener) -> io::Result<()> {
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
                // The audit token names the process that connected; a caller
                // without one is dropped, like one without credentials.
                let Ok(token) = authorization::AuditToken::of(&stream) else { continue };
                let peer = crate::Peer {
                    uid: credentials.uid(),
                    pid: credentials.pid().and_then(|pid| u32::try_from(pid).ok()),
                };
                if !controller.permits(peer.uid) { continue; }
                let Some(slot) = slots.take(peer.uid, Rank::of_user(peer.uid)) else { continue };
                let controller = controller.clone();
                tasks.spawn(async move {
                    let _slot = slot;
                    // One bounded request per connection. No request bodies enter logs.
                    let outcome = tokio::time::timeout(REQUEST_LIMIT, async {
                        let uid = peer.uid;
                        let allowed = tokio::task::spawn_blocking(move || authorization::may_control(uid, &token))
                            .await
                            .unwrap_or(false);
                        // A caller that may only read Status sends nothing larger.
                        let limit = if allowed { controller.request_limit() } else { frame::MAX_STATUS_BYTES };
                        let request = tokio::time::timeout(READ_DEADLINE, frame::read_bounded(&mut stream, limit))
                            .await
                            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                        let response = authorization::scoped(allowed, controller.handle_peer(peer, request)).await;
                        frame::write(&mut stream, &response).await
                    }).await;
                    match outcome {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => controller.log_refusal(
                            peer, format_args!("A request from UID {} was not answered: {error}", peer.uid)),
                        Err(_) => controller.log_refusal(
                            peer, format_args!("A request from UID {} timed out after {} s.", peer.uid, REQUEST_LIMIT.as_secs())),
                    }
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

/// Removes what a session left outside pf, and tries every step.
async fn remove_leftovers(directory: &Path, steps: &mut Steps) {
    let helpers = remote::remove_leftovers(directory).await;
    steps.note("remote-access helpers", helpers);
    let routes = net::delete_recorded_endpoint_routes(directory).await;
    steps.note("server routes", routes);
    steps.note("name rules", names::remove_owned(directory).await);
    steps.note("DNS entry", net::remove_dns());
}

/// The recovered session's manager and the protocol whose engine owned it.
async fn recover(
    journal: &Journal,
    directory: &Path,
) -> Result<(Protocol, ConnectionManager), Box<dyn Error>> {
    let left = guard::left(directory).await;
    match Startup::decide(left, journal.read()) {
        Startup::Idle => {
            // No guard: whatever an earlier session left is no longer protected
            // traffic, only clutter. What cannot be removed is tried again by
            // the next session's cleanup and at the next start.
            let mut steps = Steps::default();
            remove_leftovers(directory, &mut steps).await;
            steps.note("guard records", guard::forget_records(directory));
            steps.note("session journal", journal.clear());
            if let Err(error) = steps.finish() {
                crate::log_error!(
                    "service",
                    "Not everything an earlier session left could be removed: {error}"
                );
            }
            Ok((Protocol::WireGuard, ConnectionManager::default()))
        }
        startup => {
            // A guard that does not block is not reported as protection: the
            // start fails, launchd starts the daemon anew, and what is loaded
            // stays.
            guard::revoke_left(directory).await.map_err(|error| {
                format!(
                    "The last session's traffic guard could not be closed and enforced: {error}"
                )
            })?;
            let record = match startup {
                Startup::Recover(record) => record,
                _ => {
                    let record = Record::orphan()?;
                    journal.write(&record)?;
                    record
                }
            };
            crate::log_warn!(
                "service",
                "MasterVPN traffic protection from an earlier run is still active (session {}). Disconnect to release it.",
                record.session_id()
            );
            Ok((record.protocol(), record.manager(SHARED_OWNER)?))
        }
    }
}

/// `mastervpn-service macos-service`, started by launchd, which keeps nothing
/// of what it prints: whatever ends it goes to the log.
pub fn run() -> Result<(), Box<dyn Error>> {
    require_root()?;
    match store::log_directory() {
        Ok(logs) => {
            if let Err(error) = crate::logging::log_to_file(&logs.join("service.log")) {
                crate::log_warn!("service", "The log file is unavailable: {error}");
            }
        }
        Err(error) => crate::log_warn!("service", "The log directory is unavailable: {error}"),
    }
    crate::logging::log_panics();
    let ended = run_controller();
    if let Err(error) = &ended {
        crate::log_error!("service", "Stopping after an error: {error}");
    }
    ended
}

fn run_controller() -> Result<(), Box<dyn Error>> {
    let directory = store::ensure_directory()?;
    crate::log_info!(
        "service",
        "Starting version {}, IPC protocol {}.",
        env!("CARGO_PKG_VERSION"),
        mastervpn_ipc::PROTOCOL_VERSION
    );
    authorization::log_policy();
    let _instance = instance::wait_for(lock_instance)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        crate::watchdog::start()?;
        // First: pf forgot every rule at a reboot, and a pass left by a
        // crashed run must not outlive it.
        super::lockdown::start(directory.clone()).await;
        // Before anything is answered. Each OpenConnect attempt does it again
        // and refuses to start if it fails, so here the service goes on.
        if let Err(error) = remote::end_left_helpers().await {
            crate::log_error!("service", "An OpenConnect helper could not be ended: {error}");
        }
        let journal = Journal::in_directory(&directory);
        let (protocol, manager) = recover(&journal, &directory).await?;
        // OpenVPN is offered only when its engine loads; the controller and
        // the other protocols run without it.
        let mut unavailable = Vec::new();
        let engine = match openvpn::load_engine() {
            Ok(engine) => Some(engine),
            Err(error) => {
                crate::log_warn!("service", "OpenVPN is unavailable: {error}");
                // A package built without OpenVPN has no library to load.
                unavailable.push(mastervpn_core::model::UnavailableProtocol {
                    protocol: mastervpn_core::model::Protocol::OpenVPN,
                    reason: if error.kind() == std::io::ErrorKind::NotFound {
                        mastervpn_core::model::UnavailableReason::NotInBuild
                    } else {
                        mastervpn_core::model::UnavailableReason::EngineNotLoaded
                    },
                });
                None
            }
        };
        // A retained session goes back to the engine that owned it; any
        // executor's Disconnect releases the same anchor.
        let idle = ConnectionManager::default;
        let (wireguard_manager, openvpn_manager, remote_manager) =
            match openvpn::owner_of(&protocol, engine.is_some()) {
                Owner::WireGuard => (manager, idle(), idle()),
                Owner::OpenVpn => (idle(), manager, idle()),
                Owner::Remote => (idle(), idle(), manager),
            };
        let (handle, executor) = Executor::with_manager(
            SHARED_OWNER,
            MacTunnel::new(directory.clone(), Some(journal)),
            wireguard_manager,
        )
        .map_err(|_| "The connection executor could not start.")?;
        let openvpn = match engine {
            Some(engine) => Some(
                Executor::with_manager(
                    SHARED_OWNER,
                    MacOpenVpn::new(
                        engine,
                        directory.clone(),
                        Some(Journal::in_directory(&directory)),
                    ),
                    openvpn_manager,
                )
                .map_err(|_| "The OpenVPN executor could not start.")?,
            ),
            None => None,
        };
        let (remote_handle, remote_executor) = Executor::with_manager(
            SHARED_OWNER,
            MacRemote::new(directory.clone(), Some(Journal::in_directory(&directory))),
            remote_manager,
        )
        .map_err(|_| "The remote-access executor could not start.")?;
        let mut controller = Controller::shared(authorization::authorize);
        controller.networks.wireguard = Some(handle);
controller.networks.changes = Some(crate::changes::NetworkCounter::start());
        let openvpn_executor = openvpn.map(|(handle, executor)| {
            controller.networks.openvpn = Some(handle);
            executor
        });
        controller.networks.remote = Some(remote_handle);
        controller.networks.remote_protocols = crate::RemoteProtocols::Fixed(remote::availability());
        controller.networks.unavailable = unavailable;
        let (listener, _socket) = bind()?;
        // Serving ends the controller (its last handle to each executor),
        // which then cancel and reconcile before returning.
        // The OpenVPN engine's native handle is not Send, so every executor
        // runs on this task.
        let openvpn_stopped = async move {
            match openvpn_executor {
                Some(executor) => {
                    vital::run("OpenVPN executor", executor.run_with_network_changes())
                        .await
                        .cleanup_required
                }
                None => false,
            }
        };
        let (served, stopped, openvpn_cleanup, remote_stopped) = tokio::join!(
            serve(controller, listener),
            vital::run("WireGuard executor", executor.run_with_network_changes()),
            openvpn_stopped,
            vital::run(
                "remote-access executor",
                remote_executor.run_with_network_changes()
            )
        );
        if stopped.cleanup_required || openvpn_cleanup || remote_stopped.cleanup_required {
            crate::log_warn!(
                "service",
                "Stopping with traffic protection retained; Disconnect after the service starts again."
            );
        }
        served?;
        Ok::<_, Box<dyn Error>>(())
    })
}

/// "Restore networking": removes the MasterVPN pf anchors, then whatever else a
/// session left (helpers, the L2TP service, routes, the DNS entry, the journal)
/// and the lockdown setting. Every step is tried, and those that failed are
/// named together. For administrators and the uninstaller, with the daemon
/// stopped, or it refuses; touches nothing else.
pub fn restore_networking() -> io::Result<()> {
    require_root()?;
    let _instance = instance::unless_running(instance::wait_for(lock_instance))?;
    let directory = store::directory_path();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut steps = Steps::default();
    runtime.block_on(async {
        // Nothing that can fail or wait comes before the network is free.
        let guard = guard::remove_owned(&directory).await;
        let released = guard.is_ok();
        steps.note("traffic guard", guard);
        steps.note("lockdown", remove_standing(&directory).await);
        steps.note("data directory", store::ensure_directory().map(drop));
        let setting = super::lockdown::forget_setting(&directory);
        steps.note("lockdown setting", setting);
        remove_leftovers(&directory, &mut steps).await;
        // It names the session of a guard that is left.
        if released {
            let journal = Journal::in_directory(&directory).clear();
            steps.note("session journal", journal);
        }
    });
    steps.finish()
}

/// Whether a session holds, or may still hold, this Mac's networking: the pf
/// guard has rules, the journal names a session, or an IKEv2 or L2TP
/// session's helpers are recorded. Read directly, without the daemon, so an
/// installer can ask even when the daemon is stuck.
pub fn session_active() -> io::Result<bool> {
    require_root()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let retained = runtime.block_on(guard::retained())?;
    let journaled = Journal::in_directory(&store::directory_path())
        .read()?
        .is_some();
    let helpers =
        !crate::remote_access_macos::Leftovers::read(&store::directory_path())?.is_empty();
    Ok(retained || journaled || helpers)
}
