//! Windows service entry point.
//!
//! The installer registers `mastervpn-service.exe windows-service` as an
//! own-process service running as LocalSystem (`packaging/windows`). The
//! Service Control Manager starts the dispatcher, which calls
//! [`service_main`] on a new thread.
//!
//! Order matters: the first pipe instance is created (with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`) **before** the service reports Running, so
//! a squatted pipe name becomes a start failure visible to the installer.
//!
//! The service also asks the Service Control Manager to apply the installer's
//! recovery actions when it stops with an error, not only when it crashes, so
//! a failed pipe or startup restarts it like a crash does.
//!
//! A resume from sleep makes every session and the standing guard run their
//! full check at once, as a network change does; the periodic checks remain.
//!
//! Stop and pre-shutdown stop accepting requests, end in-flight ones, and let
//! the executor cancel and reconcile its work. They do not release traffic
//! protection: as on Linux, only an explicit Disconnect or "Restore
//! networking" does. The retained filters then keep the machine blocked until
//! the restarted service (or the installer's restore step) releases them.

use super::{
    SERVICE_NAME, installation,
    openvpn::{Libraries, WindowsOpenVpn},
    pipe, ras,
    remote::{self, WindowsRemote},
    store::{self, Journal, Record, Startup},
    tunnel::WindowsTunnel,
    wfp,
};
use crate::{
    Availability, Controller, SHARED_OWNER, engaged, executor::Executor, hosts_windows,
    remote_access_windows::openconnect::Unfit,
};
use mastervpn_core::{
    connection::ConnectionManager,
    model::{Protocol, UnavailableProtocol, UnavailableReason},
};
use std::{convert::Infallible, error::Error, ffi::OsString, io, sync::Arc, time::Duration};
use tokio::sync::watch;
use windows_service::{
    define_windows_service,
    service::{
        PowerEventParam, ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode,
        ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};

define_windows_service!(ffi_service_main, service_main);

/// Blocks until the service stops. Fails immediately when the process was not
/// started by the Service Control Manager.
pub fn run_dispatcher() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    // A service has no console, so records go to the Event Log, to
    // `service.log` once the data directory is ready (see `run_service`) and
    // to the log buffer always.
    if let Err(error) = run_service() {
        crate::log_error!("service", "The service stopped with an error: {error}");
    }
}

/// The executor a recovered session goes back to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    WireGuard,
    OpenVpn,
    Remote,
}

/// Between attempts to remove a hosts line that stayed.
const UNPIN_PAUSE: Duration = Duration::from_secs(60);

/// What an earlier run left.
enum Left {
    Nothing,
    /// No session, but perhaps its hosts line. The record is kept until that is
    /// gone.
    HostsLine(Option<Record>),
    /// The session's manager and the engine that owned it.
    Session(Owner, Box<ConnectionManager>),
}

/// Applies the retained-filter policy at start.
fn recover(journal: &Journal) -> Result<Left, Box<dyn Error>> {
    // An IKEv2, L2TP, PPTP or SSTP connection lives in Windows' connection manager
    // and outlives this service, as the filters do.
    let dialled = remote::dialled();
    let retained = wfp::retained()? || dialled;
    let startup = Startup::decide(retained, journal.read());
    let record = match startup {
        Startup::Idle => {
            // The hosts line goes last, so any error may mean that it stays.
            let removed = remote::remove_leftovers();
            // Direct routes learned before a crash, when no guard remains.
            super::names::remove_owned(&store::directory_path())?;
            store::set_session_flag(false)?;
            if let Err(error) = removed {
                crate::log_warn!(
                    "service",
                    "Removing an earlier IKEv2, L2TP, PPTP or SSTP phonebook or hosts entry failed; the hosts entry is tried again: {error}"
                );
                return Ok(Left::HostsLine(journal.read().ok().flatten()));
            }
            journal.clear()?;
            return Ok(Left::Nothing);
        }
        Startup::Recover(record) => record,
        Startup::Orphan => {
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
    store::set_session_flag(true)?;
    // Also of a connection of Windows' that is still up: the session counts as
    // failed, so nothing would notice its interface going. Disconnect hangs up.
    // Nothing here would try it again, so the start fails: Windows starts the
    // service anew, and what the filters block stays blocked meanwhile.
    wfp::revoke_left().map_err(|error| {
        format!("The permits an earlier run left could not be withdrawn: {error}")
    })?;
    if dialled {
        crate::log_warn!(
            "guard",
            "The earlier run's IKEv2, L2TP, PPTP or SSTP connection is still up. Its traffic is blocked until Disconnect ends it."
        );
    }
    let owner = match record.protocol() {
        _ if dialled => Owner::Remote,
        Protocol::OpenVPN => Owner::OpenVpn,
        Protocol::WireGuard => Owner::WireGuard,
        _ => Owner::Remote,
    };
    Ok(Left::Session(
        owner,
        Box::new(record.manager(SHARED_OWNER)?),
    ))
}

/// Forgets the session of `kept` once its hosts line is gone.
fn forget_kept(journal: &Journal, kept: &Option<Record>) {
    crate::log_info!("service", "No earlier session's hosts entry is left.");
    // A session since then has written its own record.
    if journal.read().ok().flatten() == *kept
        && let Err(error) = journal.clear()
    {
        crate::log_warn!(
            "service",
            "An ended session's record could not be removed: {error}"
        );
    }
}

fn report(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    accept: ServiceControlAccept,
    exit: u32,
) -> windows_service::Result<()> {
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    })
}

/// Library loads without explicit search flags, Windows' own included, then
/// search System32 only, never the working directory or `PATH`.
/// [`super::dll`] and WireGuardNT pass their own flags.
fn restrict_library_search() -> io::Result<()> {
    // SAFETY: takes only flags.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Makes a stop with a non-zero exit code count as a failure for the recovery
/// actions. LocalSystem holds SERVICE_CHANGE_CONFIG on its own service through
/// the Administrators group under the default service DACL (API inference).
fn restart_on_error() -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG)?;
    service.set_failure_actions_on_non_crash_failures(true)
}

/// Windows sends `ResumeAutomatic` on every wake, then `ResumeSuspend` once a
/// user is there; both ask for a check, as the network may only be back by the
/// second.
fn resumed(event: &PowerEventParam) -> bool {
    matches!(
        event,
        PowerEventParam::ResumeAutomatic
            | PowerEventParam::ResumeSuspend
            | PowerEventParam::ResumeCritical
    )
}

/// Protocols whose engine is installed but was not loaded.
fn not_loaded(protocols: &[Protocol]) -> Vec<UnavailableProtocol> {
    let unavailable = |protocol: &Protocol| UnavailableProtocol {
        protocol: protocol.clone(),
        reason: UnavailableReason::EngineNotLoaded,
    };
    protocols.iter().map(unavailable).collect()
}

/// `trusted`: the service runs from its own closed directory.
fn remote_protocols(trusted: bool) -> Availability {
    const HELPED: [Protocol; 3] = [
        Protocol::AnyConnect,
        Protocol::GlobalProtect,
        Protocol::Fortinet,
    ];
    // RAS is part of Windows: its protocols need no file of ours.
    let mut remote = Availability {
        available: vec![
            Protocol::IKEv2,
            Protocol::L2TP,
            Protocol::PPTP,
            Protocol::SSTP,
        ],
        unavailable: Vec::new(),
    };
    if !trusted {
        remote.unavailable = not_loaded(&remote.available);
        remote.unavailable.extend(not_loaded(&HELPED));
        remote.available.clear();
        return remote;
    }
    match super::openconnect::check_installed() {
        Ok(()) => remote.available.extend(HELPED),
        Err(unfit) => {
            crate::log_warn!("service", "{unfit}");
            let reason = match unfit {
                Unfit::Missing => UnavailableReason::NotInBuild,
                _ => UnavailableReason::EngineNotLoaded,
            };
            remote
                .unavailable
                .extend(HELPED.map(|protocol| UnavailableProtocol {
                    protocol,
                    reason: reason.clone(),
                }));
        }
    }
    remote
}

fn run_service() -> Result<(), Box<dyn Error>> {
    super::event_log::start();
    // Both are logged once the log file is open.
    let library_search = restrict_library_search();
    let recovery = restart_on_error();
    let (stop, stopped) = watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Preshutdown => {
            let _ = stop.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(event) => {
            if resumed(&event) {
                crate::log_info!(
                    "service",
                    "The computer resumed from sleep; checking traffic protection."
                );
                super::changes::notify_resume();
                super::lockdown::check_now();
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE_NAME, handler)?;
    report(
        &status,
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
    )?;

    let result = (|| -> Result<(), Box<dyn Error>> {
        let (directory, moved) = store::ensure_directory()?;
        if let Err(error) = crate::logging::log_to_file(&directory.join("service.log")) {
            crate::log_warn!("service", "The log file is unavailable: {error}");
        }
        for path in moved {
            crate::log_warn!(
                "service",
                "Moved an untrusted object to {}.",
                path.display()
            );
        }
        if let Err(error) = &library_search {
            crate::log_warn!("service", "Restricting the library search failed: {error}");
        }
        if let Err(error) = &recovery {
            crate::log_warn!(
                "service",
                "Enabling restart after an error stop failed: {error}"
            );
        }
        // A service has no console: without this a panic in a task vanishes.
        std::panic::set_hook(Box::new(|info| {
            crate::log_error!("service", "Panic: {info}");
        }));
        crate::log_info!(
            "service",
            "Starting version {}, IPC protocol {}.",
            env!("CARGO_PKG_VERSION"),
            mastervpn_ipc::PROTOCOL_VERSION
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            // First: a pass left by a crashed run must not outlive it.
            super::lockdown::start(directory.clone());
            super::sign_in::remove_left().await?;
            // It ends with this service, and must not outlive a crash either.
            if let Err(error) = super::openconnect::stop_service() {
                crate::log_warn!("service", "An earlier OpenConnect helper did not stop: {error}");
            }
            let journal = Journal::in_directory(&directory);
            let left = recover(&journal)?;
            // Otherwise the service offers no protocol and loads nothing, but
            // still ends an earlier session and keeps lockdown.
            let trusted = installation::check_service()
                .inspect_err(|error| {
                    crate::log_error!(
                        "service",
                        "No connection is possible: {error}. Install MasterVPN again."
                    );
                })
                .is_ok();
            // OpenVPN is offered only when its engine and Wintun load; the
            // service and WireGuard run without them.
            let (libraries, unavailable) = if trusted {
                match Libraries::load() {
                    Ok(libraries) => (Some(libraries), Vec::new()),
                    Err(error) => {
                        crate::log_warn!("service", "OpenVPN is unavailable: {error}");
                        // The installer always carries both libraries.
                        (None, not_loaded(&[Protocol::OpenVPN]))
                    }
                }
            } else {
                (None, not_loaded(&[Protocol::WireGuard, Protocol::OpenVPN]))
            };
            // A retained session goes back to the engine that owned it; any
            // executor's Disconnect releases the same filters.
            let idle = ConnectionManager::default;
            let mut kept = None;
            let (wireguard_manager, openvpn_manager, remote_manager) = match left {
                Left::Session(Owner::OpenVpn, manager) if libraries.is_some() => {
                    (idle(), *manager, idle())
                }
                Left::Session(owner, manager) if owner == Owner::Remote || !trusted => {
                    (idle(), idle(), *manager)
                }
                Left::Session(_, manager) => (*manager, idle(), idle()),
                Left::Nothing => (idle(), idle(), idle()),
                Left::HostsLine(record) => {
                    kept = Some(record);
                    (idle(), idle(), idle())
                }
            };
            let (handle, executor) = Executor::with_manager(
                SHARED_OWNER,
                WindowsTunnel::new(Some(Journal::in_directory(&directory))),
                wireguard_manager,
            )
            .map_err(|_| "The connection executor could not start.")?;
            let openvpn = match libraries {
                Some(libraries) => Some(
                    Executor::with_manager(
                        SHARED_OWNER,
                        WindowsOpenVpn::new(libraries, Some(Journal::in_directory(&directory))),
                        openvpn_manager,
                    )
                    .map_err(|_| "The OpenVPN executor could not start.")?,
                ),
                None => None,
            };
            let (remote_handle, remote_executor) = Executor::with_manager(
                SHARED_OWNER,
                WindowsRemote::new(Some(Journal::in_directory(&directory))),
                remote_manager,
            )
            .map_err(|_| "The IKEv2, L2TP, PPTP and SSTP executor could not start.")?;
            let pinning = remote_handle.snapshots.clone();
            // Shared access, like the packaged Linux `serve-network`.
            let mut controller = Controller::shared(pipe::authorize);
            controller.networks.wireguard = trusted.then_some(handle);
controller.networks.changes = Some(crate::changes::NetworkCounter::start());
            let openvpn_executor = openvpn.map(|(handle, executor)| {
                controller.networks.openvpn = Some(handle);
                executor
            });
            controller.networks.remote = Some(remote_handle);
            controller.networks.remote_protocols =
                crate::RemoteProtocols::Fixed(remote_protocols(trusted));
            controller.networks.unavailable = unavailable;
            let connect = controller.networks.connect.clone();
            let unpin_kept = async {
                if let Some(kept) = kept {
                    let engaged = || engaged(&pinning.borrow());
                    hosts_windows::unpin_later(UNPIN_PAUSE, &connect, engaged, ras::unpin_hosts)
                        .await;
                    forget_kept(&journal, &kept);
                }
                std::future::pending::<Infallible>().await
            };
            let listener = pipe::bind()?;
            report(
                &status,
                ServiceState::Running,
                ServiceControlAccept::STOP
                    | ServiceControlAccept::PRESHUTDOWN
                    | ServiceControlAccept::POWER_EVENT,
                0,
            )?;
            // The tunnel's native handles are not Send, so both run on this
            // task. Serving ends the controller (its last handle to the
            // executor), which then cancels and reconciles before returning.
            let openvpn_stopped = async move {
                match openvpn_executor {
                    Some(executor) => executor.run_with_network_changes().await.cleanup_required,
                    None => false,
                }
            };
            let served = async {
                tokio::select! {
                    served = pipe::serve(Arc::new(controller), listener, stopped) => served,
                    never = unpin_kept => match never {},
                }
            };
            let (served, stopped_with, openvpn_cleanup, remote_stopped) = tokio::join!(
                served,
                executor.run_with_network_changes(),
                openvpn_stopped,
                remote_executor.run_with_network_changes()
            );
            if stopped_with.cleanup_required || openvpn_cleanup || remote_stopped.cleanup_required
            {
                crate::log_warn!(
                    "service",
                    "Stopping with traffic protection retained; Disconnect after the service starts again."
                );
            }
            served?;
            Ok::<_, Box<dyn Error>>(())
        })
    })();
    if let Err(error) = &result {
        crate::log_error!("service", "Startup or serving failed: {error}");
    }
    super::event_log::finish();

    // ERROR_SERVICE_SPECIFIC_ERROR would need a ServiceSpecific code; a plain
    // generic failure (ERROR_GEN_FAILURE, 31) is enough for the SCM's
    // recovery actions to restart the service (see `restart_on_error`).
    let exit = if result.is_ok() { 0 } else { 31 };
    report(
        &status,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit,
    )?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_resume_asks_for_a_check() {
        for event in [
            PowerEventParam::ResumeAutomatic,
            PowerEventParam::ResumeSuspend,
            PowerEventParam::ResumeCritical,
        ] {
            assert!(resumed(&event));
        }
        for event in [
            PowerEventParam::Suspend,
            PowerEventParam::PowerStatusChange,
            PowerEventParam::BatteryLow,
        ] {
            assert!(!resumed(&event));
        }
    }

    #[test]
    fn outside_its_directory_the_service_offers_no_protocol() {
        let offered = remote_protocols(false);
        assert!(offered.available.is_empty());
        assert_eq!(offered.unavailable.len(), 7);
    }
}
