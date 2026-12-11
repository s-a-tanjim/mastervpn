//! Windows service entry point. UNVERIFIED: see the module root.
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
//! Stop and pre-shutdown only stop accepting requests. They do not release
//! traffic protection: on Linux an explicit Disconnect or "Restore
//! networking" releases it, never a service stop. Once the tunnel adapter is
//! wired (see `tunnel.rs`) a stop must also cancel the executor and wait for
//! it, as the Linux controller does on SIGTERM.

use super::{SERVICE_NAME, pipe};
use crate::Controller;
use std::{error::Error, ffi::OsString, sync::Arc, time::Duration};
use tokio::sync::watch;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

define_windows_service!(ffi_service_main, service_main);

/// Blocks until the service stops. Fails immediately when the process was not
/// started by the Service Control Manager.
pub fn run_dispatcher() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    // A service has no console; stderr is discarded. Event Log reporting is
    // future work (docs/windows.md), so failures surface only as the exit code.
    let _ = run_service();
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

fn run_service() -> Result<(), Box<dyn Error>> {
    let (stop, stopped) = watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Preshutdown => {
            let _ = stop.send(true);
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
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        // Shared access, like the packaged Linux `serve-network`.
        let controller = Arc::new(Controller::shared(pipe::authorize));
        runtime.block_on(async {
            let listener = pipe::bind()?;
            report(
                &status,
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN,
                0,
            )?;
            pipe::serve(controller, listener, stopped).await?;
            Ok::<_, Box<dyn Error>>(())
        })
    })();

    // ERROR_SERVICE_SPECIFIC_ERROR would need a ServiceSpecific code; a plain
    // generic failure (ERROR_GEN_FAILURE, 31) is enough for the SCM's
    // recovery actions to restart the service.
    let exit = if result.is_ok() { 0 } else { 31 };
    report(
        &status,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit,
    )?;
    result
}
