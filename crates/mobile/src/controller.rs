//! The one controller of a phone's process, on a runtime of its own: it keeps
//! running while the app has no window.
use mastervpn_ipc::{client::ClientError, in_process::Handler};
use mastervpn_service::{Controller, mobile::TunnelHost};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use tokio::runtime::{Builder, Runtime};

/// Packets, timers and the state machine; calls to the system have threads of
/// their own.
const WORKERS: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("The VPN controller has no threads to run on: {0}")]
    Runtime(#[from] std::io::Error),
    #[error("{0}")]
    Controller(&'static str),
}

pub struct PhoneController {
    runtime: Runtime,
    controller: Arc<Controller>,
}

static CONTROLLER: OnceLock<PhoneController> = OnceLock::new();

/// The controller, started on the first call; a later `host` is dropped.
pub fn start(host: impl TunnelHost) -> Result<&'static PhoneController, StartError> {
    static STARTING: Mutex<()> = Mutex::new(());
    let _one = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(started) = running() {
        return Ok(started);
    }
    let runtime = Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .thread_name("vpn-controller")
        .enable_all()
        .build()?;
    let controller = {
        let _inside = runtime.enter();
        Controller::in_app(Arc::new(host)).map_err(StartError::Controller)?
    };
    Ok(CONTROLLER.get_or_init(|| PhoneController {
        runtime,
        controller: Arc::new(controller),
    }))
}

/// `None` before [`start`].
pub fn running() -> Option<&'static PhoneController> {
    CONTROLLER.get()
}

impl PhoneController {
    /// For `mastervpn_ipc::in_process::install`. A command goes on when its
    /// caller stops waiting, as one sent over a desktop's socket does.
    pub fn handler(&'static self) -> Handler {
        Arc::new(move |command| {
            let controller = self.controller.clone();
            let answer = self
                .runtime
                .spawn(async move { controller.handle_in_app(command).await });
            Box::pin(async move {
                match answer.await {
                    Ok(answer) => answer.map_err(ClientError::from),
                    // It panicked.
                    Err(_) => Err(ClientError::InvalidResponse),
                }
            })
        })
    }

    pub fn vpn_revoked(&self) {
        self.controller.vpn_revoked();
    }

    pub fn network_changed(&self) {
        self.controller.network_changed();
    }
}
