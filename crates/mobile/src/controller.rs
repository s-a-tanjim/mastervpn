//! The one controller of a phone's process, on a runtime of its own: it keeps
//! running while the app has no window. On iOS that process is the tunnel
//! extension's.
#[cfg(target_os = "ios")]
use mastervpn_ipc::Command;
#[cfg(target_os = "android")]
use mastervpn_ipc::{client::ClientError, in_process::Handler};
use mastervpn_service::{Controller, mobile::TunnelHost};
#[cfg(target_os = "ios")]
use std::pin::Pin;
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
    #[cfg(target_os = "ios")]
    #[error("The last VPN session has not ended yet. Connect again.")]
    LeftoverSession,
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
        let controller = Controller::in_app(Arc::new(host)).map_err(StartError::Controller)?;
        #[cfg(target_os = "android")]
        controller.on_session_change(crate::android::system_start::wake);
        controller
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
    /// Runs `work` on this thread, with the threads and timers of the controller.
    #[cfg(target_os = "ios")]
    pub(crate) fn block_on<T>(&self, work: impl Future<Output = T>) -> T {
        self.runtime.block_on(work)
    }

    #[cfg(target_os = "ios")]
    pub(crate) fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        self.runtime.spawn(work);
    }

    /// Calls `listener` whenever a session comes to another phase.
    #[cfg(target_os = "ios")]
    pub(crate) fn on_session_change(&self, listener: impl Fn() + Send + Sync + 'static) {
        let _inside = self.runtime.enter();
        self.controller.on_session_change(listener);
    }

    #[cfg(target_os = "ios")]
    pub(crate) async fn answer(&self, request: mastervpn_ipc::Request) -> mastervpn_ipc::Response {
        self.controller.answer_in_app(request).await
    }

    /// The controller, as [`crate::lifetime`] asks it.
    #[cfg(target_os = "ios")]
    pub(crate) fn ask(&self) -> impl Fn(Command) -> Pin<Box<dyn crate::lifetime::Answer>> + use<> {
        let controller = self.controller.clone();
        move |command| {
            let controller = controller.clone();
            Box::pin(async move { controller.handle_in_app(command).await })
        }
    }

    /// For `mastervpn_ipc::in_process::install`. A command goes on when its
    /// caller stops waiting, as one sent over a desktop's socket does.
    #[cfg(target_os = "android")]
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

    #[cfg(target_os = "android")]
    pub fn vpn_revoked(&self) {
        self.controller.vpn_revoked();
    }

    pub fn network_changed(&self) {
        self.controller.network_changed();
    }
}
