//! Wake-up channels shared by the platforms' change monitors.
use tokio::sync::watch;

/// Closing a source wakes once; it must not create a busy loop or stop polling.
pub(crate) async fn changed(changes: &mut Option<watch::Receiver<()>>) {
    if let Some(receiver) = changes {
        if receiver.changed().await.is_err() || receiver.has_changed().is_err() {
            *changes = None;
        }
    } else {
        std::future::pending::<()>().await;
    }
}
