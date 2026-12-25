//! The controller of a phone app runs inside the app (iOS: inside its tunnel
//! extension), so there is no socket to reach it through: the app installs a
//! function once, and [`crate::client`] calls it.
//!
//! Elsewhere the feature `in-process` builds this module for its tests;
//! [`crate::client`] keeps using the socket or pipe there.
#![cfg_attr(not(any(target_os = "android", target_os = "ios")), allow(dead_code))]
use crate::{Command, Reply, client::ClientError};
use std::{
    pin::Pin,
    sync::{Arc, OnceLock},
};

/// What the client waits for. Dropped unfinished once the reply is overdue.
pub type Exchange = Pin<Box<dyn Future<Output = Result<Reply, ClientError>> + Send>>;
/// Carries one command to the controller.
pub type Handler = Arc<dyn Fn(Command) -> Exchange + Send + Sync>;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("The controller of this app is already installed.")]
pub struct AlreadyInstalled;

static HANDLER: OnceLock<Handler> = OnceLock::new();

/// Sets the handler for the life of the process. Nothing can replace it: it
/// is handed profiles with their keys.
pub fn install(handler: Handler) -> Result<(), AlreadyInstalled> {
    HANDLER.set(handler).map_err(|_| AlreadyInstalled)
}

pub(crate) async fn exchange(command: Command) -> Result<Reply, ClientError> {
    dispatch(HANDLER.get(), command).await
}

async fn dispatch(handler: Option<&Handler>, command: Command) -> Result<Reply, ClientError> {
    let handler = handler.ok_or(ClientError::UnsupportedPlatform)?;
    let limit = crate::client::deadline(&command);
    tokio::time::timeout(limit, handler(command))
        .await
        .map_err(|_| ClientError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    fn answering(reply: fn(Command) -> Result<Reply, ClientError>) -> Handler {
        Arc::new(move |command| Box::pin(async move { reply(command) }))
    }

    #[tokio::test]
    async fn without_a_handler_the_platform_is_unsupported() {
        assert!(matches!(
            dispatch(None, Command::Status {}).await,
            Err(ClientError::UnsupportedPlatform)
        ));
    }

    #[tokio::test]
    async fn the_handler_gets_the_command_and_its_answer_comes_back() {
        let handler = answering(|command| match command {
            Command::Logs { after: Some(7) } => Ok(Reply::Logs(
                mastervpn_core::logs::LogBuffer::default().read(None),
            )),
            _ => Err(ErrorCode::Busy.into()),
        });
        assert!(matches!(
            dispatch(Some(&handler), Command::Logs { after: Some(7) }).await,
            Ok(Reply::Logs(_))
        ));
        assert!(matches!(
            dispatch(Some(&handler), Command::Status {}).await,
            Err(ClientError::Busy)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn an_overdue_reply_ends_with_the_deadline_the_socket_has() {
        let handler: Handler = Arc::new(|_| Box::pin(std::future::pending()));
        let started = tokio::time::Instant::now();
        assert!(matches!(
            dispatch(Some(&handler), Command::Status {}).await,
            Err(ClientError::Timeout)
        ));
        assert_eq!(
            started.elapsed().as_secs(),
            crate::client::deadline(&Command::Status {}).as_secs()
        );
    }

    /// The only test that touches the process-wide handler.
    #[tokio::test]
    async fn a_second_handler_is_refused_and_the_first_stays() {
        assert!(matches!(
            exchange(Command::Status {}).await,
            Err(ClientError::UnsupportedPlatform)
        ));
        install(answering(|_| Err(ClientError::Busy))).unwrap();
        assert_eq!(
            install(answering(|_| Err(ClientError::Locked))),
            Err(AlreadyInstalled)
        );
        assert!(matches!(
            exchange(Command::Status {}).await,
            Err(ClientError::Busy)
        ));
    }
}
