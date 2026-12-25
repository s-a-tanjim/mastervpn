//! The way to the controller on iOS: it runs in the tunnel extension, and only
//! while a session needs it. Each command goes there as the JSON of a desktop's
//! socket. UNVERIFIED on a device.
use mastervpn_ipc::{
    Command, ErrorCode, PROTOCOL_VERSION, Reply, Request,
    client::{ClientError, decode_reply},
    frame,
    in_process::Handler,
};
use mastervpn_mobile::ios::{LastSession, answer_without_controller};
use std::sync::Arc;
use tauri_plugin_mastervpn::{Answer, Exchange};
use zeroize::Zeroizing;

/// The one request of an exchange, as on a desktop's connection.
const REQUEST: u64 = 1;

pub(super) fn handler() -> Handler {
    Arc::new(|command| Box::pin(exchange(command)))
}

/// What the window shows once the extension is gone.
static LAST: LastSession = LastSession::none();

/// What a command means here beyond the message it is.
enum Asked {
    /// Starts the extension.
    Connect {
        profile_id: String,
        profile_revision: u32,
    },
    /// Stops the extension even if it does not answer.
    Disconnect,
    Status,
    Else,
}

impl Asked {
    fn by(command: &Command) -> Self {
        match command {
            Command::Connect {
                profile_id,
                profile_revision,
                ..
            }
            | Command::ConnectOpenVpn {
                profile_id,
                profile_revision,
                ..
            }
            | Command::ConnectRemoteAccess {
                profile_id,
                profile_revision,
                ..
            } => Self::Connect {
                profile_id: profile_id.clone(),
                profile_revision: *profile_revision,
            },
            Command::Disconnect { .. } => Self::Disconnect,
            Command::Status {} => Self::Status,
            _ => Self::Else,
        }
    }
}

async fn exchange(command: Command) -> Result<Reply, ClientError> {
    let limit = if matches!(command, Command::Logs { .. }) {
        frame::MAX_LOG_BYTES
    } else {
        frame::MAX_REPLY_BYTES
    };
    let without_extension = answer_without_controller(&command);
    let asked = Asked::by(&command);
    // How a start went is the answer to the first Status after it: iOS calls
    // it complete only when the session's settings are in force.
    let status = text(Command::Status {})?;
    let kind = match asked {
        Asked::Connect { .. } => Exchange::Start { status: &status },
        Asked::Disconnect => Exchange::Stop,
        Asked::Status | Asked::Else => Exchange::Message,
    };
    if matches!(asked, Asked::Connect { .. } | Asked::Disconnect) {
        LAST.forget();
    }
    let answer = tauri_plugin_mastervpn::exchange(&text(command)?, kind)
        .await
        .map_err(|_| ClientError::InvalidResponse)?;
    let shown = match (answer, asked) {
        (Answer::Reply(reply), _) => {
            let reply = decode_reply(reply.as_bytes(), limit, REQUEST)?;
            if let Reply::Status(status) = &reply {
                LAST.answered(&status.connection);
            }
            return Ok(reply);
        }
        (
            Answer::Ended(reason),
            Asked::Connect {
                profile_id,
                profile_revision,
            },
        ) => LAST
            .failed_start(profile_id, profile_revision, &reason)
            .ok_or_else(|| refusal(&reason))?,
        (Answer::Ended(reason), Asked::Status) => LAST.status(Some(&reason)),
        (Answer::NotRunning, Asked::Status) => LAST.status(None),
        _ => return without_extension.map_err(ClientError::from),
    };
    Ok(Reply::Status(Box::new(shown)))
}

/// The request of an exchange, as the controller reads it.
pub(super) fn text(command: Command) -> Result<Zeroizing<String>, ClientError> {
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: REQUEST,
        command,
    };
    serde_json::to_string(&request)
        .map(Zeroizing::new)
        .map_err(|_| ClientError::InvalidProfile)
}

/// Why the controller refused the request of a start: an [`ErrorCode`] by its
/// name.
fn refusal(code: &str) -> ClientError {
    serde_json::from_value::<ErrorCode>(code.into())
        .map_or(ClientError::InvalidResponse, ClientError::from)
}
