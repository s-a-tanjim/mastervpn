//! The way to the controller on iOS: it runs in the tunnel extension, and only
//! while a session needs it. Each command goes there as the JSON of a desktop's
//! socket. UNVERIFIED on a device.
use mastervpn_ipc::{
    Command, ErrorCode, PROTOCOL_VERSION, Reply, Request,
    client::{ClientError, decode_reply},
    frame,
    in_process::Handler,
};
use mastervpn_mobile::ios::answer_without_controller;
use std::sync::Arc;
use tauri_plugin_mastervpn::Answer;
use zeroize::Zeroizing;

/// The one request of an exchange, as on a desktop's connection.
const REQUEST: u64 = 1;

pub(super) fn handler() -> Handler {
    Arc::new(|command| Box::pin(exchange(command)))
}

async fn exchange(command: Command) -> Result<Reply, ClientError> {
    let limit = if matches!(command, Command::Logs { .. }) {
        frame::MAX_LOG_BYTES
    } else {
        frame::MAX_REPLY_BYTES
    };
    let without_extension = answer_without_controller(&command);
    // Only Connect starts the extension. How a start went is the answer to the
    // first Status after it.
    let status = matches!(command, Command::Connect { .. })
        .then(|| text(Command::Status {}))
        .transpose()?;
    let request = text(command)?;
    let answer = tauri_plugin_mastervpn::exchange(&request, status.as_ref().map(|text| &***text))
        .await
        .map_err(|_| ClientError::InvalidResponse)?;
    match answer {
        Answer::Reply(reply) => decode_reply(reply.as_bytes(), limit, REQUEST),
        Answer::Refused(code) => Err(refusal(&code)),
        Answer::NotRunning => without_extension.map_err(ClientError::from),
    }
}

fn text(command: Command) -> Result<Zeroizing<String>, ClientError> {
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: REQUEST,
        command,
    };
    serde_json::to_string(&request)
        .map(Zeroizing::new)
        .map_err(|_| ClientError::InvalidProfile)
}

/// Why the extension refused to start: an [`ErrorCode`] by its name.
fn refusal(code: &str) -> ClientError {
    serde_json::from_value::<ErrorCode>(code.into())
        .map_or(ClientError::InvalidResponse, ClientError::from)
}
