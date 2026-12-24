//! Named-pipe transport for the controller.
//!
//! Same envelope as the Linux socket: one request per connection, a four-byte
//! big-endian length, then UTF-8 JSON ([`mastervpn_ipc::frame`]). Limits match
//! the Linux controller: requests are limited by what the controller accepts
//! (16 KiB for Status-only, 2 MiB with networking) and to 16 KiB for a caller
//! that may only read Status, at most 16 requests in flight (8 per user, 4
//! kept for LocalSystem, see [`crate::slots`]), one second for the length
//! header and a five second deadline per connection.
//!
//! Pipe security:
//!
//! - DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)`: LocalSystem and
//!   Administrators full control; interactive users read/write **data only**.
//!   Do not grant `GW` to users: on a pipe `FILE_APPEND_DATA` is
//!   `FILE_CREATE_PIPE_INSTANCE`, which would let any user add a server
//!   instance and impersonate the service to other clients. `0x12018b` is
//!   `FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES` (the last
//!   for `SetNamedPipeHandleState` on the client side).
//! - The name lies under `ProtectedPrefix\Administrators`, where only
//!   Administrators and LocalSystem can create a pipe, so an ordinary user
//!   cannot create it before the service starts.
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance: if anyone already
//!   created the pipe, the service refuses to start instead of sharing the
//!   name with a squatter.
//! - Only [`MAX_ACTIVE`] + 1 instances exist: a connection is accepted only
//!   while a request slot is free, so no caller can exhaust the instances.
//! - `PIPE_REJECT_REMOTE_CLIENTS`: no SMB access.
//!
//! Authorization happens per connection from the client's token
//! ([`super::identity`]) and is handed to the shared [`Controller`] through a
//! task-local, because [`crate::Authorize`] is a plain function pointer.

use super::{
    PIPE_NAME,
    authorization::{self, Decision, LOCAL_SYSTEM_SID},
    identity,
};
use crate::{Controller, Peer, slots::Slots};
use mastervpn_ipc::{Request, frame};
use std::{ffi::c_void, future::Future, io, pin::Pin, ptr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions},
    sync::{Semaphore, watch},
    task::JoinSet,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
};

const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)";
const MAX_ACTIVE: usize = 16;
const DEADLINE: Duration = Duration::from_secs(5);
/// The four-byte header must arrive within this: until then the caller is
/// unidentified and its connection counts against no user.
const HEADER_DEADLINE: Duration = Duration::from_secs(1);
/// Between attempts to create the next listening instance.
const CREATE_RETRY: Duration = Duration::from_millis(250);

tokio::task_local! {
    /// The decision for the connection whose request is being handled.
    static DECISION: Decision;
}

/// [`crate::Authorize`] for the Windows controller. Reads the decision that
/// [`handle`] computed from the client's token; outside that scope it refuses.
pub fn authorize(_peer: Peer) -> Pin<Box<dyn Future<Output = bool> + Send>> {
    let allowed = DECISION
        .try_with(|decision| *decision == Decision::Control)
        .unwrap_or(false);
    Box::pin(async move { allowed })
}

/// Owned security descriptor from `ConvertStringSecurityDescriptor...`.
pub struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(super) fn raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    pub(super) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; the OS allocates `descriptor`.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0) };
    }
}

fn create(descriptor: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .pipe_mode(PipeMode::Byte)
        .access_inbound(true)
        .access_outbound(true)
        .max_instances(MAX_ACTIVE + 1)
        .in_buffer_size(frame::MAX_STATUS_BYTES as u32)
        .out_buffer_size(frame::MAX_STATUS_BYTES as u32);
    // SAFETY: `attributes` and the descriptor it points to outlive the call.
    unsafe {
        options.create_with_security_attributes_raw(
            PIPE_NAME,
            (&mut attributes as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
        )
    }
}

/// Create the first pipe instance. Call before reporting the service as
/// running so that a squatted name is a start failure.
pub fn bind() -> io::Result<(NamedPipeServer, Descriptor)> {
    let descriptor = Descriptor::from_sddl(PIPE_SDDL)?;
    let server = create(&descriptor, true)?;
    Ok((server, descriptor))
}

/// Serves until `shutdown`, then ends every in-flight request and drops the
/// controller, so the executor behind it can finish and reconcile.
pub async fn serve(
    controller: Arc<Controller>,
    (mut server, descriptor): (NamedPipeServer, Descriptor),
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let active = Arc::new(Semaphore::new(MAX_ACTIVE));
    let slots = Slots::default();
    let mut tasks = JoinSet::new();
    'serve: loop {
        // Reap finished requests so the set stays small.
        while tasks.try_join_next().is_some() {}
        // Listen only while a request may start: the instances in use never
        // exceed MAX_ACTIVE plus this listening one.
        let permit = tokio::select! {
            permit = active.clone().acquire_owned() => permit,
            _ = shutdown.changed() => break,
        };
        let Ok(permit) = permit else { break };
        let connected = tokio::select! {
            connected = server.connect() => connected,
            _ = shutdown.changed() => break,
        };
        // Replace the listening instance before serving the connected one. A
        // failure must not end the service: retry until it succeeds.
        let mut logged = false;
        let next = loop {
            match create(&descriptor, false) {
                Ok(next) => break next,
                Err(error) => {
                    if !logged {
                        crate::log_warn!(
                            "request",
                            "The next pipe instance could not be created; retrying: {error}"
                        );
                        logged = true;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(CREATE_RETRY) => {}
                        _ = shutdown.changed() => break 'serve,
                    }
                }
            }
        };
        let client = std::mem::replace(&mut server, next);
        if connected.is_err() {
            // A client that vanished between connect and accept (for example
            // ERROR_NO_DATA) must not stop the server; drop that instance.
            drop(client);
            continue;
        }
        let controller = controller.clone();
        let slots = slots.clone();
        tasks.spawn(async move {
            let _permit = permit;
            match tokio::time::timeout(DEADLINE, handle(&controller, &slots, client)).await {
                Err(_) => {
                    crate::log_warn!("request", "A request exceeded its five second deadline.");
                }
                Ok(Err(error)) => {
                    crate::log_warn!("request", "A request ended without a reply: {error}");
                }
                Ok(Ok(())) => {}
            }
        });
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn handle(
    controller: &Controller,
    slots: &Slots<String>,
    mut pipe: NamedPipeServer,
) -> Result<(), frame::FrameError> {
    let mut header = [0; 4];
    tokio::time::timeout(HEADER_DEADLINE, pipe.read_exact(&mut header))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let length = frame::checked_length(header)?;
    // Decide before reading the body. A client without an identifiable token
    // is dropped, like a Linux peer without credentials.
    let caller = identity::identify(&pipe)?;
    let user = caller.facts.user_sid.clone();
    let privileged = user == LOCAL_SYSTEM_SID;
    // Over its user's share: close without reading, as the Linux server does.
    let Some(_slot) = slots.take(user, privileged) else {
        return Ok(());
    };
    let decision = authorization::decide(&caller.facts, identity::console().as_ref());
    if length > controller.request_limit()
        || (decision == Decision::StatusOnly && length > frame::MAX_STATUS_BYTES)
    {
        return Err(frame::FrameError::TooLarge);
    }
    let mut body = zeroize::Zeroizing::new(vec![0; length]);
    pipe.read_exact(&mut body).await?;
    let request: Request = frame::decode(&body)?;
    let peer = Peer {
        uid: caller.rid,
        account: crate::Account::Sid(caller.sid),
        pid: Some(caller.pid),
    };
    let response = DECISION
        .scope(decision, controller.handle_peer(peer, request))
        .await;
    if let Err(error) = frame::write(&mut pipe, &response).await {
        // The envelope hides why: say whether the reply itself would not encode.
        if let Err(cause) = serde_json::to_vec(&response) {
            crate::log_error!("request", "The reply could not be encoded: {cause}");
        } else {
            crate::log_warn!("request", "The reply could not be written: {error}");
        }
        return Err(error);
    }
    pipe.flush().await?;
    // `DisconnectNamedPipe` discards what the client has not read yet, and
    // tokio's flush does not wait for the client: a reply larger than the pipe
    // buffer (about 4 KiB) was cut off. The client closes its end after it has
    // read the reply, which ends this read; the connection deadline bounds it.
    let mut closed = [0u8; 1];
    let _ = pipe.read(&mut closed).await;
    let _ = pipe.disconnect();
    Ok(())
}
