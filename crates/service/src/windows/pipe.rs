//! Named-pipe transport for the controller.
//!
//! Same envelope as the Linux socket: one request per connection, a four-byte
//! big-endian length, then UTF-8 JSON ([`mastervpn_ipc::frame`]). Limits match
//! the Linux controller: requests are limited by what the controller accepts
//! (16 KiB for Status-only, 2 MiB with networking) and to 16 KiB for a caller
//! that may only read Status, at most 16 connections served (8 per user, 4
//! kept for LocalSystem, see [`crate::slots`]), one second for the length
//! header and a five second deadline per connection.
//!
//! The pipe has a thread and a runtime of its own, so the executors' work does
//! not keep a client waiting for a listening instance. Nothing on that thread
//! waits for them: Status reads copies, lockdown's too, and a change of
//! lockdown runs on another thread.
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
//! - At most [`MAX_INSTANCES`] instances exist, and [`crate::pipe_windows`]
//!   keeps some of them listening: a connection over its user's share is closed
//!   before anything is read, so no caller can exhaust the instances.
//! - `PIPE_REJECT_REMOTE_CLIENTS`: no SMB access.
//!
//! Authorization happens per connection from the client's token
//! ([`super::identity`]) and is handed to the shared [`Controller`] through a
//! task-local, because [`crate::Authorize`] is a plain function pointer.

use super::{
    PIPE_NAME,
    authorization::{self, ConsoleFacts, Decision, LOCAL_SYSTEM_SID},
    identity,
};
use crate::{
    Controller, Peer,
    pipe_windows::{self, Instance, MAX_INSTANCES},
    slots::{MAX_CLIENTS, Rank, Slot},
};
use mastervpn_ipc::{Request, frame};
use std::{
    ffi::c_void,
    future::Future,
    io,
    pin::Pin,
    ptr,
    sync::{Arc, mpsc},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions},
    runtime::{Builder, Runtime},
    sync::{oneshot, watch},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
};

const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12018b;;;IU)";
const DEADLINE: Duration = Duration::from_secs(5);
/// The four-byte header must arrive within this, so a silent client does not
/// hold a slot for the whole request deadline.
const HEADER_DEADLINE: Duration = Duration::from_secs(1);
/// Windows' session manager must name the console user within this; otherwise
/// the caller may only read Status.
const CONSOLE_DEADLINE: Duration = Duration::from_secs(1);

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
        .max_instances(MAX_INSTANCES)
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

impl Instance for NamedPipeServer {
    fn connected(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        self.connect()
    }

    fn caller(&self) -> io::Result<pipe_windows::Caller> {
        let user = identity::connecting_user(self)?;
        Ok(pipe_windows::Caller {
            local_system: user == LOCAL_SYSTEM_SID,
            user,
        })
    }
}

/// The pipe, on the thread that will serve it.
pub struct Listener {
    work: oneshot::Sender<Work>,
    ended: oneshot::Receiver<()>,
}

struct Work {
    controller: Arc<Controller>,
    shutdown: watch::Receiver<bool>,
}

/// Create the first pipe instance. Call before reporting the service as
/// running so that a squatted name is a start failure.
pub fn bind() -> io::Result<Listener> {
    let (bound, binding) = mpsc::sync_channel(1);
    let (work, given) = oneshot::channel::<Work>();
    let (served, ended) = oneshot::channel();
    std::thread::Builder::new()
        .name("control-pipe".into())
        .spawn(move || {
            let (runtime, first, descriptor) = match bind_here() {
                Ok(parts) => parts,
                Err(error) => {
                    let _ = bound.send(Err(error));
                    return;
                }
            };
            let _ = bound.send(Ok(()));
            runtime.block_on(async {
                if let Ok(work) = given.await {
                    serve_here(work, first, &descriptor).await;
                }
            });
            // Does not wait for a console lookup that hangs.
            runtime.shutdown_background();
            let _ = served.send(());
        })?;
    binding
        .recv()
        .map_err(|_| io::Error::other("The control pipe's thread ended before it began."))??;
    Ok(Listener { work, ended })
}

fn bind_here() -> io::Result<(Runtime, NamedPipeServer, Descriptor)> {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(MAX_CLIENTS)
        .build()?;
    let descriptor = Descriptor::from_sddl(PIPE_SDDL)?;
    let first = {
        let _entered = runtime.enter();
        create(&descriptor, true)?
    };
    Ok((runtime, first, descriptor))
}

/// Serves until `shutdown`, then ends every in-flight request and drops the
/// controller, so the executor behind it can finish and reconcile.
pub async fn serve(
    controller: Arc<Controller>,
    listener: Listener,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let work = Work {
        controller,
        shutdown,
    };
    let ended = || io::Error::other("The control pipe's thread ended unexpectedly.");
    listener.work.send(work).map_err(|_| ended())?;
    listener.ended.await.map_err(|_| ended())
}

async fn serve_here(work: Work, first: NamedPipeServer, descriptor: &Descriptor) {
    let Work {
        controller,
        shutdown,
    } = work;
    pipe_windows::serve(
        first,
        || create(descriptor, false),
        |pipe, slot| serve_connection(controller.clone(), slot, pipe),
        shutdown,
    )
    .await;
}

async fn serve_connection(controller: Arc<Controller>, slot: Slot<String>, pipe: NamedPipeServer) {
    // Whom the token names, once it was read.
    let mut peer = None;
    let handled = handle(&controller, slot, &mut peer, pipe);
    let outcome = tokio::time::timeout(DEADLINE, handled).await;
    let caller = peer.map_or("an unidentified caller".into(), |peer: Peer| {
        format!("RID {}", peer.uid)
    });
    match outcome {
        Err(_) => controller.log_refusal_of(
            peer,
            format_args!("A request from {caller} exceeded its five second deadline."),
        ),
        Ok(Err(error)) => controller.log_refusal_of(
            peer,
            format_args!("A request from {caller} ended without a reply: {error}"),
        ),
        Ok(Ok(())) => {}
    }
}

/// `pipe` comes after `slot`, so it is closed first. `identified` becomes the
/// caller as soon as the token names one.
async fn handle(
    controller: &Controller,
    mut slot: Slot<String>,
    identified: &mut Option<Peer>,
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
    let peer = Peer {
        uid: caller.rid,
        account: crate::Account::Sid(caller.sid),
        pid: Some(caller.pid),
    };
    *identified = Some(peer);
    let user = caller.facts.user_sid.clone();
    // The token decides whose connection this is, if a program opened the pipe
    // while it impersonated somebody.
    let rank = if user == LOCAL_SYSTEM_SID {
        Rank::Privileged
    } else {
        Rank::Ordinary
    };
    if !slot.hand_over(user, rank) {
        return Ok(());
    }
    let console = if rank == Rank::Privileged {
        None // Not asked about LocalSystem.
    } else {
        console(controller, peer).await
    };
    let decision = authorization::decide(&caller.facts, console.as_ref());
    if length > controller.request_limit()
        || (decision == Decision::StatusOnly && length > frame::MAX_STATUS_BYTES)
    {
        return Err(frame::FrameError::TooLarge);
    }
    let mut body = zeroize::Zeroizing::new(vec![0; length]);
    pipe.read_exact(&mut body).await?;
    let request: Request = frame::decode(&body)?;
    let response = DECISION
        .scope(decision, controller.handle_peer(peer, request))
        .await;
    if let Err(error) = frame::write(&mut pipe, &response).await {
        // The envelope hides why: say whether the reply itself would not encode.
        if let Err(cause) = serde_json::to_vec(&response) {
            controller.log_refusal(
                peer,
                format_args!("The reply could not be encoded: {cause}"),
            );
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

/// [`identity::console`] asks another process of Windows, which may be slow.
async fn console(controller: &Controller, peer: Peer) -> Option<ConsoleFacts> {
    let lookup = tokio::task::spawn_blocking(identity::console);
    match tokio::time::timeout(CONSOLE_DEADLINE, lookup).await {
        Ok(found) => found.ok().flatten(),
        Err(_) => {
            controller.log_refusal(
                peer,
                format_args!("Windows did not name the console user in time."),
            );
            None
        }
    }
}
