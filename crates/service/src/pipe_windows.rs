//! How the control pipe takes connections: which instances listen, and who gets
//! a connection served. The pipe itself is `windows/pipe.rs`.
//!
//! A client can only open an instance that already listens, and Windows tells
//! it "busy" otherwise; there is no backlog as on a Unix socket. So several
//! listen at all times, and each is replaced as soon as a client has taken it.
//!
//! A connection takes nothing that users share before its caller is known. One
//! over its user's share is closed at once, before anything is read from it.
use crate::slots::{MAX_CLIENTS, Rank, Slot, Slots};
use std::{future::Future, io, time::Duration};
use tokio::{sync::watch, task::JoinSet};

/// Instances that wait for a client: as many can connect at the same moment, or
/// while the thread that serves the pipe is held up.
pub(crate) const LISTENING: usize = 4;
/// An instance that was dropped exists until Windows has ended its last read.
const CLOSING: usize = 2;
/// Every instance there can be: those served, those that listen, and those on
/// their way out.
pub(crate) const MAX_INSTANCES: usize = MAX_CLIENTS + LISTENING + CLOSING;
/// Between attempts to replace a listening instance after a failure.
const CREATE_RETRY: Duration = Duration::from_millis(250);

/// Whose connection it is, as far as Windows tells before anything was read.
pub(crate) struct Caller {
    pub(crate) user: String,
    /// The process that opened it is LocalSystem's. Whom it acts for, its token
    /// tells after the first read.
    pub(crate) local_system: bool,
}

/// One end of the pipe. A client may connect from its creation on.
pub(crate) trait Instance: Send + 'static {
    /// Resolves once a client has connected.
    fn connected(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    /// Must not wait: nobody else is let in meanwhile.
    fn caller(&self) -> io::Result<Caller>;
}

/// Serves until `shutdown`, then ends what is in flight. `handle` serves one
/// connection; it must close it before it gives up the slot, or the pipe would
/// run out of instances.
pub(crate) async fn serve<I, F>(
    first: I,
    mut create: impl FnMut() -> io::Result<I>,
    mut handle: impl FnMut(I, Slot<String>) -> F,
    mut shutdown: watch::Receiver<bool>,
) where
    I: Instance,
    F: Future<Output = ()> + Send + 'static,
{
    let slots = Slots::default();
    let mut requests = JoinSet::new();
    let mut listening = JoinSet::new();
    listening.spawn(listen(first));
    let mut failing = false;
    // Since the last client that connected.
    let mut failed_to_listen = 0;
    loop {
        // No await between taking a connection and this: the next instance
        // listens before the connection is served.
        while listening.len() < LISTENING && failed_to_listen < LISTENING {
            match create() {
                Ok(instance) => {
                    listening.spawn(listen(instance));
                    failing = false;
                }
                Err(error) => {
                    // It must not end the service; the others still listen.
                    if !failing {
                        crate::log_warn!(
                            "request",
                            "The next pipe instance could not be created; retrying: {error}"
                        );
                    }
                    failing = true;
                    break;
                }
            }
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = requests.join_next() => {}
            () = tokio::time::sleep(CREATE_RETRY), if failing || failed_to_listen >= LISTENING => {
                failed_to_listen = 0;
            }
            Some(taken) = listening.join_next() => {
                let Ok((instance, connected)) = taken else { continue };
                if let Err(error) = connected {
                    // A client that is gone again (such as ERROR_NO_DATA) only
                    // costs the instance. As many failures in a row as listen
                    // are something else.
                    failed_to_listen += 1;
                    if failed_to_listen == LISTENING {
                        slots.log_refusal(format_args!("the pipe fails to listen: {error}"));
                    }
                    continue;
                }
                failed_to_listen = 0;
                if let Some(slot) = admit(&instance, &slots) {
                    requests.spawn(handle(instance, slot));
                }
            }
        }
    }
    drop(listening);
    requests.shutdown().await;
}

async fn listen<I: Instance>(mut instance: I) -> (I, io::Result<()>) {
    let connected = instance.connected().await;
    (instance, connected)
}

fn admit(instance: &impl Instance, slots: &Slots<String>) -> Option<Slot<String>> {
    match instance.caller() {
        Ok(caller) => {
            let rank = if caller.local_system {
                Rank::Expected
            } else {
                Rank::Ordinary
            };
            slots.take(caller.user, rank)
        }
        Err(error) => {
            slots.log_refusal(format_args!("its caller could not be identified: {error}"));
            None
        }
    }
}

#[cfg(test)]
mod tests;
