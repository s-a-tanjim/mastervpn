//! Resolver signals only request inspection; they never establish DNS policy.
use super::{DEADLINE, EngineError, PATH, Resolved, SERVICE};
use futures_util::{Stream, StreamExt, stream};
use std::{num::NonZeroUsize, time::Duration};
use tokio::{sync::watch, task::JoinHandle};
use zbus::{MatchRule, MessageStream, OwnedMatchRule, message::Message};

/// Between looks for a resolver to watch.
const RECONNECT: Duration = Duration::from_secs(2);
const DBUS: &str = "org.freedesktop.DBus";
/// One signal waits per stream; more would only ask for the same look.
const QUEUE: Option<NonZeroUsize> = Some(NonZeroUsize::MIN);

pub(crate) struct Monitor {
    changes: watch::Receiver<()>,
    worker: JoinHandle<()>,
}

impl Monitor {
    pub fn start() -> Self {
        let (sender, changes) = watch::channel(());
        let worker = tokio::spawn(async move {
            // The heartbeat covers the time without a resolver.
            loop {
                let _ = observe(&sender).await;
                tokio::time::sleep(RECONNECT).await;
            }
        });
        Self { changes, worker }
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.clone()
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct Rules {
    properties: OwnedMatchRule,
    owner: OwnedMatchRule,
}

#[derive(Debug, PartialEq, Eq)]
enum Activity {
    Changed,
    OwnerLost,
    Ignore,
}

impl Rules {
    fn new(owner: &str) -> zbus::Result<Self> {
        // A unique owner is required: zbus cannot locally match well-known senders.
        let owner = zbus::names::UniqueName::try_from(owner)?;
        Ok(Self {
            properties: MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .sender(owner)
                .path_namespace(PATH)
                .interface("org.freedesktop.DBus.Properties")
                .member("PropertiesChanged")
                .build()?
                .into(),
            owner: MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .sender(DBUS)
                .path("/org/freedesktop/DBus")
                .interface(DBUS)
                .member("NameOwnerChanged")
                .add_arg(SERVICE)
                .build()?
                .into(),
        })
    }

    fn activity(&self, message: &Message) -> Activity {
        let header = message.header();
        // The reserved bus name is represented as a unique sender by zbus.
        if self.owner.matches(message).unwrap_or(false) {
            return Activity::OwnerLost;
        }
        // zbus's namespace matcher accepts plain string prefixes. Require the
        // actual object or a child path, never a similarly named sibling.
        let within_resolver = header.path().is_some_and(|path| {
            path.as_str() == PATH
                || path
                    .as_str()
                    .strip_prefix(PATH)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        });
        if within_resolver && self.properties.matches(message).unwrap_or(false) {
            Activity::Changed
        } else {
            Activity::Ignore
        }
    }
}

async fn observe(changes: &watch::Sender<()>) -> Result<(), EngineError> {
    // Reuse the fixed system-bus socket, peer credentials and resolver namespace
    // checks used by DNS mutations. No environment-selected bus is consulted.
    let resolver = Resolved::connect().await?;
    let rules = Rules::new(&resolver.owner).map_err(|_| EngineError::DnsUnavailable)?;
    let (properties, owner) = tokio::time::timeout(DEADLINE, async {
        let properties =
            MessageStream::for_match_rule(rules.properties.clone(), &resolver.connection, QUEUE)
                .await
                .map_err(|_| EngineError::DnsUnavailable)?;
        let owner = MessageStream::for_match_rule(rules.owner.clone(), &resolver.connection, QUEUE)
            .await
            .map_err(|_| EngineError::DnsUnavailable)?;
        resolver.stable_owner().await?;
        Ok::<_, EngineError>((properties, owner))
    })
    .await
    .map_err(|_| EngineError::DnsUnavailable)??;
    // Cover changes between the initial read and completed subscriptions.
    changes.send_replace(());
    let result = forward(stream::select(properties, owner), &rules, changes).await;
    // The resolver or the bus went away.
    changes.send_replace(());
    result
}

async fn forward(
    mut signals: impl Stream<Item = zbus::Result<Message>> + Unpin,
    rules: &Rules,
    changes: &watch::Sender<()>,
) -> Result<(), EngineError> {
    while let Some(message) = signals.next().await {
        let message = message.map_err(|_| EngineError::DnsUnavailable)?;
        match rules.activity(&message) {
            Activity::Changed => {
                changes.send_replace(());
            }
            Activity::OwnerLost => return Err(EngineError::DnsUnavailable),
            Activity::Ignore => {}
        }
        // Property bodies are never decoded or logged. Bounded streams and one watch
        // value coalesce bursts; periodic full inspection remains authoritative.
        drop(message);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
