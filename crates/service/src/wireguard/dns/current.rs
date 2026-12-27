//! The resolver as a session follows it. systemd-resolved restarts whenever its
//! package is upgraded: the new one is another bus client and may have lost the
//! link's settings.
use super::{
    Bus, DEADLINE, EngineError, LinkDomains, Resolver, apply, apply_names, clear, removed, restore,
    verify,
};
use mastervpn_core::policy::DnsPlan;
use std::{net::IpAddr, time::Duration};
use tokio::{sync::watch, time::Instant};

/// How long a session waits for a resolver that went away or does not answer,
/// and for its settings to be back in a new one. Lookups fail meanwhile: the
/// guard does not depend on the resolver.
pub(in crate::wireguard) const RESTART_GRACE: Duration = Duration::from_secs(30);

/// Finds the resolver, with every check of who it is.
pub(in crate::wireguard) trait Source {
    type Found: Running;
    /// `None` when none is on the bus, or there is no bus.
    async fn find(&self) -> Result<Option<Self::Found>, EngineError>;
}

pub(in crate::wireguard) trait Running: Resolver {
    /// Whether this is still the resolver on the bus.
    async fn is_current(&self) -> bool;
    /// Whose sockets its lookups come from.
    fn user(&self) -> u32;
}

pub(in crate::wireguard) struct CurrentResolver<S: Source = Bus> {
    source: S,
    found: Option<S::Found>,
    /// The user the session's guard holds to the VPN's resolvers.
    guarded: Option<u32>,
    link: Option<Link>,
}

/// The tunnel link, once its settings were read back.
struct Link {
    index: u32,
    /// Read back from the resolver in `found`, not from one before it.
    confirmed: bool,
    /// The session is connected, so a check may wait.
    settled: bool,
    lost: Option<Instant>,
}

#[derive(Clone, Copy)]
enum Removal<'a> {
    Settings(&'a DnsPlan),
    Link,
}

impl<S: Source> CurrentResolver<S> {
    pub fn new(source: S) -> Self {
        Self {
            source,
            found: None,
            guarded: None,
            link: None,
        }
    }

    /// The resolver on the bus now, found again if it was replaced.
    async fn find(&mut self) -> Result<Option<&S::Found>, EngineError> {
        let current = match &self.found {
            Some(found) => found.is_current().await,
            None => false,
        };
        if !current {
            self.found = None;
            if let Some(link) = &mut self.link {
                link.confirmed = false;
            }
            self.found = self.source.find().await?;
        }
        Ok(self.found.as_ref())
    }

    pub async fn get(&mut self) -> Result<&S::Found, EngineError> {
        self.find().await?.ok_or(EngineError::DnsUnavailable)
    }

    /// The user the session's guard is to name.
    pub async fn user(&mut self) -> Result<u32, EngineError> {
        let user = self.get().await?.user();
        self.guarded = Some(user);
        Ok(user)
    }

    /// The resolver, if the guard's rule is about it. The guard is never
    /// rebuilt under a session: one that names another user ends it.
    async fn guarded(&mut self) -> Result<&S::Found, EngineError> {
        let guarded = self.guarded;
        let found = self.get().await?;
        if guarded.is_some_and(|user| user != found.user()) {
            crate::log_error!(
                "dns",
                "systemd-resolved runs as another user than the guard was made for."
            );
            return Err(EngineError::FirewallVerification);
        }
        Ok(found)
    }

    pub async fn apply(
        &mut self,
        index: u32,
        lan: &[u32],
        plan: &DnsPlan,
        extra: &LinkDomains,
        cancellation: &watch::Receiver<bool>,
    ) -> Result<(), EngineError> {
        self.link = None;
        apply(self.guarded().await?, index, lan, plan, extra, cancellation).await?;
        self.link = Some(Link {
            index,
            confirmed: true,
            settled: false,
            lost: None,
        });
        Ok(())
    }

    /// The session is connected. Before, a check never passes without the
    /// settings read back.
    pub fn settled(&mut self) {
        if let Some(link) = &mut self.link {
            link.settled = true;
        }
    }

    pub async fn apply_names(
        &mut self,
        index: u32,
        server: IpAddr,
        names: Vec<String>,
        cancellation: &watch::Receiver<bool>,
    ) -> Result<(), EngineError> {
        apply_names(self.guarded().await?, index, server, names, cancellation).await
    }

    /// Checks the tunnel link's settings. A restarted resolver gets them again.
    /// Once `settled`, the check passes for `RESTART_GRACE` until they are read
    /// back from it, or from one that does not answer. Any other difference
    /// fails at once.
    pub async fn verify(
        &mut self,
        index: u32,
        lan: &[u32],
        plan: &DnsPlan,
        extra: &LinkDomains,
        cancellation: &watch::Receiver<bool>,
    ) -> Result<(), EngineError> {
        let result = self.check(index, lan, plan, extra, cancellation).await;
        let away = match &result {
            Err(EngineError::DnsUnavailable) => true,
            Err(EngineError::DnsVerification | EngineError::DnsUncertain) => {
                self.restarting().await
            }
            _ => false,
        };
        let Some(link) = self.link.as_mut().filter(|link| link.index == index) else {
            return result;
        };
        if result.is_ok() {
            if !link.confirmed {
                crate::log_info!(
                    "dns",
                    "systemd-resolved restarted and has the tunnel's DNS settings."
                );
            } else if link.lost.is_some() {
                crate::log_info!("dns", "systemd-resolved answers again.");
            }
            link.confirmed = true;
            link.lost = None;
        } else if away && link.settled {
            if link.lost.is_none() {
                crate::log_warn!(
                    "dns",
                    "systemd-resolved is gone or does not answer. Lookups fail until it does."
                );
            }
            if link.lost.get_or_insert_with(Instant::now).elapsed() < RESTART_GRACE {
                return Ok(());
            }
        }
        result
    }

    async fn check(
        &mut self,
        index: u32,
        lan: &[u32],
        plan: &DnsPlan,
        extra: &LinkDomains,
        cancellation: &watch::Receiver<bool>,
    ) -> Result<(), EngineError> {
        self.guarded().await?;
        let replaced = self
            .link
            .as_ref()
            .is_some_and(|link| link.index == index && !link.confirmed);
        let resolver = self.found.as_ref().ok_or(EngineError::DnsUnavailable)?;
        if replaced {
            restore(resolver, index, lan, plan, extra, cancellation).await
        } else {
            verify(resolver, index, lan, plan, extra).await
        }
    }

    /// Whether the resolver that had the settings is gone.
    async fn restarting(&self) -> bool {
        match &self.found {
            Some(found) if self.link.as_ref().is_some_and(|link| link.confirmed) => {
                !found.is_current().await
            }
            _ => true,
        }
    }

    /// Reverts the link's settings, before the link is deleted. Cleanup goes on
    /// either way: they are the link's, and go with it.
    pub async fn clear(&mut self, index: u32, plan: &DnsPlan) {
        self.link = None;
        if self.remove(index, Removal::Settings(plan)).await == Err(EngineError::DnsConflict) {
            crate::log_warn!(
                "dns",
                "The tunnel's link has DNS settings of other software. They go with the link."
            );
        }
    }

    /// Asks whether the resolver has let go of a link that the kernel no longer
    /// has. Its answer cannot hold up cleanup.
    pub async fn removed(&mut self, index: u32) {
        if self.remove(index, Removal::Link).await.is_err() {
            crate::log_warn!(
                "dns",
                "systemd-resolved did not confirm that it dropped the tunnel's DNS settings. The link they belong to is gone."
            );
        }
    }

    /// Within `DEADLINE`. A resolver that is not running has nothing to
    /// confirm; one that is replaced meanwhile is asked anew.
    async fn remove(&mut self, index: u32, removal: Removal<'_>) -> Result<(), EngineError> {
        let asking = async {
            loop {
                let result = match self.find().await {
                    Ok(None) => return Ok(()),
                    Ok(Some(resolver)) => match removal {
                        Removal::Settings(plan) => clear(resolver, index, plan).await,
                        Removal::Link => removed(resolver, index).await,
                    },
                    Err(error) => Err(error),
                };
                let replaced = match &self.found {
                    Some(found) => !found.is_current().await,
                    None => true,
                };
                if result.is_ok() || !replaced {
                    return result;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(DEADLINE, asking)
            .await
            .unwrap_or(Err(EngineError::DnsUnavailable))
    }
}

#[cfg(test)]
impl<S: Source> CurrentResolver<S> {
    pub fn source(&self) -> &S {
        &self.source
    }
}

#[cfg(test)]
pub(in crate::wireguard) mod tests;
