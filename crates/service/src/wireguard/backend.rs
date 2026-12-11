use super::{
    Backend, EngineError, LinkIdentity,
    stats::{DeviceStats, parse_stats},
};
use futures_util::TryStreamExt;
use mastervpn_core::policy::RoutePlan;
use rtnetlink::{
    Handle, LinkUnspec, LinkWireguard,
    packet_route::{
        address::{AddressAttribute, AddressFlags, AddressMessage},
        link::{InfoKind, LinkAttribute, LinkInfo},
    },
};
use std::{
    fs,
    future::Future,
    net::IpAddr,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use zeroize::Zeroizing;

const DEADLINE: Duration = Duration::from_secs(5);

pub(super) struct LinuxBackend {
    pub(super) handle: Handle,
    connection: JoinHandle<()>,
    helper: Option<PathBuf>,
    cancelled: watch::Receiver<bool>,
    resolver: Option<super::dns::Resolved>,
}

impl Drop for LinuxBackend {
    fn drop(&mut self) {
        self.connection.abort();
    }
}

impl LinuxBackend {
    pub(super) fn enable_configuration(&mut self) -> Result<(), EngineError> {
        self.helper = Some(trusted_helper()?);
        Ok(())
    }
    pub(super) fn set_cancellation(&mut self, cancelled: watch::Receiver<bool>) {
        self.cancelled = cancelled;
    }
    pub(super) fn new(cancelled: watch::Receiver<bool>) -> Result<Self, EngineError> {
        Self::connect(cancelled, Some(trusted_helper()?))
    }

    pub(super) fn for_recovery(cancelled: watch::Receiver<bool>) -> Result<Self, EngineError> {
        // Removing a journaled link must still work if wg was uninstalled.
        Self::connect(cancelled, None)
    }

    fn connect(
        cancelled: watch::Receiver<bool>,
        helper: Option<PathBuf>,
    ) -> Result<Self, EngineError> {
        let (mut connection, handle, _) =
            rtnetlink::new_connection().map_err(|_| EngineError::Netlink)?;
        // Routing inspection must observe NLMSG_DONE and interrupted-dump flags.
        connection.set_forward_done(true);
        Ok(Self {
            handle,
            connection: tokio::spawn(connection),
            helper,
            cancelled,
            resolver: None,
        })
    }

    pub(super) async fn netlink<T>(
        &self,
        future: impl Future<Output = Result<T, rtnetlink::Error>>,
        cancellable: bool,
    ) -> Result<T, EngineError> {
        tokio::select! {
            result = tokio::time::timeout(DEADLINE, future) => result.map_err(|_| EngineError::Timeout)?.map_err(|_| EngineError::Netlink),
            _ = cancelled(self.cancelled.clone()), if cancellable => Err(EngineError::Cancelled),
        }
    }

    async fn resolver(&mut self) -> Result<&super::dns::Resolved, EngineError> {
        if self.resolver.is_none() {
            self.resolver = Some(super::dns::Resolved::connect().await?);
        }
        Ok(self.resolver.as_ref().unwrap())
    }

    async fn wg(
        &self,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        super::process::run_helper(
            self.helper
                .as_deref()
                .ok_or(EngineError::HelperUnavailable)?,
            args,
            input,
            self.cancelled.clone(),
            DEADLINE,
        )
        .await
    }
}

pub(super) async fn cancelled(mut receiver: watch::Receiver<bool>) {
    while !*receiver.borrow() {
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

fn trusted_helper() -> Result<PathBuf, EngineError> {
    trusted_program(&["/usr/bin/wg", "/usr/sbin/wg"])
}

pub(super) fn trusted_program(candidates: &[&str]) -> Result<PathBuf, EngineError> {
    for candidate in candidates {
        let Ok(path) = fs::canonicalize(candidate) else {
            continue;
        };
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|_| EngineError::HelperUnavailable)?;
        let metadata = file
            .metadata()
            .map_err(|_| EngineError::HelperUnavailable)?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o6022 != 0
            || metadata.mode() & 0o111 == 0
        {
            return Err(EngineError::HelperUnavailable);
        }
        // Set-ID and file-capability executables can clear the parent-death
        // signal on exec. Root already has the lab's required privileges.
        // SAFETY: a live fd and constant name; null/zero queries attribute size.
        let capabilities = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                c"security.capability".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if capabilities >= 0
            || !matches!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENODATA | libc::ENOTSUP)
            )
        {
            return Err(EngineError::HelperUnavailable);
        }
        for parent in path.ancestors().skip(1) {
            let metadata =
                fs::symlink_metadata(parent).map_err(|_| EngineError::HelperUnavailable)?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(EngineError::HelperUnavailable);
            }
        }
        return Ok(path);
    }
    Err(EngineError::HelperUnavailable)
}

fn suppress_prefix_route(message: &mut AddressMessage) {
    if let Some(AddressAttribute::Flags(flags)) = message
        .attributes
        .iter_mut()
        .find(|attribute| matches!(attribute, AddressAttribute::Flags(_)))
    {
        flags.insert(AddressFlags::Noprefixroute);
    } else {
        let flags = AddressFlags::from_bits_retain(u32::from(message.header.flags.bits()))
            | AddressFlags::Noprefixroute;
        message.attributes.push(AddressAttribute::Flags(flags));
    }
}

impl Backend for LinuxBackend {
    async fn verify_addresses(
        &mut self,
        index: u32,
        addresses: &[ipnet::IpNet],
    ) -> Result<(), EngineError> {
        super::routing::LinuxRoutes::new(self.handle.clone(), self.cancelled.clone())
            .verify_addresses(index, addresses)
            .await
    }
    async fn verify_routes(
        &mut self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        super::routing::LinuxRoutes::new(self.handle.clone(), self.cancelled.clone())
            .verify(index, table, plan)
            .await
    }
    async fn dns_available(&mut self) -> Result<(), EngineError> {
        super::dns::Resolver::context(self.resolver().await?, 0).await
    }
    async fn apply_dns(
        &mut self,
        index: u32,
        plan: &mastervpn_core::policy::DnsPlan,
    ) -> Result<(), EngineError> {
        let cancelled = self.cancelled.clone();
        super::dns::apply(self.resolver().await?, index, plan, &cancelled).await
    }
    async fn verify_dns(
        &mut self,
        index: u32,
        plan: &mastervpn_core::policy::DnsPlan,
    ) -> Result<(), EngineError> {
        super::dns::verify(self.resolver().await?, index, plan).await
    }
    async fn clear_dns(
        &mut self,
        index: u32,
        plan: &mastervpn_core::policy::DnsPlan,
    ) -> Result<(), EngineError> {
        super::dns::clear(self.resolver().await?, index, plan).await
    }
    async fn dns_removed(&mut self, index: u32) -> Result<(), EngineError> {
        super::dns::removed(self.resolver().await?, index).await
    }
    async fn guard_available(&mut self, id: uuid::Uuid) -> Result<(), EngineError> {
        super::firewall::Firewall::new(self.cancelled.clone())
            .available(id)
            .await
    }
    async fn arm_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
    ) -> Result<(), EngineError> {
        super::firewall::Firewall::new(self.cancelled.clone())
            .arm(id, policy)
            .await
    }
    async fn permit_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
        index: u32,
    ) -> Result<(), EngineError> {
        super::firewall::Firewall::new(self.cancelled.clone())
            .permit(id, policy, index)
            .await
    }
    async fn verify_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError> {
        super::firewall::Firewall::new(self.cancelled.clone())
            .verify(id, policy, index)
            .await
    }
    async fn block_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError> {
        super::firewall::Firewall::new(self.cancelled.clone())
            .block(id, policy, index)
            .await
    }
    async fn release_guard(
        &mut self,
        id: uuid::Uuid,
        policy: &super::firewall::GuardPolicy,
    ) -> Result<(), EngineError> {
        super::firewall::Firewall::new(self.cancelled.clone())
            .release(id, policy)
            .await
    }
    async fn find(
        &mut self,
        name: &str,
        index: Option<u32>,
    ) -> Result<Option<LinkIdentity>, EngineError> {
        let request = self.handle.link().get();
        let mut responses = match index {
            Some(index) => request.match_index(index),
            None => request.match_name(name.to_owned()),
        }
        .execute();
        let message = match tokio::time::timeout(DEADLINE, responses.try_next())
            .await
            .map_err(|_| EngineError::Timeout)?
        {
            Ok(Some(message)) => Some(message),
            Ok(None) => return Err(EngineError::Netlink),
            Err(rtnetlink::Error::NetlinkError(error)) if error.raw_code() == -libc::ENODEV => None,
            Err(_) => return Err(EngineError::Netlink),
        };
        Ok(message.map(|message| {
            let mut identity = LinkIdentity {
                index: message.header.index,
                name: String::new(),
                alias: String::new(),
                wireguard: false,
                up: message
                    .header
                    .flags
                    .contains(rtnetlink::packet_route::link::LinkFlags::Up),
            };
            for attribute in message.attributes {
                match attribute {
                    LinkAttribute::IfName(name) => identity.name = name,
                    LinkAttribute::IfAlias(alias) => identity.alias = alias,
                    LinkAttribute::LinkInfo(info) => {
                        identity.wireguard = info
                            .iter()
                            .any(|value| matches!(value, LinkInfo::Kind(InfoKind::Wireguard)))
                    }
                    _ => {}
                }
            }
            identity
        }))
    }

    async fn create(&mut self, name: &str, alias: &str, mtu: u16) -> Result<(), EngineError> {
        self.netlink(
            self.handle
                .link()
                .add(
                    LinkWireguard::new(name)
                        .alias(alias)
                        .mtu(mtu.into())
                        .build(),
                )
                .execute(),
            true,
        )
        .await?;
        // Some kernels (for example Ubuntu 24.04's 6.8) ignore IFLA_IFALIAS in an
        // RTM_NEWLINK create, which would leave the device without its ownership
        // mark. The exclusive create above makes this link ours, so set the alias
        // on it by index; if that fails, remove it rather than leave it unowned.
        let identity = self.find(name, None).await?.ok_or(EngineError::Netlink)?;
        if !identity.wireguard || identity.name != name {
            return Err(EngineError::OwnershipChanged);
        }
        if identity.alias == alias {
            return Ok(());
        }
        let labelled = self
            .netlink(
                self.handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(identity.index)
                            .alias(alias)
                            .build(),
                    )
                    .execute(),
                false,
            )
            .await;
        if let Err(error) = labelled {
            let _ = self.delete(identity.index).await;
            return Err(error);
        }
        Ok(())
    }

    async fn configure(
        &mut self,
        name: &str,
        payload: Zeroizing<String>,
    ) -> Result<(), EngineError> {
        self.wg(&["setconf", name, "/dev/stdin"], Some(payload.as_bytes()))
            .await?;
        Ok(())
    }

    async fn address(
        &mut self,
        index: u32,
        address: IpAddr,
        prefix: u8,
    ) -> Result<(), EngineError> {
        let mut request = self.handle.address().add(index, address, prefix);
        // Address prefixes must not silently broaden a destination-split policy
        // through automatic connected routes in the shared main table.
        suppress_prefix_route(request.message_mut());
        self.netlink(request.execute(), true).await
    }

    async fn activate(&mut self, index: u32) -> Result<(), EngineError> {
        self.netlink(
            self.handle
                .link()
                .set(LinkUnspec::new_with_index(index).up().build())
                .execute(),
            true,
        )
        .await
    }

    async fn delete(&mut self, index: u32) -> Result<(), EngineError> {
        // Cancellation never suppresses cleanup of an owned interface.
        self.netlink(self.handle.link().del(index).execute(), false)
            .await
    }

    async fn stats(&mut self, name: &str, peers: &[String]) -> Result<DeviceStats, EngineError> {
        // Never use `wg show dump`: it includes private and preshared keys.
        let handshakes = self.wg(&["show", name, "latest-handshakes"], None).await?;
        let transfer = self.wg(&["show", name, "transfer"], None).await?;
        parse_stats(&handshakes, &transfer, peers)
    }

    async fn routes_available(&mut self, table: u32, plan: &RoutePlan) -> Result<(), EngineError> {
        super::routing::LinuxRoutes::new(self.handle.clone(), self.cancelled.clone())
            .available(table, plan)
            .await
    }

    async fn apply_routes(
        &mut self,
        index: u32,
        table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        super::routing::LinuxRoutes::new(self.handle.clone(), self.cancelled.clone())
            .apply(index, table, plan)
            .await
    }

    async fn remove_rules(&mut self, table: u32) -> Result<(), EngineError> {
        super::routing::LinuxRoutes::new(self.handle.clone(), self.cancelled.clone())
            .remove_rules(table)
            .await
    }

    async fn verify_routes_removed(&mut self, table: u32) -> Result<(), EngineError> {
        super::routing::LinuxRoutes::new(self.handle.clone(), self.cancelled.clone())
            .verify_removed(table)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_prefix_routes_without_losing_existing_address_flags() {
        let mut message = AddressMessage::default();
        message.header.flags = rtnetlink::packet_route::address::AddressHeaderFlags::Permanent;
        suppress_prefix_route(&mut message);
        suppress_prefix_route(&mut message);
        assert_eq!(
            message.attributes,
            [AddressAttribute::Flags(
                AddressFlags::Permanent | AddressFlags::Noprefixroute
            )]
        );
    }

    #[tokio::test]
    async fn cancellation_notification_handles_already_cancelled_and_closed_senders() {
        let (sender, receiver) = watch::channel(false);
        sender.send(true).unwrap();
        tokio::time::timeout(Duration::from_millis(100), cancelled(receiver))
            .await
            .unwrap();
        let (sender, receiver) = watch::channel(false);
        drop(sender);
        tokio::time::timeout(Duration::from_millis(100), cancelled(receiver))
            .await
            .unwrap();
    }
}
