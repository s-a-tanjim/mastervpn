//! Nonpersistent raw-IP TUN ownership; packet I/O belongs exclusively to Core.
use super::{Backend, EngineError, GuardPolicy, LinuxBackend};
use crate::sign_in::Sites;
use futures_util::TryStreamExt;
use rtnetlink::{
    LinkMessageBuilder, LinkUnspec,
    packet_core::Nla,
    packet_route::link::{
        AfSpecInet6, AfSpecUnspec, In6AddrGenMode, InfoData, InfoKind, LinkAttribute, LinkFlags,
        LinkInfo, LinkMessage,
    },
};
use std::{
    fs::OpenOptions,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    time::Duration,
};
use uuid::Uuid;

pub(in crate::wireguard) struct TunDevice {
    pub fd: OwnedFd,
    pub index: u32,
}

pub(in crate::wireguard) trait TunBackend: Backend {
    fn set_cancellation(&mut self, cancellation: tokio::sync::watch::Receiver<bool>);
    async fn create_tun(&mut self, id: Uuid, mtu: u16) -> Result<TunDevice, EngineError>;
    async fn inspect_tun(
        &mut self,
        id: Uuid,
        index: Option<u32>,
        active: Option<u16>,
    ) -> Result<Option<u32>, EngineError>;
    fn close_tun(&mut self, device: TunDevice) {
        drop(device);
    }
    /// Lets `sites` be looked up, and reached over HTTPS, outside the blocking
    /// guard until `ends` (see [`crate::clock::boot_time`]) or `close_sign_in`.
    async fn open_sign_in(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        sites: Sites,
        ends: Duration,
    ) -> Result<(), EngineError>;
    /// Puts the blocking guard back, verified, if a window is open.
    async fn close_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError>;
    /// Ends a window that a stopped controller left open, with the guard the
    /// journal records.
    async fn end_left_sign_in(&mut self, id: Uuid, policy: &GuardPolicy);
}

pub(in crate::wireguard) fn name(id: Uuid) -> String {
    format!("mvpt{}", &id.simple().to_string()[..11])
}
fn alias(id: Uuid) -> String {
    format!("mastervpn:openvpn:{id}")
}

/// Creates the TUN `name`; it lasts as long as the descriptor.
fn open(name: &str) -> Result<OwnedFd, EngineError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/net/tun")
        .map_err(|_| EngineError::OpenVpn)?;
    let metadata = file.metadata().map_err(|_| EngineError::OpenVpn)?;
    if !metadata.file_type().is_char_device()
        || libc::major(metadata.rdev()) != 10
        || libc::minor(metadata.rdev()) != 200
    {
        return Err(EngineError::OpenVpn);
    }
    // SAFETY: ifreq is a C POD; the name is bounded and the flags select its union arm.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as _;
    // EXCL prevents attaching to an existing device in a concurrent name collision.
    // SAFETY: live descriptor and correctly initialized writable ifreq.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } != 0
        || request
            .ifr_name
            .iter()
            .map(|v| *v as u8)
            .take(name.len())
            .ne(name.bytes())
    {
        return Err(EngineError::OpenVpn);
    }
    // SAFETY: ioctl returns a new namespace descriptor owned by this function.
    let ns = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETDEVNETNS) };
    if ns < 0 {
        return Err(EngineError::OpenVpn);
    }
    // SAFETY: successful ioctl transfers a valid, newly allocated descriptor.
    let ns = unsafe { std::fs::File::from_raw_fd(ns) };
    let device = ns.metadata().map_err(|_| EngineError::OpenVpn)?;
    let current =
        std::fs::metadata("/proc/thread-self/ns/net").map_err(|_| EngineError::OpenVpn)?;
    if (device.dev(), device.ino()) != (current.dev(), current.ino()) {
        return Err(EngineError::OwnershipChanged);
    }
    Ok(file.into())
}

fn owned(message: &LinkMessage, id: Uuid, active: Option<u16>) -> bool {
    let attributes = &message.attributes;
    let names: Vec<_> = attributes
        .iter()
        .filter_map(|a| match a {
            LinkAttribute::IfName(v) => Some(v),
            _ => None,
        })
        .collect();
    let aliases: Vec<_> = attributes
        .iter()
        .filter_map(|a| match a {
            LinkAttribute::IfAlias(v) => Some(v),
            _ => None,
        })
        .collect();
    let mtus: Vec<_> = attributes
        .iter()
        .filter_map(|a| match a {
            LinkAttribute::Mtu(v) => Some(*v),
            _ => None,
        })
        .collect();
    if message.header.index == 0
        || names != [&name(id)]
        || aliases != [&alias(id)]
        || active.is_some_and(|mtu| {
            !message.header.flags.contains(LinkFlags::Up) || mtus != [u32::from(mtu)]
        })
    {
        return false;
    }
    let infos: Vec<_> = attributes
        .iter()
        .filter_map(|a| match a {
            LinkAttribute::LinkInfo(v) => Some(v),
            _ => None,
        })
        .collect();
    let [info] = infos.as_slice() else {
        return false;
    };
    let kinds: Vec<_> = info
        .iter()
        .filter_map(|a| match a {
            LinkInfo::Kind(v) => Some(v),
            _ => None,
        })
        .collect();
    if kinds != [&InfoKind::Tun] {
        return false;
    }
    let data: Vec<_> = info
        .iter()
        .filter_map(|a| match a {
            LinkInfo::Data(v) => Some(v),
            _ => None,
        })
        .collect();
    let [InfoData::Tun(fields)] = data.as_slice() else {
        return false;
    };
    // IFLA_TUN_TYPE/PI/VNET_HDR/PERSIST/MULTI_QUEUE. TUNGETIFF aliases PI and
    // NOFILTER; only the explicit netlink attributes prove the packet format.
    [(3, 1), (4, 0), (5, 0), (6, 0), (7, 0)]
        .into_iter()
        .all(|(kind, expected)| {
            let matching: Vec<_> = fields.iter().filter(|f| f.kind() == kind).collect();
            let [field] = matching.as_slice() else {
                return false;
            };
            if field.value_len() != 1 {
                return false;
            }
            let mut value = [0];
            field.emit_value(&mut value);
            value == [expected]
        })
}

impl LinuxBackend {
    async fn tun_link(
        &self,
        id: Uuid,
        index: Option<u32>,
    ) -> Result<Option<LinkMessage>, EngineError> {
        let request = self.handle.link().get();
        let mut responses = match index {
            Some(index) => request.match_index(index),
            None => request.match_name(name(id)),
        }
        .execute();
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), responses.try_next())
            .await
            .map_err(|_| EngineError::Timeout)?;
        match result {
            Ok(Some(message)) => Ok(Some(message)),
            Err(rtnetlink::Error::NetlinkError(error)) if error.raw_code() == -libc::ENODEV => {
                Ok(None)
            }
            _ => Err(EngineError::Netlink),
        }
    }
}

impl LinuxBackend {
    /// A new TUN for another engine, which names it and owns it by its
    /// descriptor alone. Returns that and the interface index.
    pub(in crate::wireguard) async fn create_named_tun(
        &mut self,
        name: &str,
        mtu: u16,
    ) -> Result<(OwnedFd, u32), EngineError> {
        let fd = open(name)?;
        let index = self
            .find(name, None)
            .await?
            .ok_or(EngineError::NotRunning)?
            .index;
        self.prepare_tun(index, LinkUnspec::new_with_index(index).mtu(u32::from(mtu)))
            .await?;
        Ok((fd, index))
    }

    /// Applies `settings` to a TUN that is still down.
    async fn prepare_tun(
        &mut self,
        index: u32,
        settings: LinkMessageBuilder<LinkUnspec>,
    ) -> Result<(), EngineError> {
        self.netlink(self.handle.link().set(settings.build()).execute(), true)
            .await?;
        self.without_link_local(index).await
    }

    /// Keeps the kernel from giving a link without hardware addresses, which is
    /// still down, a link-local one when it comes up: that adds fe80::/64 to the
    /// shared main table. Kernels without IPv6 on the device reject this and also
    /// never generate a link-local address, so only cancellation is propagated.
    ///
    /// Router advertisements could add addresses and routes all the same. The
    /// kernel offers no way to refuse them but `/proc/sys`, which the service
    /// may not write, so the guard drops them (`GuardPolicy::tunnel_arrivals`).
    pub(in crate::wireguard) async fn without_link_local(
        &mut self,
        index: u32,
    ) -> Result<(), EngineError> {
        let disabled = self
            .netlink(
                self.handle
                    .link()
                    .set(
                        LinkUnspec::new_with_index(index)
                            .append_extra_attribute(LinkAttribute::AfSpecUnspec(vec![
                                AfSpecUnspec::Inet6(vec![AfSpecInet6::AddrGenMode(
                                    In6AddrGenMode::None,
                                )]),
                            ]))
                            .build(),
                    )
                    .execute(),
                true,
            )
            .await;
        if disabled == Err(EngineError::Cancelled) {
            return Err(EngineError::Cancelled);
        }
        Ok(())
    }
}

impl TunBackend for LinuxBackend {
    fn set_cancellation(&mut self, cancellation: tokio::sync::watch::Receiver<bool>) {
        LinuxBackend::set_cancellation(self, cancellation);
    }
    async fn open_sign_in(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        sites: Sites,
        ends: Duration,
    ) -> Result<(), EngineError> {
        LinuxBackend::open_sign_in(self, id, policy, sites, ends).await
    }
    async fn close_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError> {
        LinuxBackend::close_sign_in(self, id, policy).await
    }
    async fn end_left_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) {
        LinuxBackend::end_left_sign_in(self, id, policy).await
    }
    async fn create_tun(&mut self, id: Uuid, mtu: u16) -> Result<TunDevice, EngineError> {
        let fd = open(&name(id))?;
        let index = self
            .tun_link(id, None)
            .await?
            .ok_or(EngineError::NotRunning)?
            .header
            .index;
        self.prepare_tun(
            index,
            LinkUnspec::new_with_index(index)
                .alias(alias(id))
                .mtu(u32::from(mtu)),
        )
        .await?;
        if self.inspect_tun(id, Some(index), None).await? != Some(index) {
            return Err(EngineError::OwnershipChanged);
        }
        Ok(TunDevice { fd, index })
    }
    async fn inspect_tun(
        &mut self,
        id: Uuid,
        index: Option<u32>,
        active: Option<u16>,
    ) -> Result<Option<u32>, EngineError> {
        let link = self.tun_link(id, index).await?;
        if let Some(link) = link {
            if !owned(&link, id, active) || index.is_some_and(|index| index != link.header.index) {
                return Err(EngineError::OwnershipChanged);
            }
            return Ok(Some(link.header.index));
        }
        // A missing index must not hide a replacement at the journaled name.
        if index.is_some() && self.tun_link(id, None).await?.is_some() {
            return Err(EngineError::OwnershipChanged);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
