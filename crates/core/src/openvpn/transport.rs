//! Validate a copied socket offer against independently selected host policy.
use super::{abi::TransportOffer, remote::TransportTarget};
use std::num::NonZeroU32;
use thiserror::Error;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NetworkNamespace {
    pub device: u64,
    pub inode: u64,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TransportPolicyError {
    #[error("The transport proposal is not a pending review.")]
    NotPending,
    #[error("The transport proposal contains invalid socket metadata.")]
    Malformed,
    #[error("The transport socket belongs to a different network namespace.")]
    Namespace,
    #[error("The proposed transport differs from the selected profile endpoint.")]
    Endpoint,
}

/// Metadata review only. Bind this value to its owning handle/session; verify OS
/// routes/guard for the selected target and mark before calling native approval.
/// Keep protection until joined engine shutdown, including approval errors.
pub struct TransportReview {
    generation: u64,
    mark: NonZeroU32,
}

impl TransportReview {
    pub fn compile(
        offer: &TransportOffer,
        selected: &TransportTarget,
        namespace: NetworkNamespace,
        mark: NonZeroU32,
    ) -> Result<Self, TransportPolicyError> {
        if offer.state != 1 || offer.error != 0 || offer.generation == 0 {
            return Err(TransportPolicyError::NotPending);
        }
        if offer.mark != 0
            || offer.socket_cookie == 0
            || offer.namespace_inode == 0
            || namespace.inode == 0
        {
            return Err(TransportPolicyError::Malformed);
        }
        if offer.namespace_device != namespace.device || offer.namespace_inode != namespace.inode {
            return Err(TransportPolicyError::Namespace);
        }
        let expected = selected.to_abi();
        if offer.target.remote.family != expected.remote.family
            || offer.target.remote.bytes != expected.remote.bytes
            || offer.target.port != expected.port
            || offer.target.protocol != expected.protocol
        {
            return Err(TransportPolicyError::Endpoint);
        }
        Ok(Self {
            generation: offer.generation,
            mark,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn mark(&self) -> NonZeroU32 {
        self.mark
    }
}

/// The Windows review: the same exact-endpoint check, without Linux socket
/// identity. On Windows the offer carries no mark, cookie or namespace (all
/// zero); the host binds the approved socket to `interface`, a physical
/// interface it chose, and its WFP guard admits only this endpoint for the
/// service. Bind the value to its owning handle and session.
pub struct InterfaceReview {
    generation: u64,
    interface: NonZeroU32,
}

impl InterfaceReview {
    pub fn compile(
        offer: &TransportOffer,
        selected: &TransportTarget,
        interface: NonZeroU32,
    ) -> Result<Self, TransportPolicyError> {
        if offer.state != 1 || offer.error != 0 || offer.generation == 0 {
            return Err(TransportPolicyError::NotPending);
        }
        if offer.mark != 0
            || offer.socket_cookie != 0
            || offer.namespace_device != 0
            || offer.namespace_inode != 0
        {
            return Err(TransportPolicyError::Malformed);
        }
        let expected = selected.to_abi();
        if offer.target.remote.family != expected.remote.family
            || offer.target.remote.bytes != expected.remote.bytes
            || offer.target.port != expected.port
            || offer.target.protocol != expected.protocol
        {
            return Err(TransportPolicyError::Endpoint);
        }
        Ok(Self {
            generation: offer.generation,
            interface,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn interface(&self) -> NonZeroU32 {
        self.interface
    }
}

/// The phones' review: the same exact-endpoint check. An app has no mark,
/// namespace or interface to bind, so the offer carries none (all zero). After
/// this the host borrows the socket, has the system keep it out of the VPN and
/// then approves this generation. Bind the value to its owning handle and
/// session.
pub struct ProtectedReview {
    generation: u64,
}

impl ProtectedReview {
    pub fn compile(
        offer: &TransportOffer,
        selected: &TransportTarget,
    ) -> Result<Self, TransportPolicyError> {
        if offer.state != 1 || offer.error != 0 || offer.generation == 0 {
            return Err(TransportPolicyError::NotPending);
        }
        if offer.mark != 0
            || offer.socket_cookie != 0
            || offer.namespace_device != 0
            || offer.namespace_inode != 0
        {
            return Err(TransportPolicyError::Malformed);
        }
        let expected = selected.to_abi();
        if offer.target.remote.family != expected.remote.family
            || offer.target.remote.bytes != expected.remote.bytes
            || offer.target.port != expected.port
            || offer.target.protocol != expected.protocol
        {
            return Err(TransportPolicyError::Endpoint);
        }
        Ok(Self {
            generation: offer.generation,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openvpn::profile::OpenVpnProfile;

    #[test]
    fn binds_exact_profile_target_namespace_and_nonzero_mark() {
        for (host, proto) in [("198.51.100.1", "udp"), ("2001:db8::1", "tcp6-client")] {
            let source = include_str!("../../../../experiments/openvpn/fixture.ovpn")
                .replace("198.51.100.1", host)
                .replace("proto udp", &format!("proto {proto}"));
            let profile = OpenVpnProfile::parse(source.into()).unwrap();
            let target = profile.remotes()[0].numeric_target().unwrap();
            let namespace = NetworkNamespace {
                device: 6,
                inode: 7,
            };
            let offer = TransportOffer {
                generation: 1,
                state: 1,
                target: target.to_abi(),
                socket_cookie: 5,
                namespace_device: 6,
                namespace_inode: 7,
                ..Default::default()
            };
            let compile = |o: &TransportOffer| {
                TransportReview::compile(o, &target, namespace, NonZeroU32::new(42).unwrap())
            };
            let review = compile(&offer).unwrap();
            assert_eq!((review.generation(), review.mark().get()), (1, 42));
            for mutation in 0..12 {
                let mut changed = offer;
                let expected = match mutation {
                    0 => {
                        changed.generation = 0;
                        TransportPolicyError::NotPending
                    }
                    1 => {
                        changed.state = 2;
                        TransportPolicyError::NotPending
                    }
                    2 => {
                        changed.error = 1;
                        TransportPolicyError::NotPending
                    }
                    3 => {
                        changed.mark = 42;
                        TransportPolicyError::Malformed
                    }
                    4 => {
                        changed.socket_cookie = 0;
                        TransportPolicyError::Malformed
                    }
                    5 => {
                        changed.namespace_inode = 0;
                        TransportPolicyError::Malformed
                    }
                    6 => {
                        changed.namespace_inode += 1;
                        TransportPolicyError::Namespace
                    }
                    7 => {
                        changed.namespace_device += 1;
                        TransportPolicyError::Namespace
                    }
                    8 => {
                        changed.target.remote.family = 9;
                        TransportPolicyError::Endpoint
                    }
                    9 => {
                        changed.target.remote.bytes[15] ^= 1;
                        TransportPolicyError::Endpoint
                    }
                    10 => {
                        changed.target.port = 443;
                        TransportPolicyError::Endpoint
                    }
                    _ => {
                        changed.target.protocol = 1;
                        TransportPolicyError::Endpoint
                    }
                };
                assert_eq!(compile(&changed).err(), Some(expected));
            }
            assert_eq!(
                TransportReview::compile(
                    &offer,
                    &target,
                    NetworkNamespace {
                        device: 6,
                        inode: 0
                    },
                    NonZeroU32::new(42).unwrap()
                )
                .err(),
                Some(TransportPolicyError::Malformed)
            );
        }
    }

    #[test]
    fn windows_review_binds_exact_target_and_refuses_linux_identity() {
        for (host, proto) in [("198.51.100.1", "udp"), ("2001:db8::1", "tcp6-client")] {
            let source = include_str!("../../../../experiments/openvpn/fixture.ovpn")
                .replace("198.51.100.1", host)
                .replace("proto udp", &format!("proto {proto}"));
            let profile = OpenVpnProfile::parse(source.into()).unwrap();
            let target = profile.remotes()[0].numeric_target().unwrap();
            let offer = TransportOffer {
                generation: 3,
                state: 1,
                target: target.to_abi(),
                ..Default::default()
            };
            let index = NonZeroU32::new(12).unwrap();
            let review = InterfaceReview::compile(&offer, &target, index).unwrap();
            assert_eq!((review.generation(), review.interface().get()), (3, 12));
            for mutation in 0..9 {
                let mut changed = offer;
                let expected = match mutation {
                    0 => {
                        changed.generation = 0;
                        TransportPolicyError::NotPending
                    }
                    1 => {
                        changed.state = 2;
                        TransportPolicyError::NotPending
                    }
                    2 => {
                        changed.mark = 1;
                        TransportPolicyError::Malformed
                    }
                    3 => {
                        changed.socket_cookie = 5;
                        TransportPolicyError::Malformed
                    }
                    4 => {
                        changed.namespace_device = 6;
                        TransportPolicyError::Malformed
                    }
                    5 => {
                        changed.namespace_inode = 7;
                        TransportPolicyError::Malformed
                    }
                    6 => {
                        changed.target.remote.bytes[15] ^= 1;
                        TransportPolicyError::Endpoint
                    }
                    7 => {
                        changed.target.port = 443;
                        TransportPolicyError::Endpoint
                    }
                    _ => {
                        changed.target.protocol ^= 6 ^ 17;
                        TransportPolicyError::Endpoint
                    }
                };
                assert_eq!(
                    InterfaceReview::compile(&changed, &target, index).err(),
                    Some(expected)
                );
            }
        }
    }

    #[test]
    fn phone_review_binds_exact_target_and_refuses_linux_identity() {
        for (host, proto) in [("198.51.100.1", "udp"), ("2001:db8::1", "tcp6-client")] {
            let source = include_str!("../../../../experiments/openvpn/fixture.ovpn")
                .replace("198.51.100.1", host)
                .replace("proto udp", &format!("proto {proto}"));
            let profile = OpenVpnProfile::parse(source.into()).unwrap();
            let target = profile.remotes()[0].numeric_target().unwrap();
            let offer = TransportOffer {
                generation: 3,
                state: 1,
                target: target.to_abi(),
                ..Default::default()
            };
            assert_eq!(
                ProtectedReview::compile(&offer, &target)
                    .unwrap()
                    .generation(),
                3
            );
            type Change = fn(&mut TransportOffer);
            let refused: [(Change, TransportPolicyError); 11] = [
                (|o| o.generation = 0, TransportPolicyError::NotPending),
                (|o| o.state = 2, TransportPolicyError::NotPending),
                (|o| o.error = 1, TransportPolicyError::NotPending),
                (|o| o.mark = 1, TransportPolicyError::Malformed),
                (|o| o.socket_cookie = 5, TransportPolicyError::Malformed),
                (|o| o.namespace_device = 6, TransportPolicyError::Malformed),
                (|o| o.namespace_inode = 7, TransportPolicyError::Malformed),
                (
                    |o| o.target.remote.family ^= 4 ^ 6,
                    TransportPolicyError::Endpoint,
                ),
                (
                    |o| o.target.remote.bytes[15] ^= 1,
                    TransportPolicyError::Endpoint,
                ),
                (|o| o.target.port = 443, TransportPolicyError::Endpoint),
                (
                    |o| o.target.protocol ^= 6 ^ 17,
                    TransportPolicyError::Endpoint,
                ),
            ];
            for (change, expected) in refused {
                let mut changed = offer;
                change(&mut changed);
                assert_eq!(
                    ProtectedReview::compile(&changed, &target).err(),
                    Some(expected)
                );
            }
        }
    }
}
