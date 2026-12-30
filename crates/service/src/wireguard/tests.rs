use super::journal::tests::Directory;
use super::*;
use crate::wireguard::{
    dns::current::{CurrentResolver, RESTART_GRACE, tests::Machine},
    routing::HelperRoute,
};
use mastervpn_core::config::parse_profile;
use std::{fs, path::PathBuf};

mod retry;

#[tokio::test]
async fn connection_verification_rejects_link_route_address_dns_and_guard_changes() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    assert!(!device.verify(&config, &routes).await.unwrap().established());
    let guard = serde_json::to_value(&device.guard).unwrap();
    assert_eq!(guard["resolverUser"], 989);
    for stage in [
        "verify_addresses",
        "verify_routes",
        "verify_dns",
        "verify_guard",
    ] {
        device.backend.fail_at = Some(stage);
        assert!(device.verify(&config, &routes).await.is_err());
    }
    // The link vanishing mid-check is tunnel loss, not a policy fault.
    device.backend.fail_at = None;
    for stage in ["verify_routes", "verify_dns", "verify_guard"] {
        let (link, dns) = (device.backend.link.clone(), device.backend.dns.clone());
        device.backend.lose_link_at = Some(stage);
        assert_eq!(
            device.verify(&config, &routes).await,
            Err(EngineError::NotRunning)
        );
        (device.backend.link, device.backend.dns) = (link, dns);
        device.backend.owned_routes = true;
    }
    // A changed guard is one, whatever became of the link.
    let link = device.backend.link.clone();
    device.backend.link_going = true;
    let permitted = device.backend.guard_state.replace(None);
    assert_eq!(
        device.verify(&config, &routes).await,
        Err(EngineError::FirewallVerification)
    );
    device.backend.guard_state = permitted;
    device.backend.link = link;
    device.backend.link.as_mut().unwrap().up = false;
    assert_eq!(
        device.verify(&config, &routes).await,
        Err(EngineError::NotRunning)
    );
    device.stop().await.unwrap();
}

#[derive(Default)]
pub(super) struct FakeBackend {
    link: Option<LinkIdentity>,
    pub(super) fail_at: Option<&'static str>,
    fail_delete: bool,
    lost_delete_ack: bool,
    pub(super) history: Vec<&'static str>,
    configured: bool,
    block_journal_commit: Option<PathBuf>,
    owned_routes: bool,
    pub(super) owned_rules: bool,
    pub(super) helper_route: Option<HelperRoute>,
    pub(super) guard_state: Option<Option<u32>>,
    /// The addresses the guard holds to the tunnel, and those of the link.
    guarded_addresses: Vec<IpAddr>,
    link_addresses: Vec<IpAddr>,
    pub(super) dns: Option<DnsPlan>,
    uncertain_dns: bool,
    /// The real following of a resolver that comes and goes; without it `dns`
    /// alone stands for the link's settings.
    pub(super) resolver: Option<CurrentResolver<Machine>>,
    pub(super) guard_gate: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// Destinations and blocked prefixes of the last applied route plan.
    pub(super) applied_routes: Option<(Vec<ipnet::IpNet>, Vec<ipnet::IpNet>)>,
    /// Delete the link, its routes and DNS when this step runs, then fail it, as a concurrent
    /// `ip link del` would.
    pub(super) lose_link_at: Option<&'static str>,
    /// The link goes during the next check of the guard, which finds nothing
    /// wrong with it.
    pub(super) link_going: bool,
    pub(super) mtu: Option<u16>,
    /// The request id of the last IPsec flush.
    pub(super) flushed: Option<u32>,
    /// The names of the open sign-in window.
    pub(super) sign_in: std::sync::Arc<std::sync::Mutex<Option<Vec<String>>>>,
    /// Another VPN answers every name.
    pub(super) other_dns: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Follows a session until its controller has stopped. Once Status says that
/// an attempt is over, or connected, no sign-in window is open.
pub(super) async fn no_window_outlives_its_attempt(
    mut snapshots: tokio::sync::watch::Receiver<
        mastervpn_core::connection::model::ConnectionSnapshot,
    >,
    window: std::sync::Arc<std::sync::Mutex<Option<Vec<String>>>>,
) {
    use mastervpn_core::connection::model::ConnectionPhase;
    loop {
        let phase = snapshots.borrow_and_update().phase;
        if matches!(
            phase,
            ConnectionPhase::Connected | ConnectionPhase::Failed | ConnectionPhase::Disconnected
        ) {
            assert_eq!(*window.lock().unwrap(), None, "{phase:?} with a window");
        }
        if snapshots.changed().await.is_err() {
            break;
        }
    }
}

impl FakeBackend {
    /// A link brought up by a helper, as pppd would.
    pub(super) fn add_link(&mut self, name: &str) {
        self.link = Some(LinkIdentity {
            counters: Some((7, 9)),
            index: 42,
            name: name.into(),
            alias: String::new(),
            wireguard: false,
            up: true,
        });
    }
    /// Whether a window was open. Whoever watches the session's state sees it
    /// once more before the window is gone.
    async fn end_window(&mut self) -> bool {
        if self.sign_in.lock().unwrap().is_none() {
            return false;
        }
        tokio::task::yield_now().await;
        self.sign_in.lock().unwrap().take().is_some()
    }
    fn guard_addresses(&mut self, policy: &GuardPolicy) {
        let policy = serde_json::to_value(policy).unwrap();
        self.guarded_addresses = policy
            .get("tunnelAddresses")
            .map(|addresses| serde_json::from_value(addresses.clone()).unwrap())
            .unwrap_or_default();
    }
    /// In every state of the guard, and until the link is gone.
    fn assert_addresses_guarded(&self) {
        if self.guard_state.is_some() {
            for address in &self.link_addresses {
                assert!(self.guarded_addresses.contains(address), "{address}");
            }
        }
    }
    pub(super) fn has_link(&self) -> bool {
        self.link.is_some()
    }
    pub(super) fn dns(&self) -> Option<&DnsPlan> {
        self.dns.as_ref()
    }
}

impl super::remote::LinkBackend for FakeBackend {
    fn set_cancellation(&mut self, _: tokio::sync::watch::Receiver<bool>) {}
    async fn create_xfrm(&mut self, name: &str, _: u32, _: u16) -> Result<u32, EngineError> {
        self.step("create_xfrm")?;
        self.configured = true;
        self.add_link(name);
        self.link.as_mut().unwrap().up = false;
        Ok(42)
    }
    async fn create_device(
        &mut self,
        name: &str,
        _: u16,
    ) -> Result<std::os::fd::OwnedFd, EngineError> {
        self.step("create_device")?;
        self.configured = true;
        self.add_link(name);
        self.link.as_mut().unwrap().up = false;
        Ok(fs::File::open("/dev/null").unwrap().into())
    }
    async fn limit_mtu(&mut self, index: u32, mtu: u16) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        self.mtu = Some(mtu);
        self.step("limit_mtu")
    }
    async fn inspect_link(
        &mut self,
        name: &str,
        index: Option<u32>,
    ) -> Result<Option<(u32, Option<(u64, u64)>)>, EngineError> {
        match &self.link {
            Some(link) if index.map_or(link.name == name, |index| link.index == index) => {
                if link.name == name && !link.wireguard {
                    Ok(Some((link.index, link.counters)))
                } else {
                    Err(EngineError::OwnershipChanged)
                }
            }
            _ => Ok(None),
        }
    }
    async fn route_helper(&mut self, route: HelperRoute) -> Result<(), EngineError> {
        self.step("route_helper")?;
        self.owned_rules = true;
        self.helper_route = Some(route);
        Ok(())
    }
    async fn verify_helper_route(&mut self, route: HelperRoute) -> Result<(), EngineError> {
        if self.helper_route == Some(route) {
            Ok(())
        } else {
            Err(EngineError::RoutingVerification)
        }
    }
    async fn open_sign_in(
        &mut self,
        id: Uuid,
        policy: &GuardPolicy,
        sites: crate::sign_in::Sites,
        ends: std::time::Duration,
    ) -> Result<(), EngineError> {
        super::openvpn::tun::TunBackend::open_sign_in(self, id, policy, sites, ends).await
    }
    async fn close_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) -> Result<(), EngineError> {
        super::openvpn::tun::TunBackend::close_sign_in(self, id, policy).await
    }
    async fn end_left_sign_in(&mut self, id: Uuid, policy: &GuardPolicy) {
        super::openvpn::tun::TunBackend::end_left_sign_in(self, id, policy).await
    }
    async fn flush_ipsec(&mut self, reqid: u32) -> Result<(), EngineError> {
        self.flushed = Some(reqid);
        self.step("flush_ipsec")
    }
}

impl FakeBackend {
    fn step(&mut self, name: &'static str) -> Result<(), EngineError> {
        self.history.push(name);
        if self.lose_link_at == Some(name) {
            self.lose_link_at = None;
            self.link = None;
            self.dns = None;
            self.owned_routes = false;
            return Err(EngineError::RoutingVerification);
        }
        if self.fail_at == Some(name) {
            Err(EngineError::Netlink)
        } else {
            Ok(())
        }
    }
}

impl super::openvpn::tun::TunBackend for FakeBackend {
    fn set_cancellation(&mut self, _: tokio::sync::watch::Receiver<bool>) {}
    async fn open_sign_in(
        &mut self,
        _: Uuid,
        _: &GuardPolicy,
        sites: crate::sign_in::Sites,
        _: std::time::Duration,
    ) -> Result<(), EngineError> {
        assert_eq!(self.guard_state, Some(None), "the guard blocks first");
        *self.sign_in.lock().unwrap() = Some(sites.domains(&[]));
        self.step("open_sign_in")
    }
    async fn close_sign_in(&mut self, _: Uuid, _: &GuardPolicy) -> Result<(), EngineError> {
        if self.end_window().await {
            self.step("close_sign_in")?;
        }
        Ok(())
    }
    async fn end_left_sign_in(&mut self, _: Uuid, _: &GuardPolicy) {
        if self.end_window().await {
            self.guard_state = Some(None);
        }
    }
    async fn create_tun(
        &mut self,
        id: Uuid,
        _: u16,
    ) -> Result<super::openvpn::tun::TunDevice, EngineError> {
        assert!(self.sign_in.lock().unwrap().is_none(), "the window ended");
        self.step("create_tun")?;
        self.configured = true;
        self.link = Some(LinkIdentity {
            counters: Some((0, 0)),
            index: 42,
            name: super::openvpn::tun_name(id),
            alias: format!("mastervpn:openvpn:{id}"),
            wireguard: false,
            up: false,
        });
        Ok(super::openvpn::tun::TunDevice {
            index: 42,
            fd: fs::File::open("/dev/null").unwrap().into(),
        })
    }
    async fn inspect_tun(
        &mut self,
        id: Uuid,
        index: Option<u32>,
        active: Option<u16>,
    ) -> Result<Option<u32>, EngineError> {
        self.step("inspect_tun")?;
        if let Some(link) = &self.link {
            if link.wireguard
                || link.name != super::openvpn::tun_name(id)
                || link.alias != format!("mastervpn:openvpn:{id}")
                || index.is_some_and(|index| index != link.index)
                || (active.is_some() && !link.up)
            {
                return Err(EngineError::OwnershipChanged);
            }
            Ok(Some(link.index))
        } else {
            Ok(None)
        }
    }
    fn close_tun(&mut self, device: super::openvpn::tun::TunDevice) {
        self.history.push("close_tun");
        drop(device);
        self.assert_addresses_guarded();
        self.link_addresses.clear();
        self.link = None;
        self.owned_routes = false;
    }
}

impl Backend for FakeBackend {
    async fn pin_other_vpns(&mut self) -> Result<Vec<OtherVpn>, EngineError> {
        if self.fail_at == Some("pin_other_vpns") {
            return Err(EngineError::TailscaleExitNode);
        }
        Ok(Vec::new())
    }
    async fn resolver_user(&mut self) -> Result<Option<u32>, EngineError> {
        match &mut self.resolver {
            Some(resolver) => resolver.user().await.map(Some),
            None => Ok(Some(989)),
        }
    }
    async fn verify_addresses(
        &mut self,
        _index: u32,
        _addresses: &[ipnet::IpNet],
        _alone: bool,
    ) -> Result<(), EngineError> {
        self.step("verify_addresses")
    }
    async fn dns_available(&mut self) -> Result<(), EngineError> {
        self.step("dns_available")?;
        if self.other_dns.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(EngineError::OtherDns);
        }
        Ok(())
    }
    async fn apply_dns(&mut self, index: u32, plan: &DnsPlan) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        self.dns = Some(plan.clone());
        self.step("apply_dns")?;
        if let Some(resolver) = &mut self.resolver {
            let (_cancel, cancelled) = tokio::sync::watch::channel(false);
            return resolver
                .apply(index, &[], plan, &Default::default(), &cancelled)
                .await;
        }
        if self.uncertain_dns {
            Err(EngineError::DnsUncertain)
        } else {
            Ok(())
        }
    }
    async fn verify_dns(&mut self, index: u32, plan: &DnsPlan) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        self.step("verify_dns")?;
        if let Some(resolver) = &mut self.resolver {
            let (_cancel, cancelled) = tokio::sync::watch::channel(false);
            return resolver
                .verify(index, &[], plan, &Default::default(), &cancelled)
                .await;
        }
        if self.dns.as_ref() == Some(plan) {
            Ok(())
        } else {
            Err(EngineError::DnsVerification)
        }
    }
    fn dns_settled(&mut self) {
        self.history.push("dns_settled");
        if let Some(resolver) = &mut self.resolver {
            resolver.settled();
        }
    }
    async fn clear_dns(&mut self, index: u32, plan: &DnsPlan) {
        assert_eq!(index, 42);
        self.history.push("clear_dns");
        self.dns = None;
        if let Some(resolver) = &mut self.resolver {
            resolver.clear(index, plan).await;
        }
    }
    async fn dns_removed(&mut self, index: u32) {
        assert_eq!(index, 42);
        assert!(self.link.is_none(), "the link goes first");
        self.history.push("dns_removed");
        if let Some(resolver) = &mut self.resolver {
            resolver.source().link_deleted();
            resolver.removed(index).await;
        }
    }
    async fn guard_available(&mut self, _: Uuid) -> Result<(), EngineError> {
        self.step("guard_available")
    }
    async fn arm_guard(&mut self, _: Uuid, policy: &GuardPolicy) -> Result<(), EngineError> {
        self.guard_addresses(policy);
        self.guard_state = Some(None);
        self.step("arm_guard")
    }
    async fn permit_guard(
        &mut self,
        _: Uuid,
        policy: &GuardPolicy,
        index: u32,
    ) -> Result<(), EngineError> {
        self.guard_addresses(policy);
        self.guard_state = Some(Some(index));
        self.step("permit_guard")
    }
    async fn verify_guard(
        &mut self,
        _: Uuid,
        _: &GuardPolicy,
        index: Option<u32>,
    ) -> Result<(), EngineError> {
        if let Some(gate) = self.guard_gate.take() {
            gate.notified().await;
        }
        self.step("verify_guard")?;
        if std::mem::take(&mut self.link_going) {
            self.link = None;
        }
        if self.guard_state == Some(index) {
            Ok(())
        } else {
            Err(EngineError::FirewallVerification)
        }
    }
    async fn block_guard(
        &mut self,
        _: Uuid,
        policy: &GuardPolicy,
        _: Option<u32>,
    ) -> Result<(), EngineError> {
        self.step("block_guard")?;
        self.guard_addresses(policy);
        self.assert_addresses_guarded();
        self.end_window().await;
        self.guard_state = Some(None);
        Ok(())
    }
    async fn release_guard(&mut self, _: Uuid, _: &GuardPolicy) -> Result<(), EngineError> {
        assert!(self.link.is_none(), "the link goes first");
        self.step("release_guard")?;
        self.guard_state = None;
        Ok(())
    }
    async fn find(
        &mut self,
        name: &str,
        index: Option<u32>,
    ) -> Result<Option<LinkIdentity>, EngineError> {
        Ok(self
            .link
            .clone()
            .filter(|link| index.map_or_else(|| link.name == name, |index| link.index == index)))
    }
    async fn create(&mut self, name: &str, alias: &str, _mtu: u16) -> Result<(), EngineError> {
        self.link = Some(LinkIdentity {
            counters: Some((0, 0)),
            index: 42,
            name: name.into(),
            alias: alias.into(),
            wireguard: true,
            up: false,
        });
        // Simulate a lost create ACK after the interface already exists.
        self.step("create")?;
        if let Some(path) = self.block_journal_commit.take() {
            fs::create_dir(path).unwrap();
        }
        Ok(())
    }
    async fn configure(
        &mut self,
        _name: &str,
        payload: Zeroizing<String>,
    ) -> Result<(), EngineError> {
        assert!(payload.contains("PrivateKey = "));
        assert!(!payload.contains("DNS = "));
        self.configured = true;
        self.step("configure")
    }
    async fn address(
        &mut self,
        index: u32,
        address: IpAddr,
        _prefix: u8,
    ) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        self.link_addresses.push(address);
        self.assert_addresses_guarded();
        self.step("address")
    }
    async fn activate(&mut self, index: u32) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        assert!(self.configured);
        self.link.as_mut().unwrap().up = true;
        self.step("activate")
    }
    async fn delete(&mut self, index: u32) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        self.history.push("delete");
        if self.fail_delete {
            return Err(EngineError::Netlink);
        }
        self.assert_addresses_guarded();
        self.link_addresses.clear();
        self.link = None;
        self.owned_routes = false;
        if self.lost_delete_ack {
            Err(EngineError::Timeout)
        } else {
            Ok(())
        }
    }
    async fn stats(&mut self, _name: &str, peers: &[String]) -> Result<DeviceStats, EngineError> {
        Ok(DeviceStats {
            received_bytes: 0,
            sent_bytes: 0,
            peer_count: peers.len() as u32,
            handshaken_peers: 0,
            latest_handshake: None,
        })
    }

    async fn routes_available(
        &mut self,
        _table: u32,
        _plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        self.step("routes_available")
    }
    async fn apply_routes(
        &mut self,
        index: u32,
        _table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        assert_eq!(index, 42);
        self.applied_routes = Some((plan.destinations().to_vec(), plan.blocked().to_vec()));
        self.owned_routes = true;
        self.owned_rules = true;
        self.step("apply_routes")
    }
    async fn remove_rules(&mut self, _table: u32) -> Result<(), EngineError> {
        self.step("remove_rules")?;
        self.owned_rules = false;
        self.helper_route = None;
        Ok(())
    }
    async fn verify_routes(
        &mut self,
        index: Option<u32>,
        _table: u32,
        plan: &RoutePlan,
    ) -> Result<(), EngineError> {
        self.step("verify_routes")?;
        // Verification checks the plan that was applied, never another one.
        if let Some((destinations, blocked)) = &self.applied_routes {
            assert_eq!(
                (plan.destinations(), plan.blocked()),
                (&destinations[..], &blocked[..])
            );
        }
        if (self.owned_routes || index.is_none()) && self.owned_rules {
            Ok(())
        } else {
            Err(EngineError::RoutingVerification)
        }
    }
    async fn verify_routes_removed(&mut self, _table: u32) -> Result<(), EngineError> {
        self.step("verify_routes_removed")?;
        if self.owned_routes || self.owned_rules {
            Err(EngineError::CleanupIncomplete)
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn routing_is_journaled_applied_after_activation_and_removed_before_the_device() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let plan = RoutePlan::compile(&config, mastervpn_core::policy::RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&plan))
        .await
        .unwrap();
    assert_eq!(
        device.backend.history,
        [
            "routes_available",
            "dns_available",
            "guard_available",
            "arm_guard",
            "verify_guard",
            "create",
            "configure",
            "address",
            "address",
            "apply_dns",
            "activate",
            "apply_routes",
            "permit_guard"
        ]
    );
    assert_eq!(device.journal.record().unwrap().routing, Some(true));
    device.stop().await.unwrap();
    assert_eq!(
        &device.backend.history[13..],
        [
            "block_guard",
            "clear_dns",
            "remove_rules",
            "delete",
            "verify_routes_removed",
            "dns_removed",
            "release_guard"
        ]
    );
    assert!(!device.backend.owned_rules && !device.backend.owned_routes);
}

#[tokio::test]
async fn route_failure_reconciles_partial_objects_and_conflicts_prevent_creation() {
    for stage in ["routes_available", "apply_routes"] {
        let directory = Directory::new();
        let mut device = Device::new(
            FakeBackend {
                fail_at: Some(stage),
                ..Default::default()
            },
            directory.open(),
        );
        let config = config();
        let plan =
            RoutePlan::compile(&config, mastervpn_core::policy::RouteSelection::Profile).unwrap();
        assert_eq!(
            device.start(&config, &endpoints(), Some(&plan)).await,
            Err(EngineError::Netlink)
        );
        assert!(device.backend.link.is_none());
        assert!(!device.backend.owned_rules && !device.backend.owned_routes);
        if stage == "routes_available" {
            device.reconcile(false).await.unwrap();
            assert_eq!(device.backend.history, ["routes_available"]);
            assert!(!device.retry_ready);
            assert!(device.backend.guard_state.is_none());
        }
        assert_eq!(
            directory.path.join("device.json").exists(),
            stage == "apply_routes"
        );
        if stage == "apply_routes" {
            assert_eq!(device.backend.guard_state, Some(None));
            assert_eq!(
                device.start(&config, &endpoints(), Some(&plan)).await,
                Err(EngineError::CleanupIncomplete)
            );
            device.stop().await.unwrap();
        } else {
            device.backend.fail_at = None;
            device
                .start(&config, &endpoints(), Some(&plan))
                .await
                .unwrap();
            device.stop().await.unwrap();
        }
    }
}

#[tokio::test]
async fn failed_route_cleanup_retains_the_journal_and_recovery_resumes_it() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let plan =
        RoutePlan::compile(&config, mastervpn_core::policy::RouteSelection::Profile).unwrap();
    device
        .start(&config, &endpoints(), Some(&plan))
        .await
        .unwrap();
    device.backend.fail_at = Some("remove_rules");
    assert_eq!(device.stop().await, Err(EngineError::Netlink));
    assert!(device.backend.link.is_some());
    assert!(directory.path.join("device.json").exists());
    let backend = FakeBackend {
        link: device.backend.link.clone(),
        owned_routes: true,
        owned_rules: true,
        ..Default::default()
    };
    drop(device);
    let mut recovered = Device::new(backend, directory.open());
    assert!(recovered.routing);
    recovered.stop().await.unwrap();
    assert_eq!(
        recovered.backend.history,
        [
            "block_guard",
            "clear_dns",
            "remove_rules",
            "delete",
            "verify_routes_removed",
            "dns_removed",
            "release_guard"
        ]
    );
    assert!(!directory.path.join("device.json").exists());
}

fn config() -> WireGuardConfig {
    parse_profile(Zeroizing::new(
        include_str!("../../../../tests/fixtures/wireguard-test.conf").into(),
    ))
    .unwrap()
    .wireguard
}

fn endpoints() -> Vec<SocketAddr> {
    vec!["192.0.2.2:51820".parse().unwrap()]
}

#[tokio::test]
async fn guard_failures_retain_blocking_policy_until_explicit_release() {
    for stage in [
        "arm_guard",
        "create",
        "configure",
        "apply_routes",
        "permit_guard",
    ] {
        let directory = Directory::new();
        let mut device = Device::new(
            FakeBackend {
                fail_at: Some(stage),
                ..Default::default()
            },
            directory.open(),
        );
        let config = config();
        let routes =
            RoutePlan::compile(&config, mastervpn_core::policy::RouteSelection::Full).unwrap();
        assert!(
            device
                .start(&config, &endpoints(), Some(&routes))
                .await
                .is_err()
        );
        assert!(device.backend.link.is_none());
        assert_eq!(device.backend.guard_state, Some(None));
        assert!(directory.path.join("device.json").exists());
        assert!(device.journal.record().unwrap().guard.is_some());
        let backend = FakeBackend {
            guard_state: Some(None),
            ..Default::default()
        };
        drop(device);
        let mut recovered = Device::new(backend, directory.open());
        assert_eq!(
            recovered.start(&config, &endpoints(), Some(&routes)).await,
            Err(EngineError::CleanupIncomplete)
        );
        recovered.stop().await.unwrap();
        assert_eq!(recovered.backend.guard_state, None);
        assert!(!directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn failed_guard_commit_cannot_create_unjournaled_protection_during_cleanup() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    fs::create_dir(directory.path.join("device.pending")).unwrap();
    let config = config();
    let routes = RoutePlan::compile(&config, mastervpn_core::policy::RouteSelection::Full).unwrap();
    assert!(
        device
            .start(&config, &endpoints(), Some(&routes))
            .await
            .is_err()
    );
    assert!(!device.guard_committed);
    assert!(device.reconcile(false).await.is_err());
    assert!(!device.backend.history.contains(&"arm_guard"));
    assert!(!device.backend.history.contains(&"block_guard"));
    fs::remove_dir(directory.path.join("device.pending")).unwrap();
    device.stop().await.unwrap();
    assert_eq!(device.backend.guard_state, None);
}

#[tokio::test]
async fn failed_guard_block_or_release_prevents_false_cleanup_success() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, mastervpn_core::policy::RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    device.backend.fail_at = Some("block_guard");
    assert!(device.stop().await.is_err());
    assert!(device.backend.link.is_some());
    device.backend.fail_at = Some("release_guard");
    assert!(device.stop().await.is_err());
    assert!(device.backend.link.is_none());
    assert_eq!(device.backend.guard_state, Some(None));
    assert!(device.journal.record().is_some());
    device.backend.fail_at = None;
    device.stop().await.unwrap();
    assert!(device.journal.record().is_none());
}

#[tokio::test]
async fn uncertain_dns_mutations_preserve_the_interface_and_blocking_guard_for_recovery() {
    let directory = Directory::new();
    let mut device = Device::new(
        FakeBackend {
            uncertain_dns: true,
            ..Default::default()
        },
        directory.open(),
    );
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    assert_eq!(
        device.start(&config, &endpoints(), Some(&routes)).await,
        Err(EngineError::DnsUncertain)
    );
    assert!(device.backend.link.is_some());
    assert_eq!(device.backend.guard_state, Some(None));
    assert!(!device.backend.history.contains(&"delete"));
    assert!(
        device
            .journal
            .record()
            .unwrap()
            .guard
            .as_ref()
            .unwrap()
            .dns()
            .is_some()
    );
    device.stop().await.unwrap();
    assert!(device.backend.link.is_none());
    assert!(device.backend.dns.is_none());
    assert!(device.journal.record().is_none());
}

#[tokio::test(start_paused = true)]
async fn cleanup_does_not_depend_on_what_the_resolver_says() {
    for obstruct in [Machine::hang, Machine::take_over] {
        let directory = Directory::new();
        let machine = Machine::new();
        let backend = FakeBackend {
            resolver: Some(CurrentResolver::new(machine.clone())),
            ..Default::default()
        };
        let mut device = Device::new(backend, directory.open());
        let config = config();
        let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
        device
            .start(&config, &endpoints(), Some(&routes))
            .await
            .unwrap();
        obstruct(&machine);
        // A session never goes on with settings it could not read back.
        assert!(device.verify(&config, &routes).await.is_err());
        // The link is what must be gone before the guard is.
        device.backend.fail_delete = true;
        assert!(device.stop().await.is_err());
        assert_eq!(device.backend.guard_state, Some(None));
        assert!(device.journal.record().is_some());
        device.backend.fail_delete = false;
        device.stop().await.unwrap();
        assert!(device.backend.link.is_none());
        assert_eq!(device.backend.guard_state, None);
        assert!(device.journal.record().is_none());
    }
}

#[tokio::test]
async fn creates_configures_activates_and_removes_only_the_owned_device() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    assert!(device.name.len() <= 15);
    device.start(&config(), &endpoints(), None).await.unwrap();
    assert_eq!(
        device.backend.history,
        ["create", "configure", "address", "address", "activate"]
    );
    assert_eq!(device.statistics().await.unwrap().handshaken_peers, 0);
    device.stop().await.unwrap();
    device.stop().await.unwrap();
    assert_eq!(
        device
            .backend
            .history
            .iter()
            .filter(|&&step| step == "delete")
            .count(),
        1
    );
    assert!(device.backend.link.is_none());
}

#[tokio::test]
async fn every_partial_setup_failure_reconciles_the_interface_including_lost_create_ack() {
    for step in ["create", "configure", "address", "activate"] {
        let backend = FakeBackend {
            fail_at: Some(step),
            ..Default::default()
        };
        let directory = Directory::new();
        let mut device = Device::new(backend, directory.open());
        assert_eq!(
            device.start(&config(), &endpoints(), None).await,
            Err(EngineError::Netlink)
        );
        assert!(device.backend.link.is_none());
        assert!(!device.creation_attempted);
        assert_eq!(device.backend.history.last(), Some(&"delete"));
    }
}

#[tokio::test]
async fn failed_cleanup_prevents_retry_until_an_explicit_successful_stop() {
    let backend = FakeBackend {
        fail_at: Some("configure"),
        fail_delete: true,
        ..Default::default()
    };
    let directory = Directory::new();
    let mut device = Device::new(backend, directory.open());
    assert_eq!(
        device.start(&config(), &endpoints(), None).await,
        Err(EngineError::CleanupIncomplete)
    );
    assert!(device.backend.link.is_some());
    assert_eq!(
        device.start(&config(), &endpoints(), None).await,
        Err(EngineError::CleanupIncomplete)
    );
    assert_eq!(
        device
            .backend
            .history
            .iter()
            .filter(|&&step| step == "create")
            .count(),
        1
    );
    device.backend.fail_delete = false;
    device.stop().await.unwrap();
    assert!(!device.creation_attempted);
}

#[tokio::test]
async fn preexisting_or_changed_interfaces_are_never_removed() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    device.backend.link = Some(LinkIdentity {
        counters: Some((0, 0)),
        index: 42,
        name: device.name.clone(),
        alias: "someone-else".into(),
        wireguard: true,
        up: false,
    });
    assert_eq!(
        device.start(&config(), &endpoints(), None).await,
        Err(EngineError::AlreadyExists)
    );
    assert!(device.backend.history.is_empty());
    device.backend.link = None;
    device.start(&config(), &endpoints(), None).await.unwrap();
    device.backend.link.as_mut().unwrap().alias = "someone-else".into();
    assert_eq!(device.stop().await, Err(EngineError::OwnershipChanged));
    assert!(device.backend.link.is_some());
    assert!(!device.backend.history.contains(&"delete"));
}

#[tokio::test]
async fn replacement_at_another_index_is_left_untouched_and_lost_delete_ack_is_reconciled() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    device.start(&config(), &endpoints(), None).await.unwrap();
    device.backend.link.as_mut().unwrap().index = 99;
    device.backend.link.as_mut().unwrap().alias = "someone-else".into();
    device.stop().await.unwrap();
    assert!(device.backend.link.is_some());
    assert!(!device.backend.history.contains(&"delete"));

    let directory = Directory::new();
    let mut device = Device::new(
        FakeBackend {
            lost_delete_ack: true,
            ..Default::default()
        },
        directory.open(),
    );
    device.start(&config(), &endpoints(), None).await.unwrap();
    device.stop().await.unwrap();
    assert!(!device.creation_attempted);
}

#[tokio::test]
async fn invalid_device_input_is_rejected_before_any_network_mutation() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    assert_eq!(
        device.start(&config(), &[], None).await,
        Err(EngineError::InvalidConfiguration)
    );
    let text = include_str!("../../../../tests/fixtures/wireguard-test.conf")
        .replace("MTU = 1420", "MTU = 1000");
    let invalid_mtu = parse_profile(Zeroizing::new(text)).unwrap();
    assert_eq!(
        device
            .start(&invalid_mtu.wireguard, &endpoints(), None)
            .await,
        Err(EngineError::InvalidConfiguration)
    );
    assert!(device.backend.history.is_empty());
    let plan = RoutePlan::compile(&config(), mastervpn_core::policy::RouteSelection::Full).unwrap();
    let narrower = parse_profile(Zeroizing::new(
        include_str!("../../../../tests/fixtures/wireguard-test.conf")
            .replace("0.0.0.0/0, ::/0", "10.0.0.0/8"),
    ))
    .unwrap();
    assert_eq!(
        device
            .start(&narrower.wireguard, &endpoints(), Some(&plan))
            .await,
        Err(EngineError::InvalidConfiguration)
    );
    assert!(device.backend.history.is_empty());
}

#[tokio::test]
async fn reopens_a_crashed_device_and_requires_recovery_before_another_start() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    device.start(&config(), &endpoints(), None).await.unwrap();
    let old_name = device.name.clone();
    let backend = FakeBackend {
        link: device.backend.link.clone(),
        ..Default::default()
    };
    drop(device); // Simulate loss of in-memory state, without calling stop.
    let mut recovered = Device::new(backend, directory.open());
    assert_eq!(recovered.name, old_name);
    assert_eq!(
        recovered.start(&config(), &endpoints(), None).await,
        Err(EngineError::CleanupIncomplete)
    );
    recovered.stop().await.unwrap();
    assert_eq!(recovered.backend.history, ["delete"]);
    assert!(!directory.path.join("device.json").exists());
    assert_ne!(recovered.name, old_name);
    recovered
        .start(&config(), &endpoints(), None)
        .await
        .unwrap();
    recovered.stop().await.unwrap();
}

#[tokio::test]
async fn recovers_create_intent_before_an_index_was_committed() {
    for exists in [false, true] {
        let directory = Directory::new();
        let mut journal = directory.open();
        journal.prepare(Uuid::new_v4(), false).unwrap();
        drop(journal);
        let mut device = Device::new(FakeBackend::default(), directory.open());
        if exists {
            device.backend.link = Some(LinkIdentity {
                counters: Some((0, 0)),
                index: 42,
                name: device.name.clone(),
                alias: device.alias.clone(),
                wireguard: true,
                up: false,
            });
        }
        device.stop().await.unwrap();
        assert!(device.backend.link.is_none());
        assert_eq!(device.backend.history.len(), usize::from(exists));
        assert!(!directory.path.join("device.json").exists());
    }
}

#[tokio::test]
async fn recovery_preserves_a_foreign_replacement_and_keeps_its_journal() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    device.start(&config(), &endpoints(), None).await.unwrap();
    let mut replacement = device.backend.link.clone().unwrap();
    replacement.alias = "foreign-owner".into();
    drop(device);
    let mut recovered = Device::new(
        FakeBackend {
            link: Some(replacement),
            ..Default::default()
        },
        directory.open(),
    );
    assert_eq!(recovered.stop().await, Err(EngineError::OwnershipChanged));
    assert!(recovered.backend.history.is_empty());
    assert!(directory.path.join("device.json").exists());
}

#[tokio::test]
async fn journal_failure_prevents_mutation_or_rolls_back_before_reuse() {
    for after_create in [false, true] {
        let directory = Directory::new();
        let pending = directory.path.join("device.pending");
        let backend = FakeBackend {
            block_journal_commit: after_create.then(|| pending.clone()),
            ..Default::default()
        };
        let mut device = Device::new(backend, directory.open());
        if !after_create {
            fs::create_dir(&pending).unwrap();
        }
        assert_eq!(
            device.start(&config(), &endpoints(), None).await,
            Err(if after_create {
                EngineError::CleanupIncomplete
            } else {
                EngineError::JournalIo
            })
        );
        assert!(device.backend.link.is_none());
        assert_eq!(
            device.backend.history,
            if after_create {
                vec!["create", "delete"]
            } else {
                vec![]
            }
        );
        assert_eq!(
            device.start(&config(), &endpoints(), None).await,
            Err(EngineError::CleanupIncomplete)
        );
        fs::remove_dir(pending).unwrap();
        device.stop().await.unwrap();
        device.start(&config(), &endpoints(), None).await.unwrap();
        device.stop().await.unwrap();
    }
}

#[tokio::test]
async fn cannot_report_clean_stop_until_journal_removal_succeeds() {
    let directory = Directory::new();
    let mut device = Device::new(FakeBackend::default(), directory.open());
    device.start(&config(), &endpoints(), None).await.unwrap();
    let record = directory.path.join("device.json");
    fs::remove_file(&record).unwrap();
    fs::create_dir(&record).unwrap();
    assert_eq!(device.stop().await, Err(EngineError::JournalInvalid));
    assert!(device.backend.link.is_none());
    assert!(device.creation_attempted);
    assert_eq!(
        device.start(&config(), &endpoints(), None).await,
        Err(EngineError::CleanupIncomplete)
    );
    fs::remove_dir(record).unwrap();
    device.stop().await.unwrap();
    assert!(!device.creation_attempted);
}

#[tokio::test(start_paused = true)]
async fn a_session_survives_a_resolver_restart_and_cleans_up_without_one() {
    let directory = Directory::new();
    let machine = Machine::new();
    let backend = FakeBackend {
        resolver: Some(CurrentResolver::new(machine.clone())),
        ..Default::default()
    };
    let mut device = Device::new(backend, directory.open());
    let config = config();
    let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
    device
        .start(&config, &endpoints(), Some(&routes))
        .await
        .unwrap();
    device.verify(&config, &routes).await.unwrap();
    let servers = machine.servers();
    assert!(!servers.is_empty());
    device.backend.dns_settled();
    machine.restart();
    device.verify(&config, &routes).await.unwrap();
    assert_eq!(machine.servers(), servers);
    machine.stop();
    device.verify(&config, &routes).await.unwrap();
    assert_eq!(device.backend.guard_state, Some(Some(42)));
    tokio::time::advance(RESTART_GRACE).await;
    assert_eq!(
        device.verify(&config, &routes).await,
        Err(EngineError::DnsUnavailable)
    );
    // As after any failed check: blocked first, then released by the user.
    device.reconcile(false).await.unwrap();
    assert_eq!(device.backend.guard_state, Some(None));
    device.stop().await.unwrap();
    assert!(device.backend.link.is_none());
    assert_eq!(device.backend.guard_state, None);
    assert!(device.journal.record().is_none());
}

#[tokio::test]
async fn disconnect_completes_after_a_resolver_restart_also_in_a_new_controller() {
    for new_controller in [false, true] {
        let directory = Directory::new();
        let machine = Machine::new();
        let backend = FakeBackend {
            resolver: Some(CurrentResolver::new(machine.clone())),
            ..Default::default()
        };
        let mut device = Device::new(backend, directory.open());
        let config = config();
        let routes = RoutePlan::compile(&config, RouteSelection::Full).unwrap();
        device
            .start(&config, &endpoints(), Some(&routes))
            .await
            .unwrap();
        machine.restart_keeping();
        if new_controller {
            let mut backend = std::mem::take(&mut device.backend);
            backend.resolver = Some(CurrentResolver::new(machine.clone()));
            drop(device);
            device = Device::new(backend, directory.open());
        }
        device.stop().await.unwrap();
        assert!(device.backend.link.is_none());
        assert_eq!(device.backend.guard_state, None);
        assert!(device.journal.record().is_none());
    }
}
