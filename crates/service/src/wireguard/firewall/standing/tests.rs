use super::super::tests::FakeNft;
use super::*;

fn sessions(ids: &[Uuid]) -> BTreeSet<Uuid> {
    ids.iter().copied().collect()
}

fn comments(guard: &StandingGuard<FakeNft>) -> Vec<String> {
    guard
        .nft
        .objects
        .borrow()
        .iter()
        .filter_map(|object| object["rule"]["comment"].as_str())
        .map(|comment| comment.trim_start_matches("mastervpn:lockdown:").to_owned())
        .collect()
}

#[tokio::test]
async fn blocks_everything_but_address_configuration_and_the_controllers_own_packets() {
    let guard = StandingGuard::new(FakeNft::default());
    let local = ["192.168.1.0/24".parse().unwrap()];
    let policy = StandingPolicy::new(false, &local, &BTreeSet::new(), false, &[0]).unwrap();
    guard.install(&policy).await.unwrap();
    assert!(guard.check(&policy).await.unwrap());
    assert_eq!(
        comments(&guard),
        [
            "loopback", "lookup", "dhcp", "dhcp6", "neighbor", "neighbor", "neighbor", "block"
        ]
    );
    // Local networks are dropped too unless allowed.
    assert!(
        !guard
            .nft
            .objects
            .borrow()
            .iter()
            .any(|object| object.get("set").is_some())
    );
    let rules = policy.objects();
    let lookup = rules
        .iter()
        .find(|object| object["rule"]["comment"] == "mastervpn:lockdown:lookup")
        .unwrap();
    // Only the lookups' exact mark, from root's sockets, and only to DNS:
    // CAP_NET_RAW alone may set a mark, so the mark proves nothing.
    assert_eq!(
        lookup["rule"]["expr"],
        json!([
            equal(meta("mark"), json!(0x6d00_0000u32)),
            equal(meta("skuid"), json!(0)),
            equal(payload("udp", "dport"), json!(53)),
            {"accept": null}
        ])
    );
    // DHCP only from the clients' users, one rule each.
    let networkd =
        StandingPolicy::new(false, &[], &BTreeSet::new(), false, &[998, 0, 998]).unwrap();
    let dhcp: Vec<_> = networkd
        .objects()
        .into_iter()
        .filter(|object| object["rule"]["comment"] == "mastervpn:lockdown:dhcp")
        .map(|object| object["rule"]["expr"][0].clone())
        .collect();
    assert_eq!(
        dhcp,
        [
            equal(meta("skuid"), json!(0)),
            equal(meta("skuid"), json!(998))
        ]
    );
    assert_eq!(
        super::super::routing::table_id(Uuid::new_v4()).get() & 0xff00_0000,
        LOOKUP_MARK
    );
}

#[tokio::test]
async fn sessions_and_a_pause_come_first_and_local_networks_before_the_drop() {
    let guard = StandingGuard::new(FakeNft::default());
    let id = Uuid::new_v4();
    let local = [
        "192.168.1.0/24".parse().unwrap(),
        "fd00:1::/64".parse().unwrap(),
    ];
    let policy = StandingPolicy::new(true, &local, &sessions(&[id]), true, &[0]).unwrap();
    guard.install(&policy).await.unwrap();
    let listed = comments(&guard);
    assert_eq!(listed[..2], [format!("session:{id}"), "pause".into()]);
    assert_eq!(listed[listed.len() - 3..], ["local", "local", "block"]);
    let objects = guard.nft.objects.borrow().clone();
    let set = |name: &str| {
        objects
            .iter()
            .find(|object| object["set"]["name"] == name)
            .unwrap()["set"]["elem"]
            .clone()
    };
    assert_eq!(
        set("local4"),
        json!([
            {"prefix": {"addr": "192.168.1.0", "len": 24}},
            {"prefix": {"addr": "224.0.0.0", "len": 24}},
            "239.255.255.250",
            "255.255.255.255"
        ])
    );
    assert_eq!(
        set("local6"),
        json!([
            {"prefix": {"addr": "fd00:1::", "len": 64}},
            {"prefix": {"addr": "ff02::", "len": 16}}
        ])
    );
}

#[tokio::test]
async fn a_change_replaces_the_table_in_one_transaction_and_removal_takes_all_of_it() {
    let guard = StandingGuard::new(FakeNft::default());
    let id = Uuid::new_v4();
    let blocking = StandingPolicy::new(false, &[], &BTreeSet::new(), false, &[0]).unwrap();
    let deferring = StandingPolicy::new(false, &[], &sessions(&[id]), false, &[0]).unwrap();
    guard.install(&blocking).await.unwrap();
    // Installing what is already there runs nothing.
    guard.nft.reject.set(true);
    guard.install(&blocking).await.unwrap();
    guard.nft.reject.set(false);
    guard.install(&deferring).await.unwrap();
    assert!(guard.check(&deferring).await.unwrap());
    assert!(!guard.check(&blocking).await.unwrap());
    // Back to blocking even when the acknowledgement is lost.
    guard.nft.lose_ack.set(true);
    guard.install(&blocking).await.unwrap();
    assert!(guard.check(&blocking).await.unwrap());
    // A rejected change leaves the old table and reports failure.
    guard.nft.reject.set(true);
    assert!(guard.install(&deferring).await.is_err());
    assert!(guard.check(&blocking).await.unwrap());
    // Anything added to the table is replaced, not kept.
    guard
        .nft
        .objects
        .borrow_mut()
        .push(json!({"rule": {"family": "inet",
        "table": TABLE, "chain": CHAIN, "handle": 99, "expr": [{"accept": null}]}}));
    assert!(!guard.check(&blocking).await.unwrap());
    guard.install(&blocking).await.unwrap();
    assert!(guard.check(&blocking).await.unwrap());
    guard.remove().await.unwrap();
    assert!(guard.nft.objects.borrow().is_empty());
    guard.remove().await.unwrap();
    assert!(!guard.check(&blocking).await.unwrap());
}

#[tokio::test]
async fn a_flowtable_means_not_enforced() {
    let guard = StandingGuard::new(FakeNft::default());
    let policy = StandingPolicy::new(false, &[], &BTreeSet::new(), false, &[0]).unwrap();
    guard.install(&policy).await.unwrap();
    guard.nft.objects.borrow_mut().push(
        json!({"flowtable": {"family": "inet", "table": "other", "name": "fast", "handle": 50}}),
    );
    assert!(!guard.check(&policy).await.unwrap());
}

#[test]
fn bounds_sessions_and_local_networks() {
    let many: Vec<Uuid> = (0..=MAX_SESSIONS).map(|_| Uuid::new_v4()).collect();
    assert!(StandingPolicy::new(false, &[], &sessions(&many), false, &[0]).is_err());
    let local: Vec<IpNet> = (0..=MAX_LOCAL as u32)
        .map(|n| IpNet::new(std::net::Ipv4Addr::from(0x0a00_0000 + n * 512).into(), 24).unwrap())
        .collect();
    assert!(StandingPolicy::new(true, &local, &BTreeSet::new(), false, &[0]).is_err());
    // Not allowed: local networks are not even kept.
    assert!(StandingPolicy::new(false, &local, &BTreeSet::new(), false, &[0]).is_ok());
}

#[tokio::test]
async fn only_sessions_whose_guard_exists_are_let_through() {
    let guard = StandingGuard::new(FakeNft::default());
    let (live, gone) = (Uuid::new_v4(), Uuid::new_v4());
    guard.nft.objects.borrow_mut().push(
        json!({"table": {"family": "inet", "name": super::super::table_name(live), "handle": 7}}),
    );
    assert_eq!(
        guard
            .existing_sessions(&sessions(&[live, gone]))
            .await
            .unwrap(),
        sessions(&[live])
    );
    assert!(
        guard
            .existing_sessions(&BTreeSet::new())
            .await
            .unwrap()
            .is_empty()
    );
}
