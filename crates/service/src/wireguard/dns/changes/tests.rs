use super::*;

const OWNER: &str = ":1.42";

fn property(sender: &str, path: &str, interface: &str, member: &str) -> Message {
    Message::signal(path, interface, member)
        .unwrap()
        .sender(sender)
        .unwrap()
        // Deliberately no property values: hints never establish policy.
        .build(&())
        .unwrap()
}

fn changed(sender: &str, service: &str) -> Message {
    Message::signal("/org/freedesktop/DBus", DBUS, "NameOwnerChanged")
        .unwrap()
        .sender(sender)
        .unwrap()
        .build(&(service, OWNER, ":1.43"))
        .unwrap()
}

fn dns() -> Message {
    property(
        OWNER,
        PATH,
        "org.freedesktop.DBus.Properties",
        "PropertiesChanged",
    )
}

#[test]
fn property_hints_require_the_pinned_sender_signal_and_resolver_path() {
    let rules = Rules::new(OWNER).unwrap();
    assert!(Rules::new(SERVICE).is_err());
    for path in [PATH, "/org/freedesktop/resolve1/link/_42"] {
        assert_eq!(
            rules.activity(&property(
                OWNER,
                path,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged"
            )),
            Activity::Changed
        );
    }
    for (sender, path, interface, member) in [
        (
            ":1.99",
            PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        ),
        (
            OWNER,
            "/org/freedesktop/resolve1_fake",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        ),
        (
            OWNER,
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        ),
        (
            OWNER,
            PATH,
            "org.freedesktop.resolve1.Manager",
            "PropertiesChanged",
        ),
        (
            OWNER,
            PATH,
            "org.freedesktop.DBus.Properties",
            "SomethingElse",
        ),
    ] {
        assert_eq!(
            rules.activity(&property(sender, path, interface, member)),
            Activity::Ignore
        );
    }
    let call = Message::method(PATH, "PropertiesChanged")
        .unwrap()
        .sender(OWNER)
        .unwrap()
        .interface("org.freedesktop.DBus.Properties")
        .unwrap()
        .build(&())
        .unwrap();
    assert_eq!(rules.activity(&call), Activity::Ignore);
}

#[test]
fn only_the_bus_can_report_replacement_of_the_resolver_owner() {
    let rules = Rules::new(OWNER).unwrap();
    assert_eq!(rules.activity(&changed(DBUS, SERVICE)), Activity::OwnerLost);
    // A directed signal from another bus client is not a broker notification.
    let forged = changed(":1.99", SERVICE);
    assert!(!rules.owner.matches(&forged).unwrap());
    assert_eq!(rules.activity(&forged), Activity::Ignore);
    assert_eq!(
        rules.activity(&changed(DBUS, "org.example.Other")),
        Activity::Ignore
    );
    let malformed = property(DBUS, "/org/freedesktop/DBus", DBUS, "NameOwnerChanged");
    assert_eq!(rules.activity(&malformed), Activity::Ignore);
}

#[tokio::test(start_paused = true)]
async fn hints_are_throttled_and_owner_loss_closes_the_source_for_polling_fallback() {
    let (sender, mut receiver) = watch::channel(());
    let worker = tokio::spawn(async move {
        forward(
            stream::iter([Ok(dns()), Ok(dns()), Ok(changed(DBUS, SERVICE)), Ok(dns())]),
            &Rules::new(OWNER).unwrap(),
            &sender,
        )
        .await
    });
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(receiver.has_changed().unwrap());
    receiver.borrow_and_update();
    tokio::time::advance(Duration::from_millis(249)).await;
    assert!(!receiver.has_changed().unwrap());
    tokio::time::advance(Duration::from_millis(1)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(receiver.has_changed().unwrap());
    receiver.borrow_and_update();
    tokio::time::advance(Duration::from_millis(250)).await;
    assert!(matches!(
        worker.await.unwrap(),
        Err(EngineError::DnsUnavailable)
    ));
    assert!(receiver.changed().await.is_err());
}

#[tokio::test]
async fn transport_errors_and_end_of_stream_disable_notifications_without_policy_claims() {
    for signals in [vec![], vec![Err(zbus::Error::Failure("synthetic".into()))]] {
        let (sender, mut receiver) = watch::channel(());
        let error = !signals.is_empty();
        let result = forward(stream::iter(signals), &Rules::new(OWNER).unwrap(), &sender).await;
        assert_eq!(result.is_err(), error);
        assert!(!receiver.has_changed().unwrap());
        drop(sender);
        assert!(receiver.changed().await.is_err());
    }
}

#[tokio::test]
#[ignore = "requires root, private mount/network namespaces and a resolver in that network namespace"]
async fn private_resolver_dns_change_reaches_monitor() {
    use super::super::{Change, Resolver};
    use futures_util::TryStreamExt;
    use rtnetlink::LinkDummy;

    crate::wireguard::openvpn::require_isolation().expect("isolated VM namespaces required");
    // The namespace check refuses a host resolver before any DNS mutation.
    let resolver = Resolved::connect()
        .await
        .expect("authenticated private resolver required");
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let network = tokio::spawn(connection);
    let name = format!("mvdr{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    handle
        .link()
        .add(LinkDummy::new(&name).up().build())
        .execute()
        .await
        .unwrap();
    let link = handle
        .link()
        .get()
        .match_name(name)
        .execute()
        .try_next()
        .await
        .unwrap()
        .unwrap();
    let index = link.header.index;
    let server: std::net::IpAddr = "192.0.2.53".parse().unwrap();
    let result: Result<(), Box<dyn std::error::Error>> = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while resolver.read(index).await?.is_none() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Ok::<_, EngineError>(())
        })
        .await??;
        let monitor = Monitor::start();
        let mut changes = monitor.changes();
        // The first value confirms subscription and the post-subscription owner check.
        tokio::time::timeout(Duration::from_secs(10), changes.changed()).await??;
        resolver
            .change(index, Change::Servers(vec![server]))
            .await?;
        tokio::time::timeout(Duration::from_secs(2), changes.changed()).await??;
        if resolver
            .read(index)
            .await?
            .is_none_or(|state| state.servers != [server])
        {
            return Err("owned link DNS was not updated".into());
        }
        Ok(())
    }
    .await;
    // Removing the exact owned link also removes its private resolver settings.
    handle.link().del(index).execute().await.unwrap();
    network.abort();
    result.unwrap();
}
