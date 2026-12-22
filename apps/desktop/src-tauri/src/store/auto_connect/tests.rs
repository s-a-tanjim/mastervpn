use super::*;
use crate::{
    network_identity::{Identity, address_for_tests},
    store::tests::{Vault, wireguard},
};
use mastervpn_core::import::{ImportedProfile, parse_import};

const NAME: &str = "vpn.example.com";
const NUMERIC: &str = "192.0.2.10";

fn store() -> ProfileStore<Vault> {
    ProfileStore::new(Connection::open_in_memory().unwrap(), Vault::default()).unwrap()
}

fn save(store: &mut ProfileStore<Vault>, host: &str) -> String {
    store.save("Office", &wireguard(host), true).unwrap().id
}

fn choice(profile_id: &str) -> AutoConnectInput {
    AutoConnectInput {
        profile_id: profile_id.into(),
        traffic: AutoConnectTraffic::Profile,
        destinations: vec![],
        allow_lan: true,
    }
}

fn approved(store: &ProfileStore<Vault>) -> bool {
    store.auto_connect().unwrap().unwrap().lookup_approved
}

/// A store whose one marked profile has an approved lookup.
fn approved_store() -> (ProfileStore<Vault>, String) {
    let mut store = store();
    let id = save(&mut store, NAME);
    store.set_auto_connect(Some(&choice(&id))).unwrap();
    assert!(!approved(&store), "marking a profile approves nothing");
    store.approve_lookup(&id, &[NAME.into()]).unwrap();
    assert!(approved(&store));
    (store, id)
}

#[test]
fn the_approval_survives_changes_that_keep_the_profile_and_its_server_name() {
    let (mut store, id) = approved_store();
    let mut input = choice(&id);
    input.traffic = AutoConnectTraffic::Selected;
    input.destinations = vec!["10.20.0.0/16".into()];
    input.allow_lan = false;
    store.set_auto_connect(Some(&input)).unwrap();
    store.set_stay_off_trusted(true).unwrap();
    store.rename(&id, "Renamed").unwrap();
    let revision = store.record(&id).unwrap().revision;
    store.update(&id, revision, &wireguard(NAME)).unwrap();
    let settings = store.auto_connect().unwrap().unwrap();
    assert!(settings.lookup_approved && settings.stay_off_trusted && !settings.allow_lan);
    assert_eq!(settings.traffic, AutoConnectTraffic::Selected);
    assert_eq!(settings.destinations, ["10.20.0.0/16"]);
}

#[test]
fn turning_auto_connect_off_drops_the_approval() {
    let (mut store, id) = approved_store();
    store.set_auto_connect(None).unwrap();
    assert_eq!(store.auto_connect().unwrap(), None);
    store.set_auto_connect(Some(&choice(&id))).unwrap();
    assert!(!approved(&store));
}

#[test]
fn marking_another_profile_drops_the_approval_even_for_the_same_server() {
    let (mut store, id) = approved_store();
    let other = save(&mut store, NAME);
    store.set_auto_connect(Some(&choice(&other))).unwrap();
    assert!(!approved(&store));
    store.set_auto_connect(Some(&choice(&id))).unwrap();
    assert!(!approved(&store));
}

#[test]
fn deleting_the_profile_turns_auto_connect_off() {
    let (mut store, id) = approved_store();
    store.delete(&id).unwrap();
    assert_eq!(store.auto_connect().unwrap(), None);
}

#[test]
fn editing_the_server_name_drops_the_approval_for_good() {
    let (mut store, id) = approved_store();
    store
        .update(&id, 1, &wireguard("other.example.com"))
        .unwrap();
    let settings = store.auto_connect().unwrap().unwrap();
    assert!(!settings.lookup_approved);
    assert_eq!(settings.server_names, ["other.example.com"]);
    // Going back to the approved name does not bring the approval back.
    store.update(&id, 2, &wireguard(NAME)).unwrap();
    assert!(!approved(&store));
}

#[test]
fn an_approval_for_other_names_is_refused_and_a_stored_one_is_not_believed() {
    let (mut store, id) = approved_store();
    let other = save(&mut store, "other.example.com");
    for (profile, names) in [
        (&id, vec!["other.example.com".to_owned()]),
        (&id, vec![]),
        (&other, vec!["other.example.com".to_owned()]),
    ] {
        assert!(store.approve_lookup(profile, &names).is_err());
    }
    store
        .db
        .execute(
            "UPDATE auto_connect SET approved_names = '[\"other.example.com\"]'",
            [],
        )
        .unwrap();
    assert!(!approved(&store));
}

#[test]
fn only_kept_profiles_and_choices_they_offer_can_be_marked() {
    let mut store = store();
    let kept = save(&mut store, NUMERIC);
    let session = store.save("Session", &wireguard(NUMERIC), false).unwrap();
    assert!(store.set_auto_connect(Some(&choice(&session.id))).is_err());
    assert!(store.set_stay_off_trusted(true).is_err(), "nothing marked");
    for (traffic, destinations) in [
        (AutoConnectTraffic::Full, vec![]),
        (AutoConnectTraffic::Ipv4, vec![]),
        (AutoConnectTraffic::Selected, vec![]),
        (AutoConnectTraffic::Profile, vec!["10.0.0.0/8".to_owned()]),
    ] {
        let input = AutoConnectInput {
            traffic,
            destinations,
            ..choice(&kept)
        };
        assert!(store.set_auto_connect(Some(&input)).is_err(), "{traffic:?}");
    }
    store.set_auto_connect(Some(&choice(&kept))).unwrap();
    let settings = store.auto_connect().unwrap().unwrap();
    assert!(settings.server_names.is_empty() && !settings.lookup_approved);
}

#[test]
fn reads_server_names_from_every_endpoint_form() {
    for (endpoint, name) in [
        ("VPN.example.com:51820", Some("vpn.example.com")),
        ("vpn.example.com:1194 (udp4)", Some("vpn.example.com")),
        ("vpn.example.com", Some("vpn.example.com")),
        ("192.0.2.10:51820", None),
        ("192.0.2.10", None),
        ("[2001:db8::10]:51820", None),
        ("[2001:db8::10]:1194 (udp6)", None),
        ("2001:db8::10", None),
    ] {
        assert_eq!(server_name(endpoint).as_deref(), name, "{endpoint}");
    }
}

#[test]
fn openvpn_covers_the_server_an_automatic_connection_uses() {
    let source = include_str!("../../../../../../experiments/openvpn/fixture.ovpn");
    let ImportedProfile::OpenVpn(profile) = parse_import(source.to_owned().into()).unwrap() else {
        panic!("an OpenVPN fixture");
    };
    let mut summary = profile.summary().clone();
    summary.endpoints = vec![
        "one.example.com:1194 (udp)".into(),
        "two.example.com:443 (tcp-client)".into(),
    ];
    assert_eq!(server_names(&summary), ["one.example.com"]);
}

fn network(id: &str, last: Option<u8>) -> Identity {
    Identity {
        id: id.into(),
        name: "Home".into(),
        gateway: last.map(address_for_tests),
    }
}

#[test]
fn a_network_is_trusted_only_by_its_identifier_and_gateway_together() {
    let mut store = store();
    let home = network("nm:home", Some(1));
    assert!(!store.is_trusted(&home).unwrap());
    assert!(store.trust_network(&network("nm:home", None)).is_err());
    store.trust_network(&home).unwrap();
    assert!(store.is_trusted(&home).unwrap());
    for other in [
        network("nm:home", Some(2)),
        network("nm:cafe", Some(1)),
        network("gateway", Some(1)),
        network("nm:home", None),
    ] {
        assert!(!store.is_trusted(&other).unwrap(), "{other:?}");
    }
    // Two saved networks do not combine into a third.
    store.trust_network(&network("nm:cafe", Some(2))).unwrap();
    assert!(!store.is_trusted(&network("nm:cafe", Some(1))).unwrap());
}

#[test]
fn trusted_networks_are_listed_once_and_removed_by_id() {
    let mut store = store();
    let mut home = network("nm:home", Some(1));
    store.trust_network(&home).unwrap();
    home.name = "Home 5G".into();
    store.trust_network(&home).unwrap();
    let saved = store.trusted_networks().unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "Home 5G");
    store.forget_network(saved[0].id).unwrap();
    assert!(store.trusted_networks().unwrap().is_empty());
    assert!(!store.is_trusted(&home).unwrap());
    for index in 0..MAX_TRUSTED_NETWORKS {
        store
            .trust_network(&network(&format!("nm:{index}"), Some(1)))
            .unwrap();
    }
    assert!(store.trust_network(&home).is_err());
    assert!(store.trust_network(&network("nm:0", Some(1))).is_ok());
}

#[test]
fn a_profile_qualifies_only_when_nothing_has_to_be_typed() {
    use crate::auto_connect::block;
    use mastervpn_core::model::AutoConnectBlock;
    let mut store = store();
    let session = store.save("Session", &wireguard(NUMERIC), false).unwrap();
    assert_eq!(block(&store, &session), Some(AutoConnectBlock::SessionOnly));
    let kept = store.save("WireGuard", &wireguard(NUMERIC), true).unwrap();
    assert_eq!(block(&store, &kept), None);
    let source = include_str!("../../../../../../experiments/openvpn/fixture.ovpn");
    let parsed = parse_import(source.to_owned().into()).unwrap();
    let password = store.save("Password", &parsed, true).unwrap();
    assert_eq!(
        block(&store, &password),
        Some(AutoConnectBlock::PasswordNotSaved)
    );
    store.remember_login(&password.id, "user", "pass").unwrap();
    assert_eq!(block(&store, &password), None);

    // What the keychain returns is not what was saved.
    let cut = crate::store::secret_text::encode("[Interface]");
    store.vault.save_login(&password.id, &cut).unwrap();
    assert_eq!(
        block(&store, &password),
        Some(AutoConnectBlock::PasswordNotSaved)
    );
    store.vault.save(&kept.id, &cut).unwrap();
    assert_eq!(block(&store, &kept), Some(AutoConnectBlock::Damaged));
}
