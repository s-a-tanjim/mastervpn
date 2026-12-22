use super::*;
use crate::{
    network_identity::{Identity, Medium, Uplink, address_for_tests},
    store::tests::{Vault, wireguard},
};
use mastervpn_core::{
    import::{ImportedProfile, ProfileSource, parse_import, parse_import_with},
    openvpn::profile::Consents,
    other_vpn::OtherVpnProgram,
};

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
    summary.random_server = true;
    assert_eq!(
        server_names(&summary),
        ["one.example.com", "two.example.com"]
    );
    // The proxy looks the servers up, not this computer.
    summary.proxy = Some(mastervpn_core::model::ProxySummary {
        endpoint: "Proxy.example.com:3128".into(),
        basic_auth: false,
    });
    assert_eq!(server_names(&summary), ["proxy.example.com"]);
    summary.proxy.as_mut().unwrap().endpoint = "192.0.2.8:3128".into();
    assert!(server_names(&summary).is_empty());
}

#[test]
fn a_proxy_password_that_is_not_saved_keeps_a_profile_from_connecting_automatically() {
    use crate::auto_connect::block;
    use mastervpn_core::model::AutoConnectBlock;
    let mut store = store();
    let source = format!(
        "http-proxy 192.0.2.8 3128 auto-nct\n{}",
        include_str!("../../../../../../experiments/openvpn/fixture.ovpn")
            .replace("proto udp", "proto tcp")
    );
    let parsed = parse_import(source.into()).unwrap();
    let record = store.save("Proxied", &parsed, true).unwrap();
    store.remember_login(&record.id, "user", "pass").unwrap();
    let missing = Some(AutoConnectBlock::PasswordNotSaved);
    assert_eq!(block(&store, &record), missing);
    store
        .remember_proxy_login(&record.id, "192.0.2.8:3128", "user", "pass")
        .unwrap();
    assert_eq!(block(&store, &record), None);
    store.forget_login(&record.id).unwrap();
    assert_eq!(block(&store, &record), missing);
}

fn uplink(medium: Medium, id: &str, last: Option<u8>) -> Uplink {
    Uplink {
        medium,
        id: Some(id.into()),
        name: "Home".into(),
        gateway: last.map(address_for_tests),
    }
}

fn wired(id: &str, last: Option<u8>) -> Identity {
    Identity {
        uplinks: vec![uplink(Medium::Wired, id, last)],
    }
}

#[test]
fn a_network_is_trusted_only_by_kind_identifier_and_gateway_together() {
    let mut store = store();
    let home = wired("nm:home", Some(1));
    assert!(!store.is_trusted(&home).unwrap());
    assert!(store.trust_network(&wired("nm:home", None)).is_err());
    store.trust_network(&home).unwrap();
    assert!(store.is_trusted(&home).unwrap());
    let wifi = |medium| Identity {
        uplinks: vec![uplink(medium, "nm:home", Some(1))],
    };
    let mut nameless = wired("", Some(1));
    nameless.uplinks[0].id = None;
    for other in [
        wired("nm:home", Some(2)),
        wired("nm:cafe", Some(1)),
        wired("nm:home", None),
        nameless,
        wifi(Medium::SecuredWifi),
        wifi(Medium::UnsecuredWifi),
        wifi(Medium::Unknown),
        Identity { uplinks: vec![] },
    ] {
        assert!(!store.is_trusted(&other).unwrap(), "{other:?}");
    }
    // Two saved networks do not combine into a third.
    store.trust_network(&wired("nm:cafe", Some(2))).unwrap();
    assert!(!store.is_trusted(&wired("nm:cafe", Some(1))).unwrap());
    // Wi-Fi that lost its security stays out even when it was saved before.
    store.trust_network(&wifi(Medium::SecuredWifi)).unwrap();
    assert!(store.is_trusted(&wifi(Medium::SecuredWifi)).unwrap());
    assert!(!store.is_trusted(&wifi(Medium::UnsecuredWifi)).unwrap());
}

#[test]
fn every_uplink_has_to_be_trusted_and_is_saved_with_the_others_or_not_at_all() {
    let mut store = store();
    let dock = wired("nm:dock", Some(1));
    store.trust_network(&dock).unwrap();
    let mut both = dock.clone();
    both.uplinks
        .push(uplink(Medium::UnsecuredWifi, "nm:cafe", Some(2)));
    assert!(!store.is_trusted(&both).unwrap());
    assert!(store.trust_network(&both).is_err());
    assert_eq!(store.trusted_networks().unwrap().len(), 1);
    both.uplinks[1].medium = Medium::SecuredWifi;
    assert!(!store.is_trusted(&both).unwrap());
    store.trust_network(&both).unwrap();
    assert!(store.is_trusted(&both).unwrap());
    assert_eq!(store.trusted_networks().unwrap().len(), 2);
}

#[test]
fn trusted_networks_are_listed_once_and_removed_by_id() {
    let mut store = store();
    let mut home = wired("nm:home", Some(1));
    store.trust_network(&home).unwrap();
    home.uplinks[0].name = "Home 5G".into();
    store.trust_network(&home).unwrap();
    let saved = store.trusted_networks().unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "Home 5G");
    store.forget_network(saved[0].id).unwrap();
    assert!(store.trusted_networks().unwrap().is_empty());
    assert!(!store.is_trusted(&home).unwrap());
    for index in 0..MAX_TRUSTED_NETWORKS {
        store
            .trust_network(&wired(&format!("nm:{index}"), Some(1)))
            .unwrap();
    }
    assert!(store.trust_network(&home).is_err());
    assert_eq!(
        store.trusted_networks().unwrap().len(),
        MAX_TRUSTED_NETWORKS
    );
    assert!(store.trust_network(&wired("nm:0", Some(1))).is_ok());
}

#[test]
fn a_vpn_is_new_until_the_window_showed_it_and_keeps_its_choice() {
    let mut store = store();
    let id = save(&mut store, NUMERIC);
    store.set_auto_connect(Some(&choice(&id))).unwrap();
    let vpn = |interface: &str, reachable| KnownVpn {
        program: OtherVpnProgram::Unknown,
        interface: interface.into(),
        reachable,
    };
    let known = |store: &ProfileStore<Vault>| store.auto_connect().unwrap().unwrap().known_vpns;
    assert!(known(&store).is_empty());
    assert_eq!(
        store.note_vpns(vec![vpn("wg0", true)]).unwrap(),
        [vpn("wg0", true)]
    );
    store.set_vpn(&vpn("wg0", false)).unwrap();
    assert!(store.note_vpns(vec![vpn("wg0", true)]).unwrap().is_empty());
    assert_eq!(known(&store), [vpn("wg0", false)]);
    // The same interface under another program is another VPN.
    let other = KnownVpn {
        program: OtherVpnProgram::Tailscale,
        ..vpn("wg0", true)
    };
    assert_eq!(store.note_vpns(vec![other.clone()]).unwrap(), [other]);
    assert!(store.set_vpn(&vpn("mvpn0", true)).is_err());
    for index in 0..MAX_KNOWN_VPNS {
        store.set_vpn(&vpn(&format!("tun{index}"), true)).unwrap();
    }
    assert_eq!(known(&store).len() as u32, MAX_KNOWN_VPNS);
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

    // The app never opens a browser by itself, whatever is saved.
    let consents = Consents {
        web_sign_in: Some(Default::default()),
        ..Consents::from(parsed.summary())
    };
    let parsed = parse_import_with(source.to_owned().into(), consents).unwrap();
    let web = store.save("Web sign-in", &parsed, true).unwrap();
    store.remember_login(&web.id, "user", "pass").unwrap();
    assert_eq!(block(&store, &web), Some(AutoConnectBlock::SignInNeeded));

    // Nor can a saved login hold the one-time code of the moment.
    let code = parse_import(
        r#"{"format":"mastervpn-remote-access","version":1,"protocol":"GlobalProtect",
            "server":"vpn.example.com","openconnect":{"port":443,"signIn":"passwordAndCode"}}"#
            .to_owned()
            .into(),
    )
    .unwrap();
    let code = store.save("Code", &code, true).unwrap();
    store.remember_login(&code.id, "user", "pass").unwrap();
    let blocked = if cfg!(target_os = "linux") {
        AutoConnectBlock::SignInNeeded
    } else {
        AutoConnectBlock::Unsupported
    };
    assert_eq!(block(&store, &code), Some(blocked));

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
