use super::*;
use std::time::{Duration, UNIX_EPOCH};

const FIXTURE: &str = include_str!("../../../../experiments/openvpn/fixture.ovpn");
const ED_KEY: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.key");
const ED_CERT: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.crt");

fn profile(cert: &str, key: &str) -> Result<OpenVpnProfile, ImportError> {
    OpenVpnProfile::parse(format!("{FIXTURE}<cert>\n{cert}</cert>\n<key>\n{key}</key>\n").into())
}

#[test]
fn matches_real_rsa_ec_and_ed25519_keys_in_supported_pem_encodings() {
    for (cert, key) in [
        (ED_CERT, ED_KEY),
        (
            include_str!("../../../../tests/fixtures/openvpn/rsa.crt"),
            include_str!("../../../../tests/fixtures/openvpn/rsa.key"),
        ),
        (
            include_str!("../../../../tests/fixtures/openvpn/rsa.crt"),
            include_str!("../../../../tests/fixtures/openvpn/rsa-pkcs1.key"),
        ),
        (
            include_str!("../../../../tests/fixtures/openvpn/p256.crt"),
            include_str!("../../../../tests/fixtures/openvpn/p256.key"),
        ),
        (
            include_str!("../../../../tests/fixtures/openvpn/p256.crt"),
            include_str!("../../../../tests/fixtures/openvpn/p256-sec1.key"),
        ),
        (
            include_str!("../../../../tests/fixtures/openvpn/p384.crt"),
            include_str!("../../../../tests/fixtures/openvpn/p384.key"),
        ),
        (
            include_str!("../../../../tests/fixtures/openvpn/p521.crt"),
            include_str!("../../../../tests/fixtures/openvpn/p521.key"),
        ),
    ] {
        let imported = profile(cert, key).unwrap();
        imported
            .validate_at(UNIX_EPOCH + Duration::from_secs(1_893_456_000))
            .unwrap(); // 2030-01-01
        let again = OpenVpnProfile::parse(imported.source().clone()).unwrap();
        assert_eq!(imported.summary(), again.summary());
        assert_eq!(imported.source(), again.source());
    }
    assert!(
        profile(
            ED_CERT,
            include_str!("../../../../tests/fixtures/openvpn/p256.key")
        )
        .err()
        .unwrap()
        .message
        .contains("does not match")
    );
    assert!(
        profile(
            include_str!("../../../../tests/fixtures/openvpn/rsa-weak.crt"),
            include_str!("../../../../tests/fixtures/openvpn/rsa-weak.key")
        )
        .is_err()
    );
}

#[test]
fn an_authority_with_a_short_rsa_key_is_refused_before_connecting() {
    let weak = include_str!("../../../../tests/fixtures/openvpn/weak-ca.crt");
    let (prefix, _) = FIXTURE.split_once("<ca>").unwrap();
    // It still parses, so that a stored profile is shown.
    let profile = OpenVpnProfile::parse(format!("{prefix}<ca>\n{weak}</ca>\n").into()).unwrap();
    let error = profile.validate_at(std::time::SystemTime::now()).err();
    assert!(error.unwrap().message.contains("2048 bits"));
}

#[test]
fn enforces_ca_leaf_and_intermediate_usage_without_assuming_client_and_server_share_an_issuer() {
    for cert in [
        include_str!("../../../../tests/fixtures/openvpn/server-only.crt"),
        include_str!("../../../../tests/fixtures/openvpn/wrong-usage.crt"),
        include_str!("../../../../tests/fixtures/openvpn/client-ca.crt"),
        include_str!("../../../../tests/fixtures/openvpn/unknown-critical.crt"),
        include_str!("../../../../tests/fixtures/openvpn/malformed-usage.crt"),
        include_str!("../../../../tests/fixtures/openvpn/duplicate-extension.crt"),
    ] {
        let error = profile(cert, ED_KEY).err().unwrap().message;
        assert!(!error.contains("Public test") && !error.contains("BEGIN"));
    }
    // An omitted EKU leaves purpose unrestricted; a contrary EKU is rejected.
    assert!(
        profile(
            include_str!("../../../../tests/fixtures/openvpn/unrestricted.crt"),
            ED_KEY
        )
        .is_ok()
    );
    let client_ca = include_str!("../../../../tests/fixtures/openvpn/client-ca.crt");
    assert!(profile(&format!("{ED_CERT}{client_ca}"), ED_KEY).is_ok());
    let server_ca = include_str!("../../../../tests/fixtures/openvpn/server-ca.crt");
    assert!(profile(&format!("{ED_CERT}{server_ca}"), ED_KEY).is_err());
    let (prefix, _) = FIXTURE.split_once("<ca>").unwrap();
    for cert in [
        ED_CERT,
        client_ca,
        "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n",
    ] {
        assert!(OpenVpnProfile::parse(format!("{prefix}<ca>\n{cert}</ca>\n").into()).is_err());
    }
    assert!(OpenVpnProfile::parse(format!("{prefix}<ca>\n{server_ca}</ca>\n").into()).is_ok());
}

#[test]
fn checks_dates_at_use_time_while_expired_stored_profiles_remain_parseable() {
    let now = UNIX_EPOCH + Duration::from_secs(1_893_456_000); // 2030-01-01
    for (cert, reason) in [
        (
            include_str!("../../../../tests/fixtures/openvpn/expired.crt"),
            "expired",
        ),
        (
            include_str!("../../../../tests/fixtures/openvpn/future.crt"),
            "not valid yet",
        ),
    ] {
        let imported = profile(cert, ED_KEY).unwrap();
        assert!(
            imported
                .validate_at(now)
                .unwrap_err()
                .message
                .contains(reason)
        );
        assert!(OpenVpnProfile::parse(imported.source().clone()).is_ok());
    }
    // The server CA is checked too, even on a password-only profile.
    let imported = OpenVpnProfile::parse(FIXTURE.to_owned().into()).unwrap();
    assert!(imported.validate_at(UNIX_EPOCH).is_err());
    assert!(
        imported
            .validate_at(UNIX_EPOCH + Duration::from_secs(2_524_608_000))
            .is_err()
    ); // 2050
}

#[test]
fn accepts_a_matching_key_for_an_x509_v1_client_certificate() {
    // Older SoftEther servers, including VPN Gate, issue v1 client
    // certificates: no version field and no extensions.
    let v1 = include_str!("../../../../tests/fixtures/openvpn/v1.crt");
    let imported = profile(v1, ED_KEY).unwrap();
    imported
        .validate_at(UNIX_EPOCH + Duration::from_secs(1_893_456_000))
        .unwrap();
    let again = OpenVpnProfile::parse(imported.source().clone()).unwrap();
    assert_eq!(imported.source(), again.source());
    // A key for another certificate is still refused.
    let other = include_str!("../../../../tests/fixtures/openvpn/p256.key");
    let error = profile(v1, other).err().unwrap().to_string();
    assert!(error.contains("does not match"));
}
