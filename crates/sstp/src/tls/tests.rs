use super::*;
use rustls::{
    ClientConnection, ServerConfig, ServerConnection, SupportedProtocolVersion,
    pki_types::{PrivateKeyDer, pem::PemObject},
    version::{TLS12, TLS13},
};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../../tests/fixtures/sstp/", $name))
    };
}
const CA: &[u8] = fixture!("ca.crt");
const OTHER_CA: &[u8] = fixture!("other-ca.crt");
const SERVER: &[u8] = fixture!("server.crt");
const NAME: &str = "vpn.example.com";

fn der(pem: &[u8]) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem).unwrap().to_vec()
}

fn authority(pem: &[u8]) -> Trust {
    Trust::Authorities(vec![der(pem)])
}

/// A handshake in memory: the certificate the client accepted, or why not.
fn handshake(
    trust: Trust,
    name: &str,
    certificate: &[u8],
    version: &'static SupportedProtocolVersion,
) -> Result<Vec<u8>, TlsFailure> {
    let server = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![der(certificate).into()],
            PrivateKeyDer::from_pem_slice(fixture!("server.key")).unwrap(),
        )
        .unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    let mut client =
        ClientConnection::new(config(trust).unwrap(), server_name(name).unwrap()).unwrap();
    for _ in 0..10 {
        let mut bytes = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut bytes).unwrap();
        }
        let mut bytes = &bytes[..];
        while !bytes.is_empty() {
            server.read_tls(&mut bytes).unwrap();
            let _ = server.process_new_packets();
        }
        let mut bytes = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut bytes).unwrap();
        }
        let mut bytes = &bytes[..];
        while !bytes.is_empty() {
            client.read_tls(&mut bytes).unwrap();
            client
                .process_new_packets()
                .map_err(|error| failure(&error))?;
        }
    }
    assert!(!client.is_handshaking());
    assert_eq!(client.protocol_version(), Some(version.version));
    Ok(client.peer_certificates().unwrap()[0].to_vec())
}

#[test]
fn a_certificate_must_chain_to_the_authority_and_name_the_server() {
    for version in [&TLS12, &TLS13] {
        let refused = |trust, name, certificate| match handshake(trust, name, certificate, version)
            .unwrap_err()
        {
            TlsFailure::Certificate(reason) => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            handshake(authority(CA), NAME, SERVER, version),
            Ok(der(SERVER))
        );
        assert_eq!(
            refused(authority(OTHER_CA), NAME, SERVER),
            "no trusted authority vouches for it"
        );
        assert_eq!(
            refused(authority(CA), NAME, fixture!("other-name.crt")),
            "it names another server"
        );
        assert_eq!(
            refused(authority(CA), NAME, fixture!("expired.crt")),
            "it has expired"
        );
        assert_eq!(
            refused(authority(CA), NAME, fixture!("client-only.crt")),
            "it is not acceptable"
        );
    }
}

#[test]
fn an_address_needs_a_certificate_for_that_address() {
    let address = fixture!("address.crt");
    let connect = |name, certificate| handshake(authority(CA), name, certificate, &TLS13);
    assert!(connect("192.0.2.10", address).is_ok());
    for (name, certificate) in [
        ("192.0.2.11", &address[..]),
        ("192.0.2.10", SERVER),
        (NAME, address),
    ] {
        assert_eq!(
            connect(name, certificate),
            Err(TlsFailure::Certificate("it names another server")),
            "{name}"
        );
    }
}

#[test]
fn a_pin_takes_one_certificate_and_still_checks_its_name() {
    let pin = |pem: &[u8]| Trust::Certificate(certificate_hash(&der(pem)));
    for version in [&TLS12, &TLS13] {
        // No authority is needed, and its dates are the user's concern.
        assert!(handshake(pin(SERVER), NAME, SERVER, version).is_ok());
        let expired = fixture!("expired.crt");
        assert!(handshake(pin(expired), NAME, expired, version).is_ok());
        assert_eq!(
            handshake(pin(OTHER_CA), NAME, SERVER, version),
            Err(TlsFailure::Certificate("it is not the pinned one"))
        );
        let other = fixture!("other-name.crt");
        assert_eq!(
            handshake(pin(other), NAME, other, version),
            Err(TlsFailure::Certificate("it names another server"))
        );
    }
}

#[derive(Debug)]
struct Vouches(bool);

impl SystemTrust for Vouches {
    fn vouches(&self, chain: &[&[u8]], name: &str) -> bool {
        assert_eq!((chain, name), (&[der(SERVER).as_slice()][..], NAME));
        self.0
    }
}

#[test]
fn a_system_that_vouches_does_not_replace_the_check_of_the_name() {
    let system = |vouches| Trust::System(Arc::new(Vouches(vouches)));
    for version in [&TLS12, &TLS13] {
        assert!(handshake(system(true), NAME, SERVER, version).is_ok());
        assert_eq!(
            handshake(system(false), NAME, SERVER, version),
            Err(TlsFailure::Certificate(
                "no trusted authority vouches for it"
            ))
        );
        // It is not even asked about another server's.
        assert_eq!(
            handshake(system(true), NAME, fixture!("other-name.crt"), version),
            Err(TlsFailure::Certificate("it names another server"))
        );
    }
}

#[test]
fn no_authority_at_all_is_an_error() {
    assert!(config(Trust::Authorities(Vec::new())).is_err());
    assert!(config(Trust::Authorities(vec![vec![1, 2, 3]])).is_err());
}

#[test]
fn an_older_tls_version_is_refused_by_name() {
    // A TLS 1.1 server's alert, and its ServerHello.
    assert_eq!(
        failure(&Error::AlertReceived(AlertDescription::ProtocolVersion)),
        TlsFailure::Incompatible
    );
    let mut client =
        ClientConnection::new(config(authority(CA)).unwrap(), server_name(NAME).unwrap()).unwrap();
    client.write_tls(&mut Vec::new()).unwrap();
    let mut hello = vec![22, 3, 2, 0, 42, 2, 0, 0, 38, 3, 2];
    hello.extend_from_slice(&[7; 32]);
    hello.extend_from_slice(&[0, 0xc0, 0x13, 0]);
    client.read_tls(&mut &hello[..]).unwrap();
    let error = client.process_new_packets().unwrap_err();
    assert_eq!(failure(&error), TlsFailure::Incompatible, "{error}");
}
