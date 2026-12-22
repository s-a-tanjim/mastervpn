use mastervpn_core::remote_access::openconnect::{Report, tunnel_message};

/// Input: what the process standing between the VPN server and the
/// controller reports about the tunnel, or the page to sign in at. Every
/// value in it is the server's.
pub fn openconnect_report(data: &[u8]) -> bool {
    // The program that writes reports reads the same values raw.
    let raw = String::from_utf8_lossy(data).into_owned();
    if let Some(message) = tunnel_message(|_| Some(raw.clone())) {
        let _ = Report::parse(message.as_bytes());
    }
    match Report::parse(data) {
        Ok(Report::Tunnel(report)) => {
            let families = [true, false].map(|ipv4| {
                report
                    .addresses
                    .iter()
                    .filter(|address| address.addr().is_ipv4() == ipv4)
                    .count()
            });
            assert!(families.iter().all(|count| *count <= 1));
            assert!(families != [0, 0]);
            for (count, ipv4) in families.into_iter().zip([true, false]) {
                assert!(count == 1 || !report.carries(ipv4));
            }
            assert!((576..=1500).contains(&report.mtu));
            for address in report.addresses.iter().map(|net| net.addr()) {
                assert!(!address.is_loopback() && !address.is_unspecified());
            }
            for server in &report.dns {
                assert!(!server.is_loopback() && !server.is_multicast());
            }
            assert!(report.dns.len() <= 8 && report.domains.len() <= 64);
            true
        }
        Ok(Report::SignIn(Ok(page))) => {
            assert!(page.url().starts_with(&format!("https://{}/", page.host())));
            true
        }
        Ok(Report::SignIn(Err(_))) | Err(_) => false,
    }
}
