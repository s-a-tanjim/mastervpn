//! Names of OpenVPN directives and blocks. A refusal names the option from here,
//! never from the file.

/// Taken from a profile in some form; the parser says what is wrong with it.
const ACCEPTED: [&str; 38] = [
    "client",
    "nobind",
    "persist-key",
    "persist-tun",
    "auth-user-pass",
    "dev",
    "proto",
    "remote",
    "remote-random",
    "remote-random-hostname",
    "remote-cert-tls",
    "remote-cert-eku",
    "verify-x509-name",
    "cipher",
    "data-ciphers",
    "auth",
    "tls-version-min",
    "static-challenge",
    "key-direction",
    "tun-mtu",
    "mssfix",
    "reneg-sec",
    "server-poll-timeout",
    "ping-restart",
    "push-peer-info",
    "http-proxy",
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "crl-verify",
    "comp-lzo",
    "compress",
    "explicit-exit-notify",
    "resolv-retry",
];

/// Refused in every form, by reason.
const REFUSED: [(&str, &[&str]); 13] = [
    (
        "Compression can reveal encrypted traffic.",
        &["allow-compression", "comp-noadapt"],
    ),
    (
        "Scripts are not allowed.",
        &[
            "up",
            "down",
            "down-pre",
            "up-delay",
            "up-restart",
            "ipchange",
            "route-up",
            "route-pre-down",
            "route-delay",
            "tls-verify",
            "tls-export-cert",
            "auth-user-pass-verify",
            "client-connect",
            "client-disconnect",
            "learn-address",
            "script-security",
        ],
    ),
    ("Plugins are not allowed.", &["plugin"]),
    (
        "Other configuration files are not loaded.",
        &["config", "connection"],
    ),
    (
        "Remote control is not allowed.",
        &[
            "management",
            "management-client",
            "management-external-cert",
            "management-external-key",
            "management-forget-disconnect",
            "management-hold",
            "management-log-cache",
            "management-query-passwords",
            "management-query-proxy",
            "management-query-remote",
            "management-signal",
            "management-up-down",
        ],
    ),
    (
        "Not supported by the engine.",
        &[
            "fragment",
            "mtu-disc",
            "mtu-test",
            "tls-version-max",
            "allow-pull-fqdn",
        ],
    ),
    ("Static keys are not supported.", &["secret", "genkey"]),
    (
        "Use remote-cert-tls server instead.",
        &["ns-cert-type", "remote-cert-ku", "tls-remote"],
    ),
    ("SOCKS proxies are not supported.", &["socks-proxy"]),
    (
        "You enter the proxy sign-in when you connect.",
        &["http-proxy-user-pass"],
    ),
    (
        "Include the certificate and an unencrypted key.",
        &[
            "askpass",
            "capath",
            "cryptoapicert",
            "pkcs11-id",
            "pkcs11-id-management",
            "pkcs11-providers",
            "pkcs12",
        ],
    ),
    (
        "Set routes and DNS in the app.",
        &[
            "block-outside-dns",
            "dhcp-option",
            "dns",
            "max-routes",
            "pull-filter",
            "redirect-private",
            "register-dns",
            "route",
            "route-gateway",
            "route-ipv6",
            "route-ipv6-gateway",
            "route-metric",
            "route-noexec",
            "route-nopull",
        ],
    ),
    (
        "Not supported.",
        &[
            "auth-nocache",
            "auth-retry",
            "auth-token",
            "bind",
            "bind-dev",
            "block-ipv6",
            "chroot",
            "connect-retry",
            "connect-retry-max",
            "connect-timeout",
            "daemon",
            "data-ciphers-fallback",
            "dev-node",
            "dev-type",
            "dh",
            "disable-dco",
            "disable-occ",
            "ecdh-curve",
            "echo",
            "engine",
            "group",
            "hand-window",
            "http-proxy-option",
            "http-proxy-retry",
            "ifconfig",
            "ifconfig-ipv6",
            "ifconfig-noexec",
            "ignore-unknown-option",
            "inactive",
            "ip-win32",
            "keepalive",
            "keysize",
            "link-mtu",
            "lladdr",
            "local",
            "log",
            "log-append",
            "lport",
            "machine-readable-output",
            "mark",
            "mlock",
            "mode",
            "multihome",
            "ncp-ciphers",
            "ncp-disable",
            "nice",
            "no-iv",
            "no-replay",
            "passtos",
            "persist-local-ip",
            "persist-remote-ip",
            "ping-exit",
            "ping-timer-rem",
            "port",
            "prng",
            "providers",
            "pull",
            "rcvbuf",
            "remap-usr1",
            "reneg-bytes",
            "reneg-pkts",
            "replay-persist",
            "replay-window",
            "rport",
            "server",
            "service",
            "session-timeout",
            "setenv",
            "setenv-safe",
            "shaper",
            "single-session",
            "sndbuf",
            "socket-flags",
            "status",
            "status-version",
            "suppress-timestamps",
            "syslog",
            "tap-sleep",
            "tls-cert-profile",
            "tls-cipher",
            "tls-ciphersuites",
            "tls-client",
            "tls-exit",
            "tls-groups",
            "tls-server",
            "tls-timeout",
            "topology",
            "tran-window",
            "tun-ipv6",
            "tun-mtu-extra",
            "txqueuelen",
            "user",
            "win-sys",
            "windows-driver",
            "writepid",
            "x509-track",
            "x509-username-field",
        ],
    ),
];

fn refused() -> impl Iterator<Item = (&'static str, &'static str)> {
    REFUSED
        .iter()
        .flat_map(|(reason, names)| names.iter().map(|&name| (name, *reason)))
}

/// Our own copy of a known option's or block's name.
pub(super) fn known(name: &str) -> Option<&'static str> {
    ACCEPTED
        .into_iter()
        .chain(refused().map(|(known, _)| known))
        .find(|&known| known == name)
}

/// Whether an inline block of this name is refused like the option.
pub(super) fn refused_block(name: &str) -> bool {
    refused().any(|(known, _)| known == name)
}

/// Why this option is refused whatever it says.
pub(super) fn refusal(name: &str) -> &'static str {
    match name {
        "comp-lzo" | "compress" => REFUSED[0].0,
        "crl-verify" | "extra-certs" => "Include this file in the profile.",
        _ => refused()
            .find(|&(known, _)| known == name)
            .map_or("Unknown option.", |(_, reason)| reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openvpn::profile::OpenVpnDraft;

    const FIXTURE: &str = include_str!("../../../../experiments/openvpn/fixture.ovpn");

    #[test]
    fn a_refusal_names_a_known_option_in_one_short_line_and_no_other() {
        let import = |line: &str| OpenVpnDraft::prepare(format!("{line}\n{FIXTURE}").into());
        let error = |line: &str| import(line).err().unwrap().to_string();
        for (name, reason) in refused() {
            let expected = format!("OpenVPN line 1, {name}: {reason}");
            assert_eq!(error(&format!("{name} secret-sentinel")), expected);
            assert!(expected.len() <= 90, "{expected}");
        }
        for (line, expected) in [
            (
                "comp-lzo yes",
                "comp-lzo: Compression can reveal encrypted traffic.",
            ),
            ("dev tap", "dev: Unsupported value."),
            ("tun-mtu 99", "tun-mtu: Unsupported value."),
            ("tun-mtu 1400\ntun-mtu 1400", "tun-mtu: Set more than once."),
            (
                "crl-verify list.pem",
                "crl-verify: Include this file in the profile.",
            ),
            (
                "<connection>\n</connection>",
                "connection: Other configuration files are not loaded.",
            ),
        ] {
            assert!(error(line).ends_with(expected), "{}", error(line));
        }
        assert_eq!(
            error("secret-sentinel x"),
            "OpenVPN line 1: Unknown option."
        );
        assert!(!error("<secret-sentinel>\n</secret-sentinel>").contains("sentinel"));
    }
}
