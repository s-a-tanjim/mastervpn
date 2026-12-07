//! Read-only prerequisite discovery. Presence is not proof of working networking.
use crate::model::{CheckState, ReadinessCheck};

#[cfg(target_os = "linux")]
mod maintenance;

pub fn check(
    id: &str,
    label: &str,
    state: CheckState,
    detail: impl Into<String>,
) -> ReadinessCheck {
    ReadinessCheck {
        id: id.into(),
        label: label.into(),
        state,
        detail: detail.into(),
    }
}

pub fn host_checks() -> Vec<ReadinessCheck> {
    #[cfg(target_os = "linux")]
    {
        linux::checks()
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec![check(
            "platform",
            "Native VPN support",
            CheckState::Unverified,
            "Native controller integration for this platform is still pending.",
        )]
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, MetadataExt},
        path::Path,
    };

    fn tool(id: &str, label: &str, candidates: &[&str], package: &str) -> ReadinessCheck {
        for candidate in candidates {
            match fs::metadata(candidate) {
                Ok(metadata) => {
                    if metadata.is_file()
                        && metadata.uid() == 0
                        && metadata.mode() & 0o022 == 0
                        && metadata.mode() & 0o111 != 0
                    {
                        return check(
                            id,
                            label,
                            CheckState::Detected,
                            format!(
                                "{candidate} is installed. Runtime access and behavior still need qualification."
                            ),
                        );
                    }
                    return check(
                        id,
                        label,
                        CheckState::Denied,
                        "The installed tool does not meet the controller's ownership and permissions checks (root-owned, executable, no group/other write access).",
                    );
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    return check(
                        id,
                        label,
                        CheckState::Unverified,
                        "The installed tool could not be inspected with current permissions.",
                    );
                }
            }
        }
        check(
            id,
            label,
            CheckState::Missing,
            format!("Install the {package} package on the test machine."),
        )
    }

    pub fn checks() -> Vec<ReadinessCheck> {
        let mut result = vec![
            maintenance::check(),
            tool(
                "wireguard-tools",
                "WireGuard tools",
                &["/usr/bin/wg", "/usr/sbin/wg"],
                "wireguard-tools",
            ),
            tool(
                "iproute2",
                "Route management",
                &["/usr/sbin/ip", "/usr/bin/ip"],
                "iproute2",
            ),
            tool(
                "nftables",
                "Traffic filtering",
                &["/usr/sbin/nft", "/usr/bin/nft"],
                "nftables",
            ),
        ];
        result.push(if Path::new("/sys/module/wireguard").is_dir() {
            check("wireguard-kernel", "WireGuard kernel support", CheckState::Detected, "The WireGuard kernel module is loaded. A real tunnel test is still required.")
        } else {
            check("wireguard-kernel", "WireGuard kernel support", CheckState::Unverified, "The module is not visible as loaded. This does not prove it is unsupported; run the isolated tunnel test on a qualified Linux machine.")
        });
        let resolved = fs::metadata("/run/systemd/resolve/io.systemd.Resolve")
            .is_ok_and(|m| m.file_type().is_socket());
        result.push(check("resolved", "System DNS resolver", if resolved { CheckState::Detected } else { CheckState::Unverified }, if resolved {
            "The systemd-resolved socket is present. DNS configuration access has not been exercised."
        } else {
            "The systemd-resolved socket was not found. The initial Linux backend requires systemd-resolved."
        }));
        result.push(check("tunnel", "VPN engine and traffic protection", CheckState::Unverified, "Production VPN support and traffic protection have not been qualified. This readiness check does not test or change networking."));
        result
    }
}
