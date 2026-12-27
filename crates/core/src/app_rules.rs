//! Per-app routing: apps that leave the VPN while everything else uses it, or
//! that alone use it.
//!
//! On Linux an app counts by the systemd slice its processes run in; the kernel
//! marks their sockets as they are made, and policy rules and the session's
//! guard go by that mark. Android does it by itself for the packages it is
//! given ([`PackageRules`]).
use crate::{
    other_vpn::{PolicyRule, RuleAction, SESSION_PROTOCOL},
    policy::is_local_address,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Marks of our own beside a session's (`other_vpn::SESSION_TABLE`): the high
/// byte differs, and none of Tailscale's bits are set.
pub const APP_MARK: u32 = 0x6e00_0000;
/// Sockets of an app that goes direct.
pub const DIRECT_MARK: u32 = APP_MARK | 1;
/// Sockets of an app that uses only the tunnel; also its routing table.
pub const TUNNEL_ONLY_MARK: u32 = APP_MARK | 2;
/// The connection mark of a direct app's flows is [`APP_MARK`] with the
/// session's own 24 bits, so a flow of an earlier session passes no guard.
pub const FLOW_BITS: u32 = 0x00ff_ffff;

/// Before a session's own rule, after Tailscale's.
pub const DIRECT_PRIORITY: u32 = 9990;
pub const DIRECT_END_PRIORITY: u32 = 9991;
pub const TUNNEL_ONLY_PRIORITY: u32 = 9992;
pub const APP_RULE_PROTOCOL: u8 = SESSION_PROTOCOL;
const MAIN_TABLE: u32 = 254;

/// More than a computer's private networks amount to.
const MAX_LOCAL: usize = 256;

/// Which of the user's apps are set apart. The routing map's "Everything
/// else" decides: apps can go direct where it uses the tunnel, and use the
/// tunnel where it goes direct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum AppMode {
    /// Chosen apps go direct.
    Direct,
    /// Chosen apps use the tunnel, and nothing else.
    TunnelOnly,
}

impl AppMode {
    /// The slice whose apps this mode is about, in the user's own manager.
    /// systemd nests a slice under the part of its name before the dash.
    pub const fn slice(self) -> &'static str {
        match self {
            Self::Direct => "mastervpn-direct.slice",
            Self::TunnelOnly => "mastervpn-tunnel.slice",
        }
    }

    pub const fn mark(self) -> u32 {
        match self {
            Self::Direct => DIRECT_MARK,
            Self::TunnelOnly => TUNNEL_ONLY_MARK,
        }
    }

    /// The policy rules of either family. A direct app without a route gets
    /// an error rather than the tunnel.
    pub const fn rules(self) -> &'static [PolicyRule] {
        const fn marked(priority: u32, mark: u32, action: RuleAction) -> PolicyRule {
            PolicyRule {
                priority,
                mark: Some((mark, u32::MAX)),
                action,
            }
        }
        const DIRECT: &[PolicyRule] = &[
            marked(DIRECT_PRIORITY, DIRECT_MARK, RuleAction::Lookup(MAIN_TABLE)),
            marked(DIRECT_END_PRIORITY, DIRECT_MARK, RuleAction::Unreachable),
        ];
        const TUNNEL_ONLY: &[PolicyRule] = &[marked(
            TUNNEL_ONLY_PRIORITY,
            TUNNEL_ONLY_MARK,
            RuleAction::Lookup(TUNNEL_ONLY_MARK),
        )];
        match self {
            Self::Direct => DIRECT,
            Self::TunnelOnly => TUNNEL_ONLY,
        }
    }
}

/// What Status says about a session's app rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppRulesStatus {
    pub mode: AppMode,
    /// False once the slice is gone or was made anew: apps started in it are
    /// treated like any other until the controller has found it again.
    pub attached: bool,
}

/// How an installed app is packaged. Flatpak and Snap put an app in a unit of
/// their own, so a drop-in for that unit names the slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum AppKind {
    Native,
    Flatpak,
    Snap,
}

/// Why an app cannot be started in a slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum AppRefusal {
    /// It runs in a terminal, which is another app's window.
    Terminal,
    /// It only asks another process to do its work, or cannot be started.
    NotStartable,
}

/// An app installed for the user, by its desktop entry's ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub kind: AppKind,
    pub refusal: Option<AppRefusal>,
}

/// One session's app rules, as its guard enforces and its journal keeps them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppRules {
    pub mode: AppMode,
    /// Whose apps: the user who asked for the connection.
    pub user: u32,
    /// Networks a tunnel-only app still reaches directly ("Allow local network").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local: Vec<IpNet>,
}

impl AppRules {
    /// `user` comes from the transport's peer credentials, `local` from this
    /// computer's interfaces.
    pub fn new(mode: AppMode, user: u32, local: &[IpNet]) -> Option<Self> {
        let rules = Self {
            mode,
            user,
            local: match mode {
                AppMode::Direct => Vec::new(),
                AppMode::TunnelOnly => IpNet::aggregate(&local.to_vec()),
            },
        };
        rules.valid().then_some(rules)
    }

    /// Root's sockets and those of no user never count as an app's: the guard
    /// lets a direct app out by its user. Only a private network can be left
    /// to a tunnel-only app.
    pub fn valid(&self) -> bool {
        self.user != 0
            && self.user < u32::MAX - 1
            && (self.mode == AppMode::TunnelOnly || self.local.is_empty())
            && self.local.len() <= MAX_LOCAL
            && self.local == IpNet::aggregate(&self.local)
            && self.local.iter().all(|network| {
                network.prefix_len() >= if network.addr().is_ipv4() { 8 } else { 7 }
                    && is_local_address(network.network())
                    && is_local_address(network.broadcast())
            })
    }
}

/// As many as a routing map names (`MAX_APPS` in routing-plan.ts).
const MAX_PACKAGES: usize = 64;
const MAX_PACKAGE_NAME: usize = 255;

/// One session's app rules on Android, whose VPN interface takes a list of
/// packages. [`AppMode::TunnelOnly`] leaves the VPN to them alone, so nothing
/// else on the phone uses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackageRules {
    pub mode: AppMode,
    pub packages: Vec<String>,
}

impl PackageRules {
    /// `None` without a package: Android takes an empty list for every app.
    pub fn new(mode: AppMode, mut packages: Vec<String>) -> Option<Self> {
        packages.sort_unstable();
        packages.dedup();
        ((1..=MAX_PACKAGES).contains(&packages.len())
            && packages.iter().all(|name| is_package_name(name)))
        .then_some(Self { mode, packages })
    }
}

/// Two or more parts of letters, digits and underscores, each beginning with a
/// letter.
pub fn is_package_name(name: &str) -> bool {
    let is_part = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_alphabetic())
            && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    name.len() <= MAX_PACKAGE_NAME && name.contains('.') && name.split('.').all(is_part)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::other_vpn::{
        SESSION_PRIORITY, SESSION_TABLE, SESSION_TABLE_MASK, TAILSCALE_MARK_MASK, recognise,
    };

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    #[test]
    fn marks_are_apart_from_a_sessions_and_tailscales() {
        for mark in [DIRECT_MARK, TUNNEL_ONLY_MARK] {
            assert_ne!(mark & SESSION_TABLE_MASK, SESSION_TABLE);
            assert_eq!(mark & TAILSCALE_MARK_MASK, 0);
        }
        assert_eq!(APP_MARK & FLOW_BITS, 0);
    }

    #[test]
    fn rules_come_before_the_sessions_and_match_the_whole_mark() {
        for mode in [AppMode::Direct, AppMode::TunnelOnly] {
            for rule in mode.rules() {
                assert!(rule.priority < SESSION_PRIORITY);
                assert_eq!(rule.mark, Some((mode.mark(), u32::MAX)));
                assert_eq!(recognise(rule), None);
            }
        }
    }

    #[test]
    fn only_an_ordinary_user_and_private_networks_are_accepted() {
        assert!(AppRules::new(AppMode::Direct, 1000, &[]).is_some());
        for user in [0, u32::MAX - 1, u32::MAX] {
            assert!(AppRules::new(AppMode::Direct, user, &[]).is_none());
        }
        let local = [
            net("192.168.1.0/25"),
            net("192.168.1.128/25"),
            net("fd00:1::/64"),
        ];
        let rules = AppRules::new(AppMode::TunnelOnly, 1000, &local).unwrap();
        assert_eq!(rules.local, [net("192.168.1.0/24"), net("fd00:1::/64")]);
        // A direct app reaches the local network anyway.
        let direct = AppRules::new(AppMode::Direct, 1000, &local).unwrap();
        assert!(direct.local.is_empty());
        for public in ["198.51.100.0/24", "0.0.0.0/0", "2001:db8::/32", "::/0"] {
            assert!(AppRules::new(AppMode::TunnelOnly, 1000, &[net(public)]).is_none());
        }
    }

    #[test]
    fn package_rules_name_one_to_64_packages() {
        let rules = |names: &[&str]| {
            PackageRules::new(
                AppMode::TunnelOnly,
                names.iter().map(|name| (*name).into()).collect(),
            )
        };
        let named = rules(&["org.example.b", "org.example.a", "org.example.b"]).unwrap();
        assert_eq!(named.packages, ["org.example.a", "org.example.b"]);
        assert!(rules(&[]).is_none());
        for bad in [
            "",
            "android",
            "org.",
            "org.1x",
            "org.example app",
            "../org.example",
        ] {
            assert!(rules(&["org.example.a", bad]).is_none(), "{bad:?}");
        }
        assert!(!is_package_name(&format!("org.{}", "a".repeat(252))));
        let many = |count: usize| {
            let names = (0..count).map(|index| format!("org.example.app{index}"));
            PackageRules::new(AppMode::Direct, names.collect())
        };
        assert!(many(MAX_PACKAGES).is_some());
        assert!(many(MAX_PACKAGES + 1).is_none());
    }
}
