//! The settings an edit may touch, and how they are read from and written
//! into NetworkManager's own representation of a connection. Every other
//! setting passes through unread.
use mastervpn_core::host_edit::{HostIpEdit, HostIpSettings, HostStaticRoute};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
};
use zbus::{OwnedVariant, Variant};

pub(super) type Section = HashMap<String, OwnedVariant>;
/// Settings as `GetSettings` and `GetAppliedConnection` return them, which is
/// without secrets.
pub(super) type Wire = HashMap<String, Section>;

/// Connection types whose routes and DNS are this computer's own.
const TYPES: [&str; 7] = [
    "802-3-ethernet",
    "802-11-wireless",
    "gsm",
    "cdma",
    "bond",
    "bridge",
    "vlan",
];
const NAME_CHARACTERS: usize = 64;
/// Routes of one IP version beyond which a connection is not editable.
const MAX_LISTED: usize = 64;

/// A connection's settings. Deliberately neither `Debug` nor `Serialize`:
/// they leave only for NetworkManager.
pub(super) struct Settings(Wire);

/// An option of a static route that edits keep as it is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum RouteOption {
    Number(u32),
    Byte(u8),
    Flag(bool),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Route {
    destination: String,
    prefix: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metric: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    options: BTreeMap<String, RouteOption>,
}

impl Route {
    fn shown(&self) -> HostStaticRoute {
        HostStaticRoute {
            destination: format!("{}/{}", self.destination, self.prefix),
            gateway: self.gateway.clone(),
            metric: self.metric,
        }
    }

    fn from_edit(route: &HostStaticRoute) -> Option<Self> {
        let (destination, prefix) = route.destination.split_once('/')?;
        Some(Self {
            destination: destination.to_owned(),
            prefix: prefix.parse().ok()?,
            gateway: route.gateway.clone(),
            metric: route.metric,
            options: BTreeMap::new(),
        })
    }

    fn read(mut entry: Section) -> Option<Self> {
        let route = Self {
            destination: text(entry.remove("dest")?)?,
            prefix: entry.remove("prefix")?.try_into().ok()?,
            gateway: match entry.remove("next-hop") {
                Some(value) => Some(text(value)?),
                None => None,
            },
            metric: match entry.remove("metric") {
                Some(value) => Some(value.try_into().ok()?),
                None => None,
            },
            options: BTreeMap::new(),
        };
        let options = entry
            .into_iter()
            .map(|(name, value)| {
                let option = match Variant::from(value) {
                    Variant::U32(number) => RouteOption::Number(number),
                    Variant::U8(byte) => RouteOption::Byte(byte),
                    Variant::Bool(flag) => RouteOption::Flag(flag),
                    Variant::Str(text) => RouteOption::Text(text.to_string()),
                    _ => return None,
                };
                Some((name, option))
            })
            .collect::<Option<_>>()?;
        Some(Self { options, ..route })
    }

    fn write(&self) -> HashMap<String, Variant<'static>> {
        let mut entry: HashMap<String, Variant<'static>> = self
            .options
            .iter()
            .map(|(name, option)| {
                let value = match option {
                    RouteOption::Number(number) => Variant::U32(*number),
                    RouteOption::Byte(byte) => Variant::U8(*byte),
                    RouteOption::Flag(flag) => Variant::Bool(*flag),
                    RouteOption::Text(text) => Variant::from(text.clone()),
                };
                (name.clone(), value)
            })
            .collect();
        entry.insert("dest".into(), Variant::from(self.destination.clone()));
        entry.insert("prefix".into(), Variant::U32(self.prefix));
        if let Some(gateway) = &self.gateway {
            entry.insert("next-hop".into(), Variant::from(gateway.clone()));
        }
        if let Some(metric) = self.metric {
            entry.insert("metric".into(), Variant::U32(metric));
        }
        entry
    }
}

/// Editable settings of one IP version: all of them when read from a
/// connection, only the ones that differ in a change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub(super) struct IpFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    routes: Option<Vec<Route>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    never_default: Option<bool>,
    /// -1 is NetworkManager's own choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    route_metric: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_search: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ignore_auto_dns: Option<bool>,
}

fn differing<T: Clone + PartialEq>(from: &Option<T>, to: &Option<T>) -> (Option<T>, Option<T>) {
    if from == to {
        (None, None)
    } else {
        (from.clone(), to.clone())
    }
}

impl IpFields {
    /// `None` for a section this version cannot write back faithfully.
    fn read(section: &Section, ipv6: bool) -> Option<Self> {
        let routes = match section.get("route-data") {
            Some(value) => Vec::<Section>::try_from(value.try_clone().ok()?)
                .ok()?
                .into_iter()
                .map(Route::read)
                .collect::<Option<Vec<_>>>()?,
            None if holds_any(section, "routes") => return None,
            None => Vec::new(),
        };
        let dns = match section.get("dns-data") {
            Some(value) => texts(value)?,
            None => match section.get("dns") {
                Some(value) => legacy_dns(value, ipv6)?,
                None => Vec::new(),
            },
        };
        Some(Self {
            routes: Some(routes),
            never_default: Some(flag(section, "never-default")?),
            route_metric: Some(match section.get("route-metric") {
                Some(value) => value.try_into().ok()?,
                None => -1,
            }),
            dns: Some(dns),
            dns_search: Some(match section.get("dns-search") {
                Some(value) => texts(value)?,
                None => Vec::new(),
            }),
            ignore_auto_dns: Some(flag(section, "ignore-auto-dns")?),
        })
    }

    fn write(&self, section: &mut Section, ipv6: bool) -> Option<()> {
        if let Some(routes) = &self.routes {
            section.remove("routes");
            let routes: Vec<_> = routes.iter().map(Route::write).collect();
            section.insert("route-data".into(), owned(Variant::from(routes))?);
        }
        if let Some(never_default) = self.never_default {
            section.insert("never-default".into(), never_default.into());
        }
        if let Some(metric) = self.route_metric {
            section.insert("route-metric".into(), metric.into());
        }
        if let Some(servers) = &self.dns {
            section.remove("dns");
            section.remove("dns-data");
            if let Some(legacy) = write_legacy_dns(servers, ipv6) {
                section.insert("dns".into(), owned(legacy)?);
            } else {
                // A server with options, which only a daemon that knows
                // `dns-data` can have given us.
                section.insert("dns-data".into(), owned(Variant::from(servers.clone()))?);
            }
        }
        if let Some(domains) = &self.dns_search {
            section.insert("dns-search".into(), owned(Variant::from(domains.clone()))?);
        }
        if let Some(ignore) = self.ignore_auto_dns {
            section.insert("ignore-auto-dns".into(), ignore.into());
        }
        Some(())
    }

    /// Whether every setting here has this value in `current` too.
    fn holds_in(&self, current: &Self) -> bool {
        let sorted = |routes: &Option<Vec<Route>>| {
            routes.clone().map(|mut routes| {
                routes.sort();
                routes
            })
        };
        fn same<T: PartialEq>(wanted: &Option<T>, current: &Option<T>) -> bool {
            wanted.is_none() || wanted == current
        }
        same(&sorted(&self.routes), &sorted(&current.routes))
            && same(&self.never_default, &current.never_default)
            && same(&self.route_metric, &current.route_metric)
            && same(&self.dns, &current.dns)
            && same(&self.dns_search, &current.dns_search)
            && same(&self.ignore_auto_dns, &current.ignore_auto_dns)
    }

    /// The settings that differ, as they were and as they become.
    fn difference(from: &Self, to: &Self) -> (Self, Self) {
        let routes = differing(&from.routes, &to.routes);
        let never_default = differing(&from.never_default, &to.never_default);
        let route_metric = differing(&from.route_metric, &to.route_metric);
        let dns = differing(&from.dns, &to.dns);
        let dns_search = differing(&from.dns_search, &to.dns_search);
        let ignore_auto_dns = differing(&from.ignore_auto_dns, &to.ignore_auto_dns);
        (
            Self {
                routes: routes.0,
                never_default: never_default.0,
                route_metric: route_metric.0,
                dns: dns.0,
                dns_search: dns_search.0,
                ignore_auto_dns: ignore_auto_dns.0,
            },
            Self {
                routes: routes.1,
                never_default: never_default.1,
                route_metric: route_metric.1,
                dns: dns.1,
                dns_search: dns_search.1,
                ignore_auto_dns: ignore_auto_dns.1,
            },
        )
    }

    fn routes(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().flatten()
    }

    fn shown(&self, fixed_gateway: bool) -> HostIpSettings {
        let (plain, fixed): (Vec<_>, Vec<_>) =
            self.routes().partition(|route| route.options.is_empty());
        HostIpSettings {
            values: HostIpEdit {
                routes: plain.into_iter().map(Route::shown).collect(),
                never_default: self.never_default.unwrap_or_default(),
                metric: self
                    .route_metric
                    .and_then(|metric| u32::try_from(metric).ok()),
                dns_servers: self.dns.clone().unwrap_or_default(),
                ignore_auto_dns: self.ignore_auto_dns.unwrap_or_default(),
                search_domains: self.dns_search.clone().unwrap_or_default(),
            },
            fixed_routes: fixed.into_iter().map(Route::shown).collect(),
            fixed_gateway,
        }
    }

    /// These settings with a validated `edit` applied. Routes with options
    /// stay, and so does the order of the ones that are kept.
    pub(super) fn edited(&self, edit: &HostIpEdit) -> Self {
        let had: Vec<HostStaticRoute> = self.routes().map(Route::shown).collect();
        let kept = self
            .routes()
            .filter(|route| !route.options.is_empty() || edit.routes.contains(&route.shown()))
            .cloned();
        let added = edit
            .routes
            .iter()
            .filter(|route| !had.contains(route))
            .filter_map(Route::from_edit);
        Self {
            routes: Some(kept.chain(added).collect()),
            never_default: Some(edit.never_default),
            route_metric: Some(edit.metric.map_or(-1, i64::from)),
            dns: Some(edit.dns_servers.clone()),
            dns_search: Some(edit.search_domains.clone()),
            ignore_auto_dns: Some(edit.ignore_auto_dns),
        }
    }

    fn kinds(&self) -> impl Iterator<Item = &'static str> {
        [
            (self.routes.is_some(), "routes"),
            (self.never_default.is_some(), "default route"),
            (self.route_metric.is_some(), "metric"),
            (self.dns.is_some(), "DNS servers"),
            (self.dns_search.is_some(), "search domains"),
            (self.ignore_auto_dns.is_some(), "announced DNS"),
        ]
        .into_iter()
        .filter_map(|(set, kind)| set.then_some(kind))
    }
}

/// The editable settings of a connection. An absent IP version is one it
/// does not configure, or that cannot be edited.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub(super) struct Fields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ipv4: Option<IpFields>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ipv6: Option<IpFields>,
}

impl Fields {
    pub(super) fn holds_in(&self, current: &Self) -> bool {
        let holds = |wanted: &Option<IpFields>, current: &Option<IpFields>| match (wanted, current)
        {
            (None, _) => true,
            (Some(wanted), Some(current)) => wanted.holds_in(current),
            (Some(_), None) => false,
        };
        holds(&self.ipv4, &current.ipv4) && holds(&self.ipv6, &current.ipv6)
    }

    /// The settings that differ, as they were and as they become. An IP
    /// version that either side lacks is left alone.
    pub(super) fn difference(from: &Self, to: &Self) -> (Self, Self) {
        let difference = |from: &Option<IpFields>, to: &Option<IpFields>| match (from, to) {
            (Some(from), Some(to)) => {
                let (before, after) = IpFields::difference(from, to);
                if before == after {
                    (None, None)
                } else {
                    (Some(before), Some(after))
                }
            }
            _ => (None, None),
        };
        let ipv4 = difference(&from.ipv4, &to.ipv4);
        let ipv6 = difference(&from.ipv6, &to.ipv6);
        (
            Self {
                ipv4: ipv4.0,
                ipv6: ipv6.0,
            },
            Self {
                ipv4: ipv4.1,
                ipv6: ipv6.1,
            },
        )
    }

    /// Whether an IP version here is absent in `current`, so that nothing can
    /// be compared with it or written there.
    pub(super) fn lost_version(&self, current: &Self) -> bool {
        (self.ipv4.is_some() && current.ipv4.is_none())
            || (self.ipv6.is_some() && current.ipv6.is_none())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ipv4.is_none() && self.ipv6.is_none()
    }

    /// What changes, for the log: never the values.
    pub(super) fn kinds(&self) -> String {
        let named = |version: &'static str, fields: &Option<IpFields>| {
            fields.as_ref().map(|fields| {
                let kinds: Vec<_> = fields.kinds().collect();
                format!("{version} {}", kinds.join(", "))
            })
        };
        let parts: Vec<_> = [named("IPv4", &self.ipv4), named("IPv6", &self.ipv6)]
            .into_iter()
            .flatten()
            .collect();
        parts.join("; ")
    }
}

/// The addresses a connection is configured with, for the backup only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SavedAddresses {
    method: String,
    addresses: Vec<String>,
    gateway: Option<String>,
}

fn section_name(ipv6: bool) -> &'static str {
    if ipv6 { "ipv6" } else { "ipv4" }
}

impl Settings {
    pub(super) fn new(wire: Wire) -> Self {
        Self(wire)
    }

    pub(super) fn into_wire(self) -> Wire {
        self.0
    }

    fn connection(&self, key: &str) -> Option<&str> {
        self.0.get("connection")?.get(key)?.try_into().ok()
    }

    /// Its UUID, in canonical spelling as it is used everywhere else.
    pub(super) fn id(&self) -> Option<String> {
        let id = self.connection("uuid")?;
        let parsed = uuid::Uuid::parse_str(id).ok()?;
        (parsed.to_string() == id).then(|| id.to_owned())
    }

    /// Named by whoever made the connection, a Wi-Fi network included.
    pub(super) fn name(&self) -> String {
        mastervpn_core::text::printable(self.connection("id").unwrap_or_default(), NAME_CHARACTERS)
    }

    /// The only interface it may be used on, when it names one.
    pub(super) fn interface(&self) -> Option<&str> {
        self.connection("interface-name")
    }

    /// A kind of connection this computer reaches its networks through, and
    /// not a port of a bridge or bond, which has no addresses of its own.
    pub(super) fn editable(&self) -> bool {
        self.connection("type")
            .is_some_and(|kind| TYPES.contains(&kind))
            && ["master", "controller", "slave-type", "port-type"]
                .iter()
                .all(|key| self.connection(key).is_none_or(str::is_empty))
    }

    /// The section of an IP version that is configured, not ignored,
    /// disabled or shared.
    fn configured(&self, ipv6: bool) -> Option<&Section> {
        let section = self.0.get(section_name(ipv6))?;
        let method: &str = section.get("method")?.try_into().ok()?;
        matches!(method, "auto" | "dhcp" | "manual").then_some(section)
    }

    pub(super) fn fields(&self) -> Fields {
        let read = |ipv6| {
            IpFields::read(self.configured(ipv6)?, ipv6)
                .filter(|fields| fields.routes().count() <= MAX_LISTED)
        };
        Fields {
            ipv4: read(false),
            ipv6: read(true),
        }
    }

    pub(super) fn shown(&self, ipv6: bool) -> Option<HostIpSettings> {
        let fields = self.fields();
        let fields = if ipv6 { fields.ipv6 } else { fields.ipv4 };
        let gateway = self.configured(ipv6)?.contains_key("gateway");
        Some(fields?.shown(gateway))
    }

    /// Changes exactly `fields`. NetworkManager prefers the older spelling of
    /// a setting when it is given two, and the older ones of addresses and
    /// routes leave out options, so they are dropped wherever the newer one
    /// is there. `None` when an IP version to change is missing.
    pub(super) fn set(&mut self, fields: &Fields) -> Option<()> {
        for (ipv6, fields) in [(false, &fields.ipv4), (true, &fields.ipv6)] {
            let Some(section) = self.0.get_mut(section_name(ipv6)) else {
                if fields.is_some() {
                    return None;
                }
                continue;
            };
            for (older, newer) in [
                ("addresses", "address-data"),
                ("routes", "route-data"),
                ("dns", "dns-data"),
            ] {
                if section.contains_key(newer) {
                    section.remove(older);
                }
            }
            if let Some(fields) = fields {
                fields.write(section, ipv6)?;
            }
        }
        Some(())
    }

    pub(super) fn addresses(&self, ipv6: bool) -> Option<SavedAddresses> {
        let section = self.0.get(section_name(ipv6))?;
        let addresses = section
            .get("address-data")
            .and_then(|value| Vec::<Section>::try_from(value.try_clone().ok()?).ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|mut entry| {
                let address = text(entry.remove("address")?)?;
                let prefix: u32 = entry.remove("prefix")?.try_into().ok()?;
                Some(format!("{address}/{prefix}"))
            })
            .collect();
        Some(SavedAddresses {
            method: section
                .get("method")
                .and_then(|value| <&str>::try_from(value).ok())?
                .to_owned(),
            addresses,
            gateway: section
                .get("gateway")
                .and_then(|value| <&str>::try_from(value).ok())
                .map(str::to_owned),
        })
    }
}

fn owned(value: Variant<'_>) -> Option<OwnedVariant> {
    value.try_to_owned().ok()
}

fn text(value: OwnedVariant) -> Option<String> {
    String::try_from(value).ok()
}

fn texts(value: &OwnedVariant) -> Option<Vec<String>> {
    Vec::try_from(value.try_clone().ok()?).ok()
}

/// A missing flag is off; anything but a flag is an error.
fn flag(section: &Section, key: &str) -> Option<bool> {
    section
        .get(key)
        .map_or(Some(false), |value| value.try_into().ok())
}

fn holds_any(section: &Section, key: &str) -> bool {
    section.get(key).is_some_and(|value| {
        <&zbus::Array>::try_from(value).is_ok_and(|entries| !entries.is_empty())
    })
}

/// `dns` is a number in network byte order per IPv4 server, and 16 bytes per
/// IPv6 one.
fn legacy_dns(value: &OwnedVariant, ipv6: bool) -> Option<Vec<String>> {
    let value = value.try_clone().ok()?;
    if ipv6 {
        Vec::<Vec<u8>>::try_from(value)
            .ok()?
            .into_iter()
            .map(|bytes| Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?).to_string()))
            .collect()
    } else {
        let servers = Vec::<u32>::try_from(value).ok()?;
        Some(
            servers
                .into_iter()
                .map(|server| IpAddr::from(server.to_ne_bytes()).to_string())
                .collect(),
        )
    }
}

/// `None` when a server is more than an address.
fn write_legacy_dns(servers: &[String], ipv6: bool) -> Option<Variant<'static>> {
    if ipv6 {
        let servers: Vec<Vec<u8>> = servers
            .iter()
            .map(|server| match server.parse() {
                Ok(IpAddr::V6(address)) => Some(address.octets().to_vec()),
                _ => None,
            })
            .collect::<Option<_>>()?;
        Some(Variant::from(servers))
    } else {
        let servers: Vec<u32> = servers
            .iter()
            .map(|server| match server.parse() {
                Ok(IpAddr::V4(address)) => Some(u32::from_ne_bytes(address.octets())),
                _ => None,
            })
            .collect::<Option<_>>()?;
        Some(Variant::from(servers))
    }
}
