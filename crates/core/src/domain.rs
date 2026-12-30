//! Domain rules: hostnames and wildcards wired to the tunnel or direct.
//!
//! A VPN routes IP packets, so a rule names hosts, never URL paths. The
//! controller's DNS forwarder matches each queried name against these rules
//! and places the answer's addresses before relaying the answer, so the first
//! packet already takes the intended exit.
//!
//! Precedence, from strongest:
//! 1. Networks the user wired by hand (`fixed`) and the attached local
//!    networks: a DNS answer never moves them.
//! 2. The longest matching domain suffix.
//! 3. The map's "everything else" exit.
//!
//! So a domain rule only redirects addresses that "everything else" governs.
//!
//! An address names on both exits resolve to has one placement, whichever
//! answer came first: blocked comes before the tunnel, the tunnel before
//! direct.
pub mod lookup;
pub mod message;

use crate::policy::{MAX_DESTINATIONS, RoutePlan, is_local_address, usable_unicast};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use thiserror::Error;
use ts_rs::TS;

/// Patterns across both exits in one map: room for several bundled service
/// lists (one large service is close to 900 names).
pub const MAX_PATTERNS: usize = 8192;
/// Addresses one session may learn from DNS answers, across both exits.
pub const MAX_LEARNED: usize = 4096;
/// Tunnel-ruled addresses one session may keep protected after giving up
/// their routes (see [`Learned::retire`]).
pub const MAX_RETIRED: usize = 4096;
/// Addresses one session remembers as a tunnel-ruled name's although the plan
/// already routes them into the tunnel (see [`Learned::claim`]).
pub const MAX_CLAIMED: usize = 4096;
/// Names one session may tie to a rule through CNAME answers.
pub const MAX_ALIASES: usize = 1024;
/// New addresses one answer may add to the learned sets, and addresses it may
/// claim (see [`Learned::claim`]).
pub const MAX_NEW_PER_ANSWER: usize = 64;
/// How long a learned address is kept after its last answer's TTL ran out.
/// Generous so that long-lived flows opened from that answer (video,
/// downloads, websockets) keep their exit. Only addresses whose fallback is
/// the tunnel are ever forgotten (see [`Placement::expires`]); tunnel-ruled
/// ones only give up their route, and only to make room.
pub const EXPIRY_GRACE: Duration = Duration::from_secs(15 * 60);
/// Longest answer TTL honoured when computing an expiry, so a hostile or
/// careless TTL cannot pin an address for the whole session.
pub const MAX_HONOURED_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Longest pattern text accepted before normalization (a name is at most 253).
const MAX_PATTERN_TEXT: usize = 260;

/// Firefox disables its default DNS-over-HTTPS when this name does not
/// resolve, which keeps its lookups on the rules' resolver.
pub const FIREFOX_CANARY: &str = "use-application-dns.net";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum DomainExit {
    Tunnel,
    Direct,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("Use between one and {max} domain patterns in total.", max = MAX_PATTERNS)]
    PatternLimit,
    #[error(
        "Use a hostname such as example.com or *.example.com. Wildcards must be a whole first label."
    )]
    InvalidPattern,
    #[error("A domain rule needs a name under a top-level domain, such as example.com.")]
    BareTopLevel,
    #[error("The same domain is wired to both the tunnel and Direct. Keep it in one destination.")]
    Conflict,
    #[error("Use at most 256 fixed networks in CIDR notation.")]
    InvalidFixed,
}

/// Top-level domains run by one company for its own names (brand TLDs),
/// which a rule may name whole: `microsoft` matches every `*.microsoft`
/// name. Sorted. Mirrored by `BRAND_TOP_LEVEL` in
/// `apps/desktop/src/routing-plan.ts`; the built-in groups use them.
pub const BRAND_TOP_LEVEL: [&str; 36] = [
    "amazon",
    "android",
    "apple",
    "aws",
    "azure",
    "bbc",
    "bing",
    "chrome",
    "dclk",
    "gbiz",
    "gle",
    "gmail",
    "goog",
    "google",
    "guge",
    "hangout",
    "hbo",
    "hotmail",
    "imdb",
    "java",
    "kindle",
    "microsoft",
    "nexus",
    "office",
    "oracle",
    "playstation",
    "skype",
    "windows",
    "xbox",
    "xn--cckwcxetd",
    "xn--flw351e",
    "xn--jlq480n2rg",
    "xn--qcka1pmc",
    "yamaxun",
    "youtube",
    "zappos",
];

/// `example.com` matches the name and its subdomains; `*.example.com` only
/// its subdomains. Names are stored as lowercase ASCII (punycode).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DomainPattern {
    name: String,
    subdomains_only: bool,
}

impl DomainPattern {
    /// A pattern from a rule: like [`parse`](Self::parse), and a brand
    /// top-level domain may stand alone.
    pub fn parse_rule(text: &str) -> Result<Self, DomainError> {
        Self::read(text, true)
    }

    /// A pattern under a top-level domain. Names a server or network adds
    /// automatically use this, so none can claim a whole top-level domain.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        Self::read(text, false)
    }

    fn read(text: &str, brand: bool) -> Result<Self, DomainError> {
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_PATTERN_TEXT {
            return Err(DomainError::InvalidPattern);
        }
        let (subdomains_only, rest) = match text.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        if rest.contains('*') {
            return Err(DomainError::InvalidPattern);
        }
        let rest = rest.strip_suffix('.').unwrap_or(rest);
        let name = idna::domain_to_ascii_strict(rest).map_err(|_| DomainError::InvalidPattern)?;
        // The mapping also drops invisible characters, which can uncover an
        // address.
        if !valid_ascii_name(&name) || name.parse::<IpAddr>().is_ok() {
            return Err(DomainError::InvalidPattern);
        }
        if !name.contains('.') && !(brand && BRAND_TOP_LEVEL.binary_search(&name.as_str()).is_ok())
        {
            return Err(DomainError::BareTopLevel);
        }
        Ok(Self {
            name,
            subdomains_only,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn subdomains_only(&self) -> bool {
        self.subdomains_only
    }

    /// `name` must already be normalized (see [`normalize_query_name`]).
    /// A whole top-level domain matches only the names under it.
    pub fn matches(&self, name: &str) -> bool {
        if name == self.name {
            return !self.subdomains_only && name.contains('.');
        }
        name.len() > self.name.len()
            && name.ends_with(&self.name)
            && name.as_bytes()[name.len() - self.name.len() - 1] == b'.'
    }
}

impl fmt::Display for DomainPattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.subdomains_only {
            formatter.write_str("*.")?;
        }
        formatter.write_str(&self.name)
    }
}

impl Serialize for DomainPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DomainPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse_rule(&text).map_err(serde::de::Error::custom)
    }
}

/// LDH labels of 1–63 bytes, at most 253 bytes, lowercase. Punycode output
/// from IDNA already satisfies this; the check also guards wire names.
fn valid_ascii_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

/// A wire query name as rules see it: lowercase, without the root dot.
/// Names that are not plain hostnames (underscores, binary labels) never
/// match a rule, so they return `None` and are relayed untouched.
pub fn normalize_query_name(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    valid_ascii_name(&name).then_some(name)
}

/// Rules as the controller enforces them. Validated on every construction,
/// including when read back from a journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainRules {
    /// Both lists are sorted by `(name, subdomains_only)` without duplicates
    /// (see `new`), which `exit_for` and the conflict check rely on.
    tunnel: Vec<DomainPattern>,
    direct: Vec<DomainPattern>,
    /// Networks wired by hand on either exit, plus local networks left off
    /// the tunnel. Answers inside them never change their routing.
    fixed: Vec<IpNet>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredRules {
    tunnel: Vec<DomainPattern>,
    direct: Vec<DomainPattern>,
    fixed: Vec<IpNet>,
}

impl<'de> Deserialize<'de> for DomainRules {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = StoredRules::deserialize(deserializer)?;
        Self::new(stored.tunnel, stored.direct, stored.fixed).map_err(serde::de::Error::custom)
    }
}

impl DomainRules {
    /// Compiles the request strings. Duplicates collapse; a name wired to
    /// both exits, in any wildcard combination, is a conflict. Fixed networks
    /// alone are valid: names may be wired to resolvers only.
    pub fn compile(
        tunnel: &[String],
        direct: &[String],
        fixed: &[String],
    ) -> Result<Self, DomainError> {
        let names = tunnel.len() + direct.len();
        if names == 0 && fixed.is_empty() || names > MAX_PATTERNS {
            return Err(DomainError::PatternLimit);
        }
        if fixed.len() > MAX_DESTINATIONS {
            return Err(DomainError::InvalidFixed);
        }
        let parse = |values: &[String]| {
            values
                .iter()
                .map(|value| DomainPattern::parse_rule(value))
                .collect::<Result<Vec<_>, _>>()
        };
        let fixed = fixed
            .iter()
            .map(|value| {
                if value.len() > 49 {
                    return Err(DomainError::InvalidFixed);
                }
                value
                    .parse::<IpNet>()
                    .map(|prefix| prefix.trunc())
                    .map_err(|_| DomainError::InvalidFixed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(parse(tunnel)?, parse(direct)?, fixed)
    }

    fn new(
        tunnel: Vec<DomainPattern>,
        direct: Vec<DomainPattern>,
        fixed: Vec<IpNet>,
    ) -> Result<Self, DomainError> {
        let tunnel: Vec<_> = tunnel
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let direct: Vec<_> = direct
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        // Empty rules are a session that only splits lookups (`none`).
        if tunnel.len() + direct.len() > MAX_PATTERNS {
            return Err(DomainError::PatternLimit);
        }
        if share_a_name(&tunnel, &direct) {
            return Err(DomainError::Conflict);
        }
        // Local networks are added to the request's fixed list, so allow both.
        if fixed.len() > 2 * MAX_DESTINATIONS {
            return Err(DomainError::InvalidFixed);
        }
        Ok(Self {
            tunnel,
            direct,
            fixed: Self::fixed_only(&fixed),
        })
    }

    /// No patterns: a session whose forwarder only chooses each lookup's DNS
    /// server (split DNS) and places nothing but automatic names' answers.
    pub fn none(fixed: &[IpNet]) -> Self {
        Self {
            tunnel: Vec::new(),
            direct: Vec::new(),
            fixed: Self::fixed_only(fixed),
        }
    }

    /// A whole-family `/0` is the map's "everything else": the default that
    /// domain rules exist to override, never a network wired by hand.
    fn fixed_only(networks: &[IpNet]) -> Vec<IpNet> {
        let networks: Vec<_> = networks
            .iter()
            .copied()
            .filter(|network| network.prefix_len() != 0)
            .collect();
        IpNet::aggregate(&networks)
    }

    /// Also hold `networks` fixed, for local networks left off the tunnel.
    pub fn with_fixed(mut self, networks: &[IpNet]) -> Self {
        let mut fixed = self.fixed;
        fixed.extend_from_slice(networks);
        self.fixed = Self::fixed_only(&fixed);
        self
    }

    /// The exit of the longest matching pattern, if any. `name` must be
    /// normalized. Equal names cannot carry different exits (see `compile`).
    ///
    /// Tries the name itself, then each shorter suffix after a dot, so the
    /// first suffix a pattern covers is the longest match. Only a plain
    /// pattern covers the whole name; either kind covers a shorter suffix.
    /// A single label is no top-level domain's host: a local `apple` or
    /// `kindle` stays unruled.
    pub fn exit_for(&self, name: &str) -> Option<DomainExit> {
        let whole = name.contains('.').then_some((name, false));
        let suffixes = whole.into_iter().chain(
            name.match_indices('.')
                .map(|(dot, _)| (&name[dot + 1..], true)),
        );
        for (suffix, shorter) in suffixes {
            let covers = |patterns: &[DomainPattern]| {
                holds(patterns, suffix, false) || shorter && holds(patterns, suffix, true)
            };
            if covers(&self.tunnel) {
                return Some(DomainExit::Tunnel);
            }
            if covers(&self.direct) {
                return Some(DomainExit::Direct);
            }
        }
        None
    }

    pub fn tunnel(&self) -> &[DomainPattern] {
        &self.tunnel
    }

    /// No patterns: see [`DomainRules::none`].
    pub fn is_empty(&self) -> bool {
        self.tunnel.is_empty() && self.direct.is_empty()
    }

    pub fn direct(&self) -> &[DomainPattern] {
        &self.direct
    }

    pub fn fixed(&self) -> &[IpNet] {
        &self.fixed
    }

    /// Names to resolve at connect so applications that cached an answer
    /// before the session see the ruled routes on their next lookup.
    pub fn exact_names(&self) -> impl Iterator<Item = &str> {
        self.tunnel
            .iter()
            .chain(&self.direct)
            .filter(|pattern| !pattern.subdomains_only)
            .map(|pattern| pattern.name.as_str())
    }

    /// The decision for one answered address of a name ruled to `exit`.
    pub fn place(
        &self,
        exit: DomainExit,
        address: IpAddr,
        routes: &RoutePlan,
        carriable: &Carriable,
    ) -> Placement {
        if !usable_unicast(address) || self.fixed.iter().any(|prefix| prefix.contains(&address)) {
            return Placement::Unchanged;
        }
        let routed = routes
            .destinations()
            .iter()
            .any(|prefix| prefix.contains(&address));
        match exit {
            DomainExit::Tunnel if routed => Placement::Unchanged,
            DomainExit::Tunnel if carriable.carries(address) => Placement::Tunnel,
            DomainExit::Tunnel => Placement::Held,
            // A local address and one of the tunnel's own networks keep the
            // tunnel: an answer cannot carve an internal network out of it.
            DomainExit::Direct
                if routed && (is_local_address(address) || carriable.is_own(address)) =>
            {
                Placement::Unchanged
            }
            DomainExit::Direct if routed => Placement::Direct,
            DomainExit::Direct
                if routes
                    .blocked()
                    .iter()
                    .any(|prefix| prefix.contains(&address)) =>
            {
                Placement::Blocked
            }
            DomainExit::Direct => Placement::Unchanged,
        }
    }
}

/// Whether sorted `patterns` hold exactly this pattern.
fn holds(patterns: &[DomainPattern], name: &str, subdomains_only: bool) -> bool {
    patterns
        .binary_search_by(|pattern| {
            (pattern.name.as_str(), pattern.subdomains_only).cmp(&(name, subdomains_only))
        })
        .is_ok()
}

/// Whether two lists sorted by name hold a name in common, in any wildcard
/// combination.
fn share_a_name(left: &[DomainPattern], right: &[DomainPattern]) -> bool {
    let (mut left, mut right) = (left.iter().peekable(), right.iter().peekable());
    while let (Some(one), Some(other)) = (left.peek(), right.peek()) {
        match one.name.cmp(&other.name) {
            std::cmp::Ordering::Less => {
                left.next();
            }
            std::cmp::Ordering::Greater => {
                right.next();
            }
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}

/// What the tunnel can carry beyond its routes: address families with a
/// tunnel address and, for WireGuard, the peers' AllowedIPs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carriable {
    ipv4: bool,
    ipv6: bool,
    /// The networks of the tunnel's own addresses.
    own: Vec<IpNet>,
    authorized: Option<Vec<IpNet>>,
}

impl Carriable {
    pub fn new(tunnel_addresses: &[IpNet], authorized: Option<Vec<IpNet>>) -> Self {
        Self {
            ipv4: tunnel_addresses
                .iter()
                .any(|address| address.addr().is_ipv4()),
            ipv6: tunnel_addresses
                .iter()
                .any(|address| address.addr().is_ipv6()),
            own: tunnel_addresses
                .iter()
                .filter(|network| network.prefix_len() != 0)
                .map(IpNet::trunc)
                .collect(),
            authorized: authorized.map(|prefixes| IpNet::aggregate(&prefixes)),
        }
    }

    /// Whether `address` is the tunnel's own or in a network of its.
    fn is_own(&self, address: IpAddr) -> bool {
        self.own.iter().any(|network| network.contains(&address))
    }

    pub fn carries(&self, address: IpAddr) -> bool {
        (if address.is_ipv4() {
            self.ipv4
        } else {
            self.ipv6
        }) && self
            .authorized
            .as_ref()
            .is_none_or(|prefixes| prefixes.iter().any(|prefix| prefix.contains(&address)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Already where the rules want it, or fixed by hand: change nothing.
    Unchanged,
    /// Route it through the tunnel and protect it if the tunnel fails.
    Tunnel,
    /// Let it bypass the tunnel.
    Direct,
    /// A tunnel-ruled address the tunnel cannot carry: protected (blocked)
    /// without a route, never sent direct, and removed from the answer so
    /// applications try another address.
    Held,
    /// A direct-ruled address inside blocked IPv6: it stays blocked and is
    /// removed from the answer. Nothing is installed.
    Blocked,
}

impl Placement {
    /// Whether a learned address with this placement may be forgotten while
    /// the session runs (TTL expiry, or eviction when the session is full).
    ///
    /// Forgetting an address returns it to "everything else". That is safe
    /// only when "everything else" sends it through the tunnel:
    /// - `Direct` is learned only for an address the plan routes into the
    ///   tunnel (see [`DomainRules::place`]), so it falls back into the
    ///   tunnel: at worst a direct flow moves into the tunnel. Safe.
    /// - `Tunnel` is learned for an address the plan does *not* route into the
    ///   tunnel, so without its host route it would leave directly, and for
    ///   one taken back from a direct rule. Never forgotten: it can only be
    ///   retired, which keeps the guard's element (see [`Learned::retire`]).
    /// - `Held` is protected precisely because its fallback is direct (or
    ///   unreachable); dropping the guard element could leak. Never expires.
    pub fn expires(self) -> bool {
        matches!(self, Placement::Direct)
    }
}

/// When a learned address answered with `ttl` seconds at `now` may expire.
pub fn expiry_deadline(now: Instant, ttl: u32) -> Instant {
    now + Duration::from_secs(u64::from(ttl)).min(MAX_HONOURED_TTL) + EXPIRY_GRACE
}

/// Claimed addresses, at most [`MAX_CLAIMED`], and when each may give way.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Claims {
    deadlines: BTreeMap<IpAddr, Instant>,
    /// The same, soonest first, so making room needs no search.
    soonest: BTreeSet<(Instant, IpAddr)>,
}

impl Claims {
    /// Holds `address` until at least `deadline`. `false` when it did not fit:
    /// only a claim whose time is over at `now` gives way.
    fn insert(&mut self, address: IpAddr, deadline: Instant, now: Instant) -> bool {
        let mut deadline = deadline;
        if let Some(known) = self.deadlines.get(&address) {
            deadline = deadline.max(*known);
            self.soonest.remove(&(*known, address));
        } else if self.deadlines.len() >= MAX_CLAIMED {
            match self.soonest.first().copied() {
                Some(oldest) if oldest.0 <= now => {
                    self.soonest.remove(&oldest);
                    self.deadlines.remove(&oldest.1);
                }
                _ => return false,
            }
        }
        self.deadlines.insert(address, deadline);
        self.soonest.insert((deadline, address));
        true
    }
}

/// Addresses learned this session. Direct ones, whose fallback is the tunnel,
/// expire [`EXPIRY_GRACE`] after their last answer's TTL (see
/// [`Placement::expires`]). Tunnel and held ones stay protected until the
/// session ends; an expired tunnel one gives up its route when the session
/// is full (see [`Learned::retire`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Learned {
    tunnel: BTreeSet<IpAddr>,
    /// Refused tunnel addresses: protected (blocked) with no route.
    held: BTreeSet<IpAddr>,
    direct: BTreeSet<IpAddr>,
    /// Tunnel-ruled addresses without a route: protected, so blocked, until
    /// an answer names them again.
    retired: BTreeSet<IpAddr>,
    /// When each direct address may be forgotten, and each tunnel one
    /// retired. A direct address without an entry has not been seen in an
    /// answer yet and is evicted first.
    expiry: BTreeMap<IpAddr, Instant>,
    /// Addresses of tunnel-ruled names that "everything else" routes into the
    /// tunnel (see [`Learned::claim`]).
    claimed: Claims,
    /// Until then an address whose claim found no room may be in use.
    unclaimed_until: Option<Instant>,
    refused: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Install it before relaying the answer.
    New,
    /// Already installed.
    Known,
    /// The session holds `MAX_LEARNED` addresses.
    Full,
}

impl Learned {
    pub fn len(&self) -> usize {
        self.tunnel.len() + self.held.len() + self.direct.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Checks without recording. A learned address keeps its placement; only
    /// a tunnel-ruled name moves one, out of Direct: forget it first.
    pub fn admit(&self, placement: Placement, address: IpAddr) -> Admission {
        if self.tunnel.contains(&address)
            || self.held.contains(&address)
            || self.direct.contains(&address)
        {
            return Admission::Known;
        }
        if matches!(placement, Placement::Unchanged | Placement::Blocked) {
            return Admission::Known;
        }
        if self.len() >= MAX_LEARNED {
            Admission::Full
        } else {
            Admission::New
        }
    }

    /// The placement an address already has, if learned. A retired one goes
    /// back into the tunnel, whatever rule named it: it may still be in use.
    pub fn placement_of(&self, address: IpAddr) -> Option<Placement> {
        if self.tunnel.contains(&address) || self.retired.contains(&address) {
            Some(Placement::Tunnel)
        } else if self.held.contains(&address) {
            Some(Placement::Held)
        } else if self.direct.contains(&address) {
            Some(Placement::Direct)
        } else {
            None
        }
    }

    pub fn record(&mut self, placement: Placement, address: IpAddr) {
        match placement {
            Placement::Tunnel => {
                self.retired.remove(&address);
                self.tunnel.insert(address);
            }
            Placement::Held => {
                self.held.insert(address);
            }
            Placement::Direct => {
                self.direct.insert(address);
            }
            Placement::Unchanged | Placement::Blocked => {}
        }
    }

    /// Notes that a tunnel-ruled name resolved to `address`, which needs no
    /// route of its own: until at least `deadline` no direct rule takes it out
    /// of the tunnel. When the table is full an expired claim gives way; with
    /// none, nothing new goes direct until this claim's time is over.
    pub fn claim(&mut self, address: IpAddr, deadline: Instant, now: Instant) {
        if !self.claimed.insert(address, deadline, now) {
            self.unclaimed_until = self.unclaimed_until.max(Some(deadline));
        }
    }

    /// Whether a direct rule may not take `address` out of the tunnel: a
    /// tunnel-ruled name resolved to it, or may have.
    pub fn is_claimed(&self, address: IpAddr, now: Instant) -> bool {
        self.claimed.deadlines.contains_key(&address)
            || self.unclaimed_until.is_some_and(|until| now < until)
    }

    /// An answer named `address` again: keep it until at least `deadline`.
    /// Only addresses with a route carry a deadline.
    pub fn seen(&mut self, address: IpAddr, deadline: Instant) {
        if self.direct.contains(&address) || self.tunnel.contains(&address) {
            let entry = self.expiry.entry(address).or_insert(deadline);
            *entry = (*entry).max(deadline);
        }
    }

    /// Expirable addresses whose deadline passed, except those `skip` keeps.
    pub fn expired(&self, now: Instant, skip: impl Fn(IpAddr) -> bool) -> Vec<IpAddr> {
        self.direct
            .iter()
            .copied()
            .filter(|address| {
                self.expiry
                    .get(address)
                    .is_some_and(|deadline| *deadline <= now)
                    && !skip(*address)
            })
            .collect()
    }

    /// Up to `count` expirable addresses, least recently answered first, for
    /// making room when the session is full. `skip` excludes addresses.
    pub fn oldest_expiring(&self, count: usize, skip: impl Fn(IpAddr) -> bool) -> Vec<IpAddr> {
        let mut candidates: Vec<_> = self
            .direct
            .iter()
            .copied()
            .filter(|address| !skip(*address))
            .map(|address| (self.expiry.get(&address).copied(), address))
            .collect();
        if candidates.len() > count {
            candidates.select_nth_unstable(count);
            candidates.truncate(count);
        }
        candidates.sort_unstable();
        candidates.into_iter().map(|(_, address)| address).collect()
    }

    /// Up to `count` tunnel addresses whose deadline passed, least recently
    /// answered first, as far as the retired ones leave room. `skip`
    /// excludes addresses.
    pub fn retirable(
        &self,
        count: usize,
        now: Instant,
        skip: impl Fn(IpAddr) -> bool,
    ) -> Vec<IpAddr> {
        let mut candidates: Vec<_> = self
            .tunnel
            .iter()
            .filter_map(|address| Some((*self.expiry.get(address)?, *address)))
            .filter(|(deadline, address)| *deadline <= now && !skip(*address))
            .collect();
        candidates.sort_unstable();
        candidates.truncate(count.min(MAX_RETIRED - self.retired.len()));
        candidates.into_iter().map(|(_, address)| address).collect()
    }

    /// Takes a tunnel address out of the routed ones to make room. Its
    /// fallback is direct, so it is never forgotten: the guard keeps
    /// blocking it, and a connection still using it stops rather than leaves
    /// the tunnel. The next answer that names it routes it again.
    pub fn retire(&mut self, address: IpAddr) {
        if self.tunnel.remove(&address) {
            self.expiry.remove(&address);
            self.retired.insert(address);
        }
    }

    pub fn retired(&self) -> &BTreeSet<IpAddr> {
        &self.retired
    }

    /// Forgets a learned address, returning the placement it had.
    pub fn forget(&mut self, address: IpAddr) -> Option<Placement> {
        let placement = self.placement_of(address)?;
        self.tunnel.remove(&address);
        self.held.remove(&address);
        self.direct.remove(&address);
        self.retired.remove(&address);
        self.expiry.remove(&address);
        Some(placement)
    }

    pub fn note_refused(&mut self) {
        self.refused = self.refused.saturating_add(1);
    }

    pub fn tunnel(&self) -> &BTreeSet<IpAddr> {
        &self.tunnel
    }

    pub fn held(&self) -> &BTreeSet<IpAddr> {
        &self.held
    }

    pub fn direct(&self) -> &BTreeSet<IpAddr> {
        &self.direct
    }

    /// Answer records withheld because the rules could not place them.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Addresses the guard treats as protected: routed, held or retired.
    pub fn protected(&self) -> impl Iterator<Item = &IpAddr> {
        self.tunnel.iter().chain(&self.held).chain(&self.retired)
    }
}

/// Most names a server or network may add automatically, per source.
pub const MAX_AUTOMATIC: usize = 64;

/// Single-label search domains a local network may contribute. A network's
/// DHCP server is not trusted to claim a public top-level domain such as
/// `com`, which would send every such lookup to it.
const LOCAL_LABELS: [&str; 9] = [
    "lan",
    "home",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "corp",
    "private",
    "domain",
];

/// Domains the session learns rather than the user wires: those the VPN
/// assigns, whose names use the tunnel and are placed like tunnel rules, and
/// this computer's own search domains, whose names are looked up directly
/// and placed by nothing but the routes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutomaticNames {
    vpn: Vec<DomainPattern>,
    network: Vec<DomainPattern>,
}

impl AutomaticNames {
    /// Invalid, duplicate and top-level names are skipped, not refused: the
    /// user did not write them. At most [`MAX_AUTOMATIC`] per source.
    pub fn new(vpn: &[String], network: &[String]) -> Self {
        let collect = |values: &[String], local: bool| {
            let mut patterns = BTreeSet::new();
            for value in values {
                let pattern = DomainPattern::parse(value).or_else(|error| {
                    let name = value.trim().trim_end_matches('.').to_ascii_lowercase();
                    match error {
                        DomainError::BareTopLevel
                            if local && LOCAL_LABELS.contains(&name.as_str()) =>
                        {
                            Ok(DomainPattern {
                                name,
                                subdomains_only: false,
                            })
                        }
                        _ => Err(error),
                    }
                });
                if let Ok(pattern) = pattern
                    && patterns.len() < MAX_AUTOMATIC
                {
                    patterns.insert(pattern);
                }
            }
            patterns.into_iter().collect::<Vec<_>>()
        };
        Self {
            vpn: collect(vpn, false),
            network: collect(network, true),
        }
    }

    pub fn vpn(&self) -> &[DomainPattern] {
        &self.vpn
    }

    pub fn network(&self) -> &[DomainPattern] {
        &self.network
    }

    /// The source ruling `name`. Every name under a domain of the VPN's uses
    /// the tunnel: a local network that lists a longer one, such as
    /// `intranet.corp.example`, cannot take it out. `name` must be normalized.
    pub fn exit_for(&self, name: &str) -> Option<DomainExit> {
        let listed =
            |patterns: &[DomainPattern]| patterns.iter().any(|pattern| pattern.matches(name));
        if listed(&self.vpn) {
            Some(DomainExit::Tunnel)
        } else {
            listed(&self.network).then_some(DomainExit::Direct)
        }
    }
}

/// The addresses a reverse lookup name (`in-addr.arpa`, `ip6.arpa`) asks
/// about: one host, or the network a partial name covers. `name` must be
/// normalized. `None` for anything else.
pub fn reverse_network(name: &str) -> Option<IpNet> {
    if let Some(labels) = name.strip_suffix(".in-addr.arpa") {
        let octets = labels
            .split('.')
            .map(|label| {
                (label.len() <= 3 && (label == "0" || !label.starts_with('0')))
                    .then(|| label.parse::<u8>().ok())
                    .flatten()
            })
            .collect::<Option<Vec<u8>>>()?;
        if octets.is_empty() || octets.len() > 4 {
            return None;
        }
        let mut bytes = [0u8; 4];
        for (position, octet) in octets.iter().rev().enumerate() {
            bytes[position] = *octet;
        }
        return IpNet::new(IpAddr::from(bytes), 8 * octets.len() as u8).ok();
    }
    let labels = name.strip_suffix(".ip6.arpa")?;
    let nibbles = labels
        .split('.')
        .map(|label| {
            (label.len() == 1)
                .then(|| u8::from_str_radix(label, 16).ok())
                .flatten()
        })
        .collect::<Option<Vec<u8>>>()?;
    if nibbles.is_empty() || nibbles.len() > 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (position, nibble) in nibbles.iter().rev().enumerate() {
        bytes[position / 2] |= if position % 2 == 0 {
            nibble << 4
        } else {
            *nibble
        };
    }
    IpNet::new(IpAddr::from(bytes), 4 * nibbles.len() as u8).ok()
}

/// Well-known DNS-over-HTTPS and DNS-over-TLS hosts. Answering "no such
/// name" for them makes browsers fall back to system DNS, where the routing
/// map's names apply. Subdomains match too.
pub const APP_DNS_HOSTS: [&str; 16] = [
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns.nextdns.io",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "doh.mullvad.net",
    "dns.mullvad.net",
    "chrome.cloudflare-dns.com",
    "doh.dns.sb",
];

/// Whether `name` (normalized) is an application DNS host to refuse.
pub fn is_app_dns(name: &str) -> bool {
    APP_DNS_HOSTS.iter().any(|host| {
        name == *host
            || (name.len() > host.len()
                && name.ends_with(host)
                && name.as_bytes()[name.len() - host.len() - 1] == b'.')
    })
}

/// Names learned from answers, at most [`MAX_ALIASES`], each with a value and
/// the time a cache may still ask for it. When the table is full, names past
/// their time give way, the oldest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RememberedNames<T> {
    names: BTreeMap<String, (T, Instant)>,
}

impl<T> Default for RememberedNames<T> {
    fn default() -> Self {
        Self {
            names: BTreeMap::new(),
        }
    }
}

impl<T: Copy> RememberedNames<T> {
    /// `name` must be normalized.
    pub fn get(&self, name: &str) -> Option<T> {
        self.names.get(name).map(|(value, _)| *value)
    }

    /// Remembers `name` until at least `deadline`. `false` when it did not
    /// fit: a name another answer still needs never gives way.
    pub fn insert(&mut self, name: &str, value: T, deadline: Instant, now: Instant) -> bool {
        self.insert_over(name, value, deadline, now, |_| false)
    }

    /// As [`insert`](Self::insert), and names with a `spare` value give way
    /// before their time.
    fn insert_over(
        &mut self,
        name: &str,
        value: T,
        deadline: Instant,
        now: Instant,
        spare: impl Fn(T) -> bool,
    ) -> bool {
        if let Some(known) = self.names.get_mut(name) {
            *known = (value, known.1.max(deadline));
            return true;
        }
        if self.names.len() >= MAX_ALIASES {
            let oldest = self
                .names
                .iter()
                .filter(|(_, (value, deadline))| *deadline <= now || spare(*value))
                .min_by_key(|(_, (_, deadline))| *deadline)
                .map(|(name, _)| name.clone());
            let Some(oldest) = oldest else {
                return false;
            };
            self.names.remove(&oldest);
        }
        self.names.insert(name.to_owned(), (value, deadline));
        true
    }
}

/// CNAME targets of ruled names, learned from answers this session.
///
/// A caching resolver keeps each record of a chain for its own TTL. When the
/// address records expire before the CNAME (`api.example` for five minutes,
/// its load balancer's addresses for one), the resolver asks for the target
/// by name, which matches no pattern. The target therefore keeps the exit of
/// the name that led to it, for as long as that CNAME may be cached.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aliases {
    names: RememberedNames<DomainExit>,
}

impl Aliases {
    /// `name` must be normalized.
    pub fn exit_for(&self, name: &str) -> Option<DomainExit> {
        self.names.get(name)
    }

    /// Ties `names` to `exit` until at least `deadline`. A name both exits
    /// lead to uses the tunnel, so it can never fall back to direct. When the
    /// table is full, tunnel names also take the room of direct ones. Returns
    /// `false` when a name did not fit.
    pub fn record(
        &mut self,
        exit: DomainExit,
        names: &[String],
        deadline: Instant,
        now: Instant,
    ) -> bool {
        let mut complete = true;
        for name in names {
            let exit = match self.exit_for(name) {
                Some(DomainExit::Tunnel) => DomainExit::Tunnel,
                _ => exit,
            };
            complete &= self.names.insert_over(name, exit, deadline, now, |known| {
                exit == DomainExit::Tunnel && known == DomainExit::Direct
            });
        }
        complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One of many distinct addresses.
    fn numbered(index: u32) -> IpAddr {
        let first = u128::from("2001:db8:1::".parse::<std::net::Ipv6Addr>().unwrap());
        IpAddr::V6((first + u128::from(index)).into())
    }

    fn rules(tunnel: &[&str], direct: &[&str], fixed: &[&str]) -> DomainRules {
        let strings = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        DomainRules::compile(&strings(tunnel), &strings(direct), &strings(fixed)).unwrap()
    }

    #[test]
    fn cname_targets_keep_the_exit_of_the_name_that_led_to_them() {
        let names = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let now = Instant::now();
        let soon = now + Duration::from_secs(60);
        let mut aliases = Aliases::default();
        let mut record = |exit, values: &[&str]| aliases.record(exit, &names(values), soon, now);
        assert!(record(DomainExit::Direct, &["lb.example.net", "edge.test"]));
        // A target both exits lead to uses the tunnel and stays there.
        assert!(record(DomainExit::Tunnel, &["edge.test"]));
        assert!(record(DomainExit::Direct, &["edge.test"]));
        assert_eq!(aliases.exit_for("lb.example.net"), Some(DomainExit::Direct));
        assert_eq!(aliases.exit_for("other.example.net"), None);
        assert_eq!(aliases.exit_for("edge.test"), Some(DomainExit::Tunnel));
    }

    #[test]
    fn a_full_table_of_cname_targets_gives_up_expired_and_direct_ones_only() {
        let name = |text: &str| vec![text.to_string()];
        let now = Instant::now();
        let later = |seconds| now + Duration::from_secs(seconds);
        let mut aliases = Aliases::default();
        assert!(aliases.record(DomainExit::Direct, &name("direct.test"), later(900), now));
        for index in 1..MAX_ALIASES as u64 {
            let host = name(&format!("host{index}.example"));
            assert!(aliases.record(DomainExit::Tunnel, &host, later(index), now));
        }
        // Nobody's time is over: a direct target finds no room, a tunnel one
        // takes a direct one's.
        assert!(!aliases.record(DomainExit::Direct, &name("late.test"), later(9), now));
        assert!(aliases.record(DomainExit::Tunnel, &name("new.test"), later(5000), now));
        assert_eq!(aliases.exit_for("direct.test"), None);
        // Only tunnel targets still in use are left: none of them gives way,
        // and known ones still record.
        assert!(!aliases.record(DomainExit::Tunnel, &name("late.test"), later(9), now));
        assert!(aliases.record(DomainExit::Tunnel, &name("host1.example"), later(50), now));
        assert_eq!(aliases.exit_for("host2.example"), Some(DomainExit::Tunnel));
        // Past its time the oldest does; one renewed meanwhile stays.
        assert!(aliases.record(DomainExit::Tunnel, &name("late.test"), later(90), later(3)));
        assert_eq!(aliases.exit_for("host2.example"), None);
        for kept in ["host1.example", "host3.example", "late.test", "new.test"] {
            assert_eq!(aliases.exit_for(kept), Some(DomainExit::Tunnel), "{kept}");
        }
        assert_eq!(aliases.names.names.len(), MAX_ALIASES);
    }

    #[test]
    fn a_tunnel_names_address_is_claimed_against_direct_rules() {
        let now = Instant::now();
        let later = |seconds| now + Duration::from_secs(seconds);
        let mut learned = Learned::default();
        for index in 0..MAX_CLAIMED as u32 {
            learned.claim(numbered(index), later(10 + u64::from(index)), now);
        }
        // Claims take no route, and outlast their time while there is room.
        assert!(learned.is_empty());
        assert!(learned.is_claimed(numbered(0), later(100_000)));
        let (extra, other) = (ip("203.0.113.5"), ip("203.0.113.6"));
        assert!(!learned.is_claimed(extra, now));
        // Without room for a claim nothing new goes direct for its time.
        learned.claim(extra, later(8), now);
        assert!(learned.is_claimed(extra, now) && learned.is_claimed(other, later(7)));
        assert!(!learned.is_claimed(other, later(8)));
        // An expired one gives way.
        learned.claim(extra, later(90), later(10));
        assert!(learned.is_claimed(extra, later(10)));
        assert!(!learned.is_claimed(numbered(0), later(10)));
        assert!(learned.is_claimed(numbered(1), later(10)));
        // One named again keeps its longer time and is no longer the next.
        learned.claim(numbered(1), later(500), now);
        learned.claim(numbered(1), later(20), now);
        learned.claim(other, later(90), later(12));
        assert!(learned.is_claimed(numbered(1), later(100)));
        assert!(!learned.is_claimed(numbered(2), later(100)));
        assert_eq!(learned.claimed.deadlines.len(), MAX_CLAIMED);
        assert_eq!(learned.claimed.soonest.len(), MAX_CLAIMED);
    }

    #[test]
    fn patterns_normalize_and_reject_what_cannot_be_a_host_rule() {
        let pattern = DomainPattern::parse("  Example.COM. ").unwrap();
        assert_eq!(pattern.to_string(), "example.com");
        assert!(!pattern.subdomains_only());
        assert_eq!(
            DomainPattern::parse("*.example.com").unwrap().to_string(),
            "*.example.com"
        );
        assert_eq!(
            DomainPattern::parse("bücher.example").unwrap().name(),
            "xn--bcher-kva.example"
        );
        for (text, error) in [
            ("com", DomainError::BareTopLevel),
            ("*.com", DomainError::BareTopLevel),
            ("", DomainError::InvalidPattern),
            ("*", DomainError::InvalidPattern),
            ("a*.example.com", DomainError::InvalidPattern),
            ("www.*.example.com", DomainError::InvalidPattern),
            ("**.example.com", DomainError::InvalidPattern),
            ("10.0.0.1", DomainError::InvalidPattern),
            ("10.0.0.1\u{feff}", DomainError::InvalidPattern),
            ("::1", DomainError::InvalidPattern),
            ("https://example.com/path", DomainError::InvalidPattern),
            ("exa mple.com", DomainError::InvalidPattern),
            ("-bad.example.com", DomainError::InvalidPattern),
            ("under_score.example.com", DomainError::InvalidPattern),
        ] {
            assert_eq!(DomainPattern::parse(text), Err(error), "{text}");
        }
        let long = format!("{}.com", "a".repeat(64));
        assert_eq!(
            DomainPattern::parse(&long),
            Err(DomainError::InvalidPattern)
        );
        let too_long = format!("{}com", "abcdefghi.".repeat(26));
        assert_eq!(
            DomainPattern::parse(&too_long),
            Err(DomainError::InvalidPattern)
        );
    }

    #[test]
    fn rules_may_name_a_brand_top_level_domain_whole() {
        let mut sorted = BRAND_TOP_LEVEL;
        sorted.sort_unstable();
        assert_eq!(sorted, BRAND_TOP_LEVEL);
        let brand = DomainPattern::parse_rule("Microsoft.").unwrap();
        assert_eq!(brand.to_string(), "microsoft");
        assert!(brand.matches("admin.cloud.microsoft"));
        assert!(!brand.matches("microsoft"));
        assert!(!brand.matches("microsoft.com"));
        assert_eq!(
            DomainPattern::parse_rule("*.google").unwrap().to_string(),
            "*.google"
        );
        assert_eq!(
            DomainPattern::parse_rule("グーグル").unwrap().name(),
            "xn--qcka1pmc"
        );
        for text in ["com", "*.com", "lan", "microsofts"] {
            assert_eq!(
                DomainPattern::parse_rule(text),
                Err(DomainError::BareTopLevel),
                "{text}"
            );
        }
        // Names a server or network adds stay under a top-level domain.
        assert_eq!(
            DomainPattern::parse("microsoft"),
            Err(DomainError::BareTopLevel)
        );
        let automatic = AutomaticNames::new(&["microsoft".into()], &["google".into()]);
        assert!(automatic.vpn().is_empty() && automatic.network().is_empty());
        // Stored rules read back the same way.
        let rules = DomainRules::compile(&["microsoft".into()], &["*.google".into()], &[]).unwrap();
        let json = serde_json::to_string(&rules).unwrap();
        assert_eq!(serde_json::from_str::<DomainRules>(&json).unwrap(), rules);
        assert_eq!(
            rules.exit_for("admin.cloud.microsoft"),
            Some(DomainExit::Tunnel)
        );
        // A host on the local network named like the domain stays unruled.
        assert_eq!(rules.exit_for("microsoft"), None);
        assert_eq!(rules.exit_for("google"), None);
    }

    #[test]
    fn built_in_groups_compile_as_rules() {
        let catalog: serde_json::Value =
            serde_json::from_str(include_str!("../../../apps/desktop/src/domain-groups.json"))
                .unwrap();
        let mut bare = BTreeSet::new();
        for group in catalog["groups"].as_array().unwrap() {
            for entry in group["entries"].as_array().unwrap() {
                let entry = entry.as_str().unwrap();
                let pattern = DomainPattern::parse_rule(entry).unwrap_or_else(|error| {
                    panic!("{}: {entry}: {error}", group["id"]);
                });
                assert_eq!(pattern.to_string(), entry);
                if !entry.contains('.') {
                    bare.insert(entry);
                }
            }
        }
        // Every brand top-level domain is there for a built-in group.
        assert_eq!(bare.into_iter().collect::<Vec<_>>(), BRAND_TOP_LEVEL);
    }

    #[test]
    fn plain_names_match_themselves_and_subdomains_wildcards_only_subdomains() {
        let plain = DomainPattern::parse("example.com").unwrap();
        let wildcard = DomainPattern::parse("*.example.com").unwrap();
        for (name, plain_match, wildcard_match) in [
            ("example.com", true, false),
            ("www.example.com", true, true),
            ("a.b.example.com", true, true),
            ("badexample.com", false, false),
            ("example.com.evil", false, false),
            ("com", false, false),
        ] {
            assert_eq!(plain.matches(name), plain_match, "{name}");
            assert_eq!(wildcard.matches(name), wildcard_match, "{name}");
        }
        assert_eq!(
            normalize_query_name("WWW.Example.COM.").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(normalize_query_name("_dmarc.example.com"), None);
        assert_eq!(normalize_query_name(""), None);
    }

    #[test]
    fn longest_suffix_wins_and_both_exits_for_one_name_conflict() {
        let map = rules(&["example.com", "*.stream.test"], &["cdn.example.com"], &[]);
        assert_eq!(map.exit_for("example.com"), Some(DomainExit::Tunnel));
        assert_eq!(map.exit_for("www.example.com"), Some(DomainExit::Tunnel));
        assert_eq!(map.exit_for("cdn.example.com"), Some(DomainExit::Direct));
        assert_eq!(map.exit_for("a.cdn.example.com"), Some(DomainExit::Direct));
        assert_eq!(map.exit_for("stream.test"), None);
        assert_eq!(map.exit_for("live.stream.test"), Some(DomainExit::Tunnel));
        assert_eq!(map.exit_for("other.test"), None);
        assert_eq!(
            map.exact_names().collect::<Vec<_>>(),
            ["example.com", "cdn.example.com"]
        );

        let strings = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        for (tunnel, direct) in [
            (&["example.com"][..], &["example.com"][..]),
            (&["*.example.com"], &["example.com"]),
            (&["example.com"], &["*.example.com"]),
        ] {
            assert_eq!(
                DomainRules::compile(&strings(tunnel), &strings(direct), &[]),
                Err(DomainError::Conflict)
            );
        }
        // Duplicates on one exit collapse.
        assert_eq!(rules(&["a.test", "A.test."], &[], &[]).tunnel().len(), 1);
        assert_eq!(
            DomainRules::compile(&[], &[], &[]),
            Err(DomainError::PatternLimit)
        );
        let many = vec!["x.test".to_string(); MAX_PATTERNS + 1];
        assert_eq!(
            DomainRules::compile(&many, &[], &[]),
            Err(DomainError::PatternLimit)
        );
        assert_eq!(
            DomainRules::compile(&["a.test".into()], &[], &["example.com".into()]),
            Err(DomainError::InvalidFixed)
        );
    }

    /// The linear scan `exit_for` replaced, kept as its reference.
    fn linear_exit_for(rules: &DomainRules, name: &str) -> Option<DomainExit> {
        let best = |patterns: &[DomainPattern]| {
            patterns
                .iter()
                .filter(|pattern| pattern.matches(name))
                .map(|pattern| pattern.name.len())
                .max()
        };
        match (best(rules.tunnel()), best(rules.direct())) {
            (Some(tunnel), Some(direct)) if direct > tunnel => Some(DomainExit::Direct),
            (Some(_), _) => Some(DomainExit::Tunnel),
            (None, Some(_)) => Some(DomainExit::Direct),
            (None, None) => None,
        }
    }

    /// A fixed-seed xorshift, so the generated maps are the same every run.
    struct Generator(u64);

    impl Generator {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }

        /// One to `depth` labels from the first `alphabet` of a small set, so
        /// names nest and repeat, under one of two top-level domains.
        fn name(&mut self, depth: usize, alphabet: usize) -> String {
            const LABELS: [&str; 9] = ["a", "b", "ab", "api", "cdn", "www", "x-1", "zz", "q"];
            let mut labels: Vec<&str> = (0..1 + self.below(depth))
                .map(|_| LABELS[self.below(alphabet)])
                .collect();
            labels.push(["test", "example"][self.below(2)]);
            labels.join(".")
        }
    }

    #[test]
    fn suffix_lookup_matches_a_linear_scan_of_every_pattern() {
        let mut generator = Generator(0x5eed_d0e5_1234_abcd);
        let mut exits = BTreeMap::new();
        let (mut tunnel, mut direct) = (Vec::new(), Vec::new());
        for _ in 0..5000 {
            let name = generator.name(5, 7);
            // One exit per name; both wildcard forms may land on it.
            let exit = *exits
                .entry(name.clone())
                .or_insert(if generator.below(2) == 0 {
                    DomainExit::Tunnel
                } else {
                    DomainExit::Direct
                });
            let pattern = if generator.below(3) == 0 {
                format!("*.{name}")
            } else {
                name
            };
            match exit {
                DomainExit::Tunnel => tunnel.push(pattern),
                DomainExit::Direct => direct.push(pattern),
            }
        }
        let map = DomainRules::compile(&tunnel, &direct, &[]).unwrap();
        assert!(map.tunnel().len() + map.direct().len() > 2500);
        assert!(map.tunnel().iter().any(|pattern| {
            pattern.subdomains_only()
                && map
                    .tunnel()
                    .contains(&DomainPattern::parse(pattern.name()).unwrap())
        }));
        let mut queries: Vec<String> = (0..5000).map(|_| generator.name(6, 9)).collect();
        queries.extend(
            [
                "",
                "test",
                "example",
                ".test",
                "a..b.test",
                "a.test.",
                "zz.a.test",
            ]
            .map(String::from),
        );
        let mut found = 0;
        for name in &queries {
            let exit = map.exit_for(name);
            assert_eq!(exit, linear_exit_for(&map, name), "{name}");
            found += usize::from(exit.is_some());
        }
        // Both outcomes are well represented.
        assert!(found > 1000 && found < queries.len() - 500, "{found}");
    }

    #[test]
    fn a_name_on_both_exits_conflicts_whatever_lies_between() {
        let strings = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let tunnel = strings(&["a.test", "*.b.test", "c.test", "*.m.test", "z.test"]);
        for (direct, conflict) in [
            (&["b.test", "d.test"][..], true),
            (&["*.z.test"], true),
            (&["*.a.test", "*.b.test"], true),
            (&["m.test"], true),
            (&["b.test.test", "a.test.example", "y.test"], false),
            (&["aa.test", "ma.test", "zz.test"], false),
        ] {
            assert_eq!(
                DomainRules::compile(&tunnel, &strings(direct), &[]).err(),
                conflict.then_some(DomainError::Conflict),
                "{direct:?}"
            );
        }
    }

    #[test]
    fn a_map_holds_up_to_the_pattern_limit() {
        // The first half through the tunnel, the rest direct.
        let names = |count: usize| {
            let mut tunnel: Vec<_> = (0..count)
                .map(|index| format!("host{index}.example"))
                .collect();
            let direct = tunnel.split_off(count / 2);
            (tunnel, direct)
        };
        let (tunnel, direct) = names(MAX_PATTERNS);
        let map = DomainRules::compile(&tunnel, &direct, &[]).unwrap();
        assert_eq!(map.tunnel().len() + map.direct().len(), MAX_PATTERNS);
        assert_eq!(map.exit_for("www.host0.example"), Some(DomainExit::Tunnel));
        assert_eq!(
            map.exit_for(&format!("host{}.example", MAX_PATTERNS - 1)),
            Some(DomainExit::Direct)
        );
        let text = serde_json::to_string(&map).unwrap();
        assert_eq!(serde_json::from_str::<DomainRules>(&text).unwrap(), map);

        let (tunnel, direct) = names(MAX_PATTERNS + 1);
        assert_eq!(
            DomainRules::compile(&tunnel, &direct, &[]),
            Err(DomainError::PatternLimit)
        );
        let over = text.replacen(r#""direct":["#, r#""direct":["extra.example","#, 1);
        assert!(serde_json::from_str::<DomainRules>(&over).is_err());
        assert_eq!(
            DomainError::PatternLimit.to_string(),
            "Use between one and 8192 domain patterns in total."
        );
    }

    #[test]
    fn reverse_names_yield_the_address_or_network_they_ask_about() {
        let net = |text: &str| text.parse::<IpNet>().unwrap();
        assert_eq!(
            reverse_network("7.2.0.192.in-addr.arpa"),
            Some(net("192.0.2.7/32"))
        );
        assert_eq!(
            reverse_network("168.192.in-addr.arpa"),
            Some(net("192.168.0.0/16"))
        );
        assert_eq!(reverse_network("10.in-addr.arpa"), Some(net("10.0.0.0/8")));
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa";
        assert_eq!(reverse_network(v6), Some(net("fd00::1/128")));
        assert_eq!(reverse_network("d.f.ip6.arpa"), Some(net("fd00::/8")));
        for bad in [
            "in-addr.arpa",
            "256.2.0.192.in-addr.arpa",
            "07.2.0.192.in-addr.arpa",
            "1.7.2.0.192.in-addr.arpa",
            "x.f.ip6.arpa",
            "10.f.ip6.arpa",
            "example.com",
        ] {
            assert_eq!(reverse_network(bad), None, "{bad}");
        }
    }

    #[test]
    fn automatic_names_skip_what_a_source_may_not_claim() {
        let strings = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let names = AutomaticNames::new(
            &strings(&["corp.example", "com", "bad name", "corp.example."]),
            &strings(&["lan", "com", "home.arpa", "multipass", "Office.Example"]),
        );
        let text = |patterns: &[DomainPattern]| {
            patterns.iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(text(names.vpn()), ["corp.example"]);
        assert_eq!(
            text(names.network()),
            ["home.arpa", "lan", "office.example"]
        );
        assert_eq!(names.exit_for("printer.lan"), Some(DomainExit::Direct));
        assert_eq!(
            names.exit_for("wiki.corp.example"),
            Some(DomainExit::Tunnel)
        );
        assert_eq!(names.exit_for("example.com"), None);
        let claimed = AutomaticNames::new(
            &strings(&["corp.example"]),
            &strings(&["intranet.corp.example", "corp.example", "example"]),
        );
        for name in [
            "intranet.corp.example",
            "a.intranet.corp.example",
            "corp.example",
        ] {
            assert_eq!(claimed.exit_for(name), Some(DomainExit::Tunnel), "{name}");
        }
        assert_eq!(claimed.exit_for("notcorp.example"), None);
        let many: Vec<String> = (0..100).map(|index| format!("n{index}.example")).collect();
        assert_eq!(AutomaticNames::new(&many, &[]).vpn().len(), MAX_AUTOMATIC);
    }

    #[test]
    fn app_dns_hosts_match_with_their_subdomains_only() {
        assert!(is_app_dns("dns.google"));
        assert!(is_app_dns("mozilla.cloudflare-dns.com"));
        assert!(!is_app_dns("google.com"));
        assert!(!is_app_dns("notcloudflare-dns.com"));
    }

    /// The resolver wires of one of the fixture's maps.
    fn lookups(map: &serde_json::Value) -> lookup::LookupRoutes {
        use crate::model::{DnsAssignment, DnsChoice, DnsResolver};
        let resolvers = map["resolvers"].as_array().into_iter().flatten();
        lookup::LookupRoutes::compile(&DnsChoice {
            split: true,
            resolvers: resolvers
                .map(|id| DnsResolver {
                    id: id.as_str().unwrap().into(),
                    addresses: vec!["192.0.2.53".into()],
                    exit: DomainExit::Direct,
                })
                .collect(),
            assignments: map["rules"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|rule| {
                    Some(DnsAssignment {
                        resolver: rule["resolver"].as_str()?.into(),
                        patterns: serde_json::from_value(rule["entries"].clone()).unwrap(),
                    })
                })
                .collect(),
            fallback: map["fallback"].as_str().map(Into::into),
            ..Default::default()
        })
        .unwrap()
    }

    /// The id of the resolver a typed name is wired to; `None` follows its
    /// traffic.
    fn resolver_of<'a>(
        lookups: &'a lookup::LookupRoutes,
        rules: &DomainRules,
        automatic: &AutomaticNames,
        typed: &str,
    ) -> Option<&'a str> {
        use lookup::LookupTarget;
        let name = idna::domain_to_ascii(typed).unwrap();
        let name = name.trim_end_matches('.');
        let target = match lookups.wired(rules, name) {
            Some(target) => target,
            None if automatic.exit_for(name).is_some() => None,
            None => lookups.fallback(),
        };
        target.map(|target| match target {
            LookupTarget::Tunnel => lookup::TUNNEL_ID,
            LookupTarget::Network => lookup::NETWORK_ID,
            LookupTarget::Blocked => lookup::BLOCKED_ID,
            LookupTarget::Custom(position) => &lookups.resolvers()[position].id,
        })
    }

    #[test]
    fn a_retired_tunnel_address_stays_protected_until_an_answer_routes_it_again() {
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let (old, older, fresh, unseen, held, direct) = (
            ip("203.0.113.1"),
            ip("203.0.113.2"),
            ip("203.0.113.3"),
            ip("203.0.113.4"),
            ip("2001:db8::1"),
            ip("198.51.100.1"),
        );
        let now = Instant::now();
        let later = |seconds| now + Duration::from_secs(seconds);
        let mut learned = Learned::default();
        for address in [old, older, fresh, unseen] {
            learned.record(Placement::Tunnel, address);
        }
        learned.record(Placement::Held, held);
        learned.record(Placement::Direct, direct);
        for (address, deadline) in [(old, 20), (older, 10), (fresh, 90), (held, 5), (direct, 5)] {
            learned.seen(address, later(deadline));
        }
        // Expiry never forgets one: its fallback is direct.
        assert_eq!(learned.expired(later(60), |_| false), [direct]);
        // Least recently answered first; only tunnel addresses past their time.
        assert_eq!(learned.retirable(9, later(60), |_| false), [older, old]);
        assert_eq!(learned.retirable(1, later(60), |_| false), [older]);
        assert_eq!(learned.retirable(9, later(60), |a| a == older), [old]);

        let count = learned.len();
        learned.retire(old);
        learned.retire(held);
        learned.retire(direct);
        assert_eq!(learned.len(), count - 1);
        assert!(!learned.tunnel().contains(&old));
        assert!(learned.protected().any(|address| *address == old));
        assert!(learned.held().contains(&held) && learned.direct().contains(&direct));
        // Whatever rule names it next, it goes back into the tunnel.
        assert_eq!(learned.placement_of(old), Some(Placement::Tunnel));
        assert_eq!(learned.admit(Placement::Tunnel, old), Admission::New);
        learned.record(Placement::Tunnel, old);
        assert!(learned.tunnel().contains(&old) && learned.retired().is_empty());
        assert_eq!(learned.len(), count);
    }

    #[test]
    fn retired_addresses_are_bounded() {
        let now = Instant::now();
        let mut learned = Learned::default();
        for index in 0..=MAX_RETIRED as u32 {
            let address = numbered(index);
            learned.record(Placement::Tunnel, address);
            learned.seen(address, now);
            if index < MAX_RETIRED as u32 {
                learned.retire(address);
            }
        }
        assert!(learned.retirable(1, now, |_| false).is_empty());
    }

    /// The desktop says where a name goes with its own copy of this order, so
    /// both sides assert the same cases (`where-it-goes.test.ts`).
    #[test]
    fn names_go_where_the_desktop_says_they_do() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/domain-routing.json"))
                .unwrap();
        let list = |value: &serde_json::Value| -> Vec<String> {
            serde_json::from_value(value.clone()).unwrap()
        };
        let exit = |value: &serde_json::Value| -> Option<DomainExit> {
            serde_json::from_value(value.clone()).unwrap()
        };
        for map in fixture["maps"].as_array().unwrap() {
            let entries = |side: DomainExit| -> Vec<String> {
                let rules = map["rules"].as_array().unwrap().iter();
                rules
                    .filter(|rule| exit(&rule["exit"]) == Some(side))
                    .flat_map(|rule| list(&rule["entries"]))
                    .collect()
            };
            let rules = DomainRules::compile(
                &entries(DomainExit::Tunnel),
                &entries(DomainExit::Direct),
                &[],
            )
            .unwrap();
            let automatic =
                AutomaticNames::new(&list(&map["vpnNames"]), &list(&map["networkNames"]));
            let lookups = lookups(map);
            for case in map["cases"].as_array().unwrap() {
                let typed = case["name"].as_str().unwrap();
                // An application asks for a name in its ASCII form.
                let name = idna::domain_to_ascii(typed)
                    .ok()
                    .and_then(|name| normalize_query_name(&name));
                let name = name.as_deref();
                let ruled = name.and_then(|name| rules.exit_for(name));
                let found = ruled.or_else(|| name.and_then(|name| automatic.exit_for(name)));
                assert_eq!(found, exit(&case["exit"]), "{typed}");
                assert_eq!(
                    resolver_of(&lookups, &rules, &automatic, typed),
                    case["resolver"].as_str(),
                    "{typed}"
                );
                match case["row"].as_str() {
                    None => assert_eq!(found, None, "{typed}"),
                    Some("vpn" | "network") => assert_eq!(ruled, None, "{typed}"),
                    // Without an exit the row only chooses a resolver.
                    Some(_) if case["exit"].is_null() => {}
                    Some(row) => {
                        // The longest pattern that matches is this rule's.
                        let longest = rules
                            .tunnel()
                            .iter()
                            .chain(rules.direct())
                            .filter(|pattern| pattern.matches(name.unwrap()))
                            .max_by_key(|pattern| pattern.name().len())
                            .unwrap();
                        let rule = map["rules"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|rule| rule["name"] == row)
                            .unwrap();
                        assert!(
                            list(&rule["entries"]).iter().any(|entry| {
                                DomainPattern::parse_rule(entry).unwrap().name() == longest.name()
                            }),
                            "{typed}"
                        );
                    }
                }
            }
        }
        for pair in fixture["refused"].as_array().unwrap() {
            let side = |side: &str| vec![pair[side].as_str().unwrap().to_owned()];
            assert_eq!(
                DomainRules::compile(&side("tunnel"), &side("direct"), &[]),
                Err(DomainError::Conflict),
                "{pair}"
            );
        }
        for case in fixture["everythingElse"].as_array().unwrap() {
            let destinations = list(&case["destinations"]);
            let destinations: Vec<_> = destinations.iter().map(String::as_str).collect();
            assert_eq!(
                plan(&destinations).everything_else_tunneled(),
                case["tunnel"].as_bool().unwrap(),
                "{case}"
            );
        }
        for case in fixture["reverse"].as_array().unwrap() {
            assert_eq!(
                reverse_network(case["name"].as_str().unwrap()),
                case["network"].as_str().map(|text| text.parse().unwrap()),
                "{case}"
            );
        }
        let app_dns = &fixture["appDns"];
        assert_eq!(list(&app_dns["hosts"]), APP_DNS_HOSTS);
        assert_eq!(app_dns["canary"], FIREFOX_CANARY);
        for case in app_dns["cases"].as_array().unwrap() {
            assert_eq!(
                is_app_dns(case["name"].as_str().unwrap()),
                case["blocked"].as_bool().unwrap(),
                "{case}"
            );
        }
    }

    #[test]
    fn journal_round_trip_revalidates() {
        let map = rules(&["*.example.com"], &["direct.test"], &["10.20.0.0/16"]);
        let text = serde_json::to_string(&map).unwrap();
        assert_eq!(serde_json::from_str::<DomainRules>(&text).unwrap(), map);
        let tampered = text.replace("direct.test", "example.com");
        assert!(serde_json::from_str::<DomainRules>(&tampered).is_err());
        let bad = text.replace("*.example.com", "a*.example.com");
        assert!(serde_json::from_str::<DomainRules>(&bad).is_err());
    }

    fn plan(destinations: &[&str]) -> RoutePlan {
        RoutePlan::from_destinations(
            &destinations
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn placement_follows_cidr_rules_then_domains_then_everything_else() {
        let dual = Carriable::new(
            &[
                "10.8.0.2/32".parse().unwrap(),
                "fd00::2/128".parse().unwrap(),
            ],
            None,
        );
        // Everything else direct; 10.20/16 tunneled by hand; 192.0.2/24 direct by hand.
        let split = plan(&["10.20.0.0/16", "10.8.0.0/24"]);
        let map = rules(
            &["example.com"],
            &[],
            &["10.20.0.0/16", "10.8.0.0/24", "192.0.2.0/24"],
        );
        assert_eq!(
            map.place(DomainExit::Tunnel, ip("203.0.113.5"), &split, &dual),
            Placement::Tunnel
        );
        assert_eq!(
            map.place(DomainExit::Tunnel, ip("2001:db8::5"), &split, &dual),
            Placement::Tunnel
        );
        assert_eq!(
            map.place(DomainExit::Tunnel, ip("10.20.3.4"), &split, &dual),
            Placement::Unchanged
        );
        assert_eq!(
            map.place(DomainExit::Tunnel, ip("192.0.2.9"), &split, &dual),
            Placement::Unchanged
        );
        for address in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "fe80::1",
            "224.0.0.1",
            "::ffff:192.0.2.4",
        ] {
            assert_eq!(
                map.place(DomainExit::Tunnel, ip(address), &split, &dual),
                Placement::Unchanged,
                "{address}"
            );
        }
        // No IPv6 tunnel address, or outside AllowedIPs: blocked, never direct.
        let v4 = Carriable::new(&["10.8.0.2/32".parse().unwrap()], None);
        assert_eq!(
            map.place(DomainExit::Tunnel, ip("2001:db8::5"), &split, &v4),
            Placement::Held
        );
        let narrow = Carriable::new(
            &["10.8.0.2/32".parse().unwrap()],
            Some(vec!["10.0.0.0/8".parse().unwrap()]),
        );
        assert_eq!(
            map.place(DomainExit::Tunnel, ip("203.0.113.5"), &split, &narrow),
            Placement::Held
        );
        assert_eq!(
            map.place(DomainExit::Tunnel, ip("10.99.0.1"), &split, &narrow),
            Placement::Tunnel
        );

        // Everything else through the tunnel, IPv4 only so IPv6 is blocked.
        let tunneled = plan(&["0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/3"]);
        assert!(!tunneled.blocked().is_empty());
        let map = rules(&[], &["video.test"], &["198.51.100.0/24"]);
        assert_eq!(
            map.place(DomainExit::Direct, ip("203.0.113.5"), &tunneled, &v4),
            Placement::Direct
        );
        assert_eq!(
            map.place(DomainExit::Direct, ip("198.51.100.5"), &tunneled, &v4),
            Placement::Unchanged
        );
        assert_eq!(
            map.place(DomainExit::Direct, ip("2001:db8::5"), &tunneled, &v4),
            Placement::Blocked
        );
        // Local networks left off the tunnel are fixed too.
        let local = map.with_fixed(&["192.168.1.0/24".parse().unwrap()]);
        assert_eq!(
            local.place(DomainExit::Direct, ip("192.168.1.9"), &tunneled, &v4),
            Placement::Unchanged
        );
        // "Everything else" (a /0 entry of the map) never fixes an address.
        let defaults = rules(&[], &["example.com"], &["0.0.0.0/0", "::/0"]);
        assert!(defaults.fixed().is_empty());
        assert_eq!(
            defaults.place(DomainExit::Direct, ip("198.51.100.5"), &tunneled, &v4),
            Placement::Direct
        );
    }

    #[test]
    fn a_direct_rule_never_carves_a_local_address_out_of_the_tunnel() {
        let dual = Carriable::new(
            &[
                "10.8.0.2/32".parse().unwrap(),
                "fd00::2/128".parse().unwrap(),
            ],
            None,
        );
        let full = plan(&["0.0.0.0/0", "::/0"]);
        let map = rules(&[], &["video.test"], &[]);
        for address in ["192.168.1.5", "10.1.2.3", "100.64.0.1", "fd00::5"] {
            assert_eq!(
                map.place(DomainExit::Direct, ip(address), &full, &dual),
                Placement::Unchanged,
                "{address}"
            );
        }
        assert_eq!(
            map.place(DomainExit::Direct, ip("198.51.100.5"), &full, &dual),
            Placement::Direct
        );
        // Nor one of the tunnel's own networks, public or not.
        let public = Carriable::new(&["198.51.100.2/29".parse().unwrap()], None);
        for (address, placement) in [
            ("198.51.100.5", Placement::Unchanged),
            ("198.51.100.9", Placement::Direct),
        ] {
            assert_eq!(
                map.place(DomainExit::Direct, ip(address), &full, &public),
                placement,
                "{address}"
            );
        }
    }

    #[test]
    fn learned_addresses_keep_their_placement_and_are_bounded() {
        let mut learned = Learned::default();
        let address = ip("203.0.113.5");
        assert_eq!(learned.admit(Placement::Tunnel, address), Admission::New);
        learned.record(Placement::Tunnel, address);
        assert_eq!(learned.admit(Placement::Direct, address), Admission::Known);
        assert_eq!(learned.placement_of(address), Some(Placement::Tunnel));
        assert_eq!(
            learned.admit(Placement::Unchanged, ip("203.0.113.6")),
            Admission::Known
        );
        learned.record(Placement::Held, ip("2001:db8::1"));
        assert_eq!(learned.protected().count(), 2);
        for index in 0..(MAX_LEARNED - 2) as u32 {
            learned.record(Placement::Direct, numbered(index));
        }
        assert_eq!(learned.len(), MAX_LEARNED);
        assert_eq!(
            learned.admit(Placement::Tunnel, ip("198.51.100.1")),
            Admission::Full
        );
        assert_eq!(learned.admit(Placement::Direct, address), Admission::Known);
    }

    #[test]
    fn only_addresses_that_fall_back_into_the_tunnel_expire() {
        assert!(Placement::Direct.expires());
        for placement in [
            Placement::Tunnel,
            Placement::Held,
            Placement::Unchanged,
            Placement::Blocked,
        ] {
            assert!(!placement.expires(), "{placement:?}");
        }
        let start = Instant::now();
        let mut learned = Learned::default();
        let (tunnel, held, direct) = (ip("203.0.113.5"), ip("2001:db8::1"), ip("198.51.100.7"));
        learned.record(Placement::Tunnel, tunnel);
        learned.record(Placement::Held, held);
        learned.record(Placement::Direct, direct);
        let deadline = expiry_deadline(start, 60);
        assert_eq!(deadline - start, Duration::from_secs(60) + EXPIRY_GRACE);
        assert!(EXPIRY_GRACE >= Duration::from_secs(600));
        for address in [tunnel, held, direct] {
            learned.seen(address, deadline);
        }
        // Tunnel and held addresses never carry a deadline.
        let late = start + Duration::from_secs(30 * 24 * 3600);
        assert_eq!(learned.expired(late, |_| false), [direct]);
        assert!(
            learned
                .expired(deadline - Duration::from_secs(1), |_| false)
                .is_empty()
        );
        // A later answer extends the deadline; an earlier one never shortens it.
        learned.seen(direct, expiry_deadline(start, 3600));
        learned.seen(direct, deadline);
        assert!(learned.expired(deadline, |_| false).is_empty());
        assert!(
            learned
                .expired(late, |address| address == direct)
                .is_empty()
        );
        assert_eq!(learned.forget(direct), Some(Placement::Direct));
        assert_eq!(learned.forget(direct), None);
        assert!(learned.expired(late, |_| false).is_empty());
        assert_eq!(learned.len(), 2);
        // A huge TTL is capped.
        assert_eq!(
            expiry_deadline(start, u32::MAX) - start,
            MAX_HONOURED_TTL + EXPIRY_GRACE
        );
    }

    #[test]
    fn eviction_picks_the_least_recently_answered_direct_addresses() {
        let start = Instant::now();
        let mut learned = Learned::default();
        learned.record(Placement::Tunnel, ip("203.0.113.5"));
        for (index, address) in ["198.51.100.1", "198.51.100.2", "198.51.100.3"]
            .into_iter()
            .enumerate()
        {
            learned.record(Placement::Direct, ip(address));
            learned.seen(ip(address), start + Duration::from_secs(10 - index as u64));
        }
        assert_eq!(
            learned.oldest_expiring(2, |_| false),
            [ip("198.51.100.3"), ip("198.51.100.2")]
        );
        assert_eq!(
            learned.oldest_expiring(2, |address| address == ip("198.51.100.3")),
            [ip("198.51.100.2"), ip("198.51.100.1")]
        );
        // Never a tunnel address, however many are asked for.
        assert_eq!(learned.oldest_expiring(10, |_| false).len(), 3);
        // Unseen direct addresses go first.
        learned.record(Placement::Direct, ip("198.51.100.9"));
        assert_eq!(learned.oldest_expiring(1, |_| false), [ip("198.51.100.9")]);
    }
}
