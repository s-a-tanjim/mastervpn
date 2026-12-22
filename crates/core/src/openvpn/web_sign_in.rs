//! Web sign-in: the page an OpenVPN server asks the user to open while it
//! holds the attempt, and the provider names a profile keeps for it. The
//! server chooses the page, so everything here is checked before any of it is
//! shown, opened or let through the guard.
use super::abi::SignInOffer;
use crate::domain::DomainPattern;
use std::{fmt, time::Duration};
use thiserror::Error;

/// Provider names one profile keeps.
pub const MAX_PROVIDERS: usize = 16;
/// The longest page address accepted.
pub const MAX_URL_BYTES: usize = 2048;
/// The longest sign-in window, whatever the server allows: a second factor
/// takes a minute or two, and until the window ends every program on the
/// computer can reach the provider outside the tunnel.
pub const MAX_WINDOW: Duration = Duration::from_secs(300);

/// Top-level domains that never name a public server: multicast DNS, this
/// computer, and the ones reserved for other uses.
const NOT_PUBLIC: [&str; 9] = [
    "alt",
    "arpa",
    "home",
    "internal",
    "invalid",
    "lan",
    "local",
    "localhost",
    "onion",
];

/// Why a sign-in page is refused. The texts never repeat the server's input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PageRefusal {
    #[error("the server asked for a sign-in that is not a web page")]
    Method,
    #[error("the server asked for a sign-in window inside the app, or through a proxy")]
    Mode,
    #[error("its address is too long")]
    Length,
    #[error("its address has characters a web address cannot hold")]
    Characters,
    #[error("its address is not https")]
    Scheme,
    #[error("its address names a user")]
    UserInfo,
    #[error("its address does not name a public host")]
    Host,
    #[error("its address uses a port other than 443")]
    Port,
}

/// A page the user may open: https on port 443 of a public host name.
#[derive(Clone, PartialEq, Eq)]
pub struct SignInPage {
    url: String,
    host: String,
}

/// The path often carries a one-time code, so only the host is shown.
impl fmt::Debug for SignInPage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignInPage")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl SignInPage {
    /// Reads the server's whole message, `WEB_AUTH:<flags>:<url>` or the older
    /// `OPEN_URL:<url>`.
    pub fn parse(message: &str) -> Result<Self, PageRefusal> {
        let url = if let Some(rest) = message.strip_prefix("WEB_AUTH:") {
            let (flags, url) = rest.split_once(':').ok_or(PageRefusal::Method)?;
            if !matches!(flags, "" | "external") {
                return Err(PageRefusal::Mode);
            }
            url
        } else {
            message
                .strip_prefix("OPEN_URL:")
                .ok_or(PageRefusal::Method)?
        };
        Self::from_url(url)
    }

    /// Reads a page's address. It is rebuilt from the checked parts, so what
    /// the browser opens has exactly the host shown and let through.
    pub fn from_url(url: &str) -> Result<Self, PageRefusal> {
        const SCHEME: &str = "https://";
        if url.len() > MAX_URL_BYTES {
            return Err(PageRefusal::Length);
        }
        // Browsers read `\` as `/`, and drop or encode the others.
        if !url
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"\\\"<>^`{|}".contains(&byte))
        {
            return Err(PageRefusal::Characters);
        }
        let rest = url
            .get(..SCHEME.len())
            .filter(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
            .map(|_| &url[SCHEME.len()..])
            .ok_or(PageRefusal::Scheme)?;
        let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        if authority.contains('@') {
            return Err(PageRefusal::UserInfo);
        }
        if authority.starts_with('[') {
            return Err(PageRefusal::Host);
        }
        let host = match authority.split_once(':') {
            Some((host, "443")) => host,
            Some(_) => return Err(PageRefusal::Port),
            None => authority,
        };
        let host = host.to_ascii_lowercase();
        // Equal only for a name already in its wire form.
        if !provider(&host).is_ok_and(|pattern| pattern.name() == host) {
            return Err(PageRefusal::Host);
        }
        let slash = if path.starts_with('/') { "" } else { "/" };
        let url = format!("{SCHEME}{host}{slash}{path}");
        if url.len() > MAX_URL_BYTES {
            return Err(PageRefusal::Length);
        }
        Ok(Self { url, host })
    }

    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn host(&self) -> &str {
        &self.host
    }
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ProviderError {
    #[error("Use at most {MAX_PROVIDERS} sign-in sites.")]
    Limit,
    #[error("Use a public site name such as example.com or *.example.com.")]
    Name,
}

fn provider(text: &str) -> Result<DomainPattern, ProviderError> {
    let pattern = DomainPattern::parse(text).map_err(|_| ProviderError::Name)?;
    let last = pattern.name().rsplit('.').next().unwrap_or_default();
    // A browser reads a name whose last label is a number as an address.
    if !last.starts_with(|first: char| first.is_ascii_alphabetic()) || NOT_PUBLIC.contains(&last) {
        return Err(ProviderError::Name);
    }
    Ok(pattern)
}

/// Whether a profile's site lets `name` through. Unlike a domain rule,
/// `example.com` is that host alone: a page's host the user approves is kept
/// this way, and approving it says nothing about the names under it.
pub fn covers(site: &DomainPattern, name: &str) -> bool {
    if site.subdomains_only() {
        site.matches(name)
    } else {
        site.name() == name
    }
}

/// A profile's provider names in their stored form: sorted, without duplicates.
pub fn providers(names: &[String]) -> Result<Vec<DomainPattern>, ProviderError> {
    if names.len() > MAX_PROVIDERS {
        return Err(ProviderError::Limit);
    }
    let mut patterns = names
        .iter()
        .map(|name| provider(name))
        .collect::<Result<Vec<_>, _>>()?;
    patterns.sort();
    patterns.dedup();
    Ok(patterns)
}

/// What the engine holds of the server's request for a web sign-in.
#[derive(Debug, PartialEq, Eq)]
pub enum SignInRequest {
    /// The server holds no attempt.
    None,
    /// It holds the attempt and has not named a page yet.
    Pending,
    Page {
        page: SignInPage,
        /// How long the server holds the attempt; it need not say.
        timeout: Option<Duration>,
    },
    Refused(PageRefusal),
}

#[derive(Debug, PartialEq, Eq, Error)]
#[error("The web sign-in record is malformed.")]
pub struct SignInError;

impl SignInRequest {
    pub fn read(raw: &SignInOffer) -> Result<Self, SignInError> {
        let length = raw.length as usize;
        if length > raw.text.len() || raw.text[length..].iter().any(|byte| *byte != 0) {
            return Err(SignInError);
        }
        match (raw.state, length) {
            (0, 0) => Ok(Self::None),
            (1, 0) => Ok(Self::Pending),
            (2, 1..) => {
                // Anything but ASCII is refused with the page, not the record.
                let text =
                    std::str::from_utf8(&raw.text[..length]).map_err(|_| PageRefusal::Characters);
                Ok(match text.and_then(SignInPage::parse) {
                    Ok(page) => Self::Page {
                        page,
                        timeout: (raw.timeout_seconds > 0)
                            .then(|| Duration::from_secs(raw.timeout_seconds.into())),
                    },
                    Err(refusal) => Self::Refused(refusal),
                })
            }
            (3, 0) => Ok(Self::Refused(PageRefusal::Length)),
            _ => Err(SignInError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_is_https_on_a_public_host_and_rebuilt_from_its_parts() {
        for (message, url, host) in [
            (
                "WEB_AUTH::https://login.example.com/start?code=a%20b#top",
                "https://login.example.com/start?code=a%20b#top",
                "login.example.com",
            ),
            (
                "WEB_AUTH:external:HTTPS://Login.Example.com:443",
                "https://login.example.com/",
                "login.example.com",
            ),
            (
                "OPEN_URL:https://sso.example.com?next=https://other.example/a:b@c",
                "https://sso.example.com/?next=https://other.example/a:b@c",
                "sso.example.com",
            ),
            (
                "OPEN_URL:https://xn--bcher-kva.example/",
                "https://xn--bcher-kva.example/",
                "xn--bcher-kva.example",
            ),
        ] {
            let page = SignInPage::parse(message).unwrap();
            assert_eq!((page.url(), page.host()), (url, host));
            assert!(!format!("{page:?}").contains("https"));
        }
    }

    #[test]
    fn hostile_pages_are_refused_with_a_fixed_reason() {
        use PageRefusal::*;
        let long = format!("OPEN_URL:https://example.com/{}", "a".repeat(MAX_URL_BYTES));
        for (message, refusal) in [
            ("CR_TEXT:R,E:code", Method),
            ("WEB_AUTH:", Method),
            ("", Method),
            ("WEB_AUTH:proxy:https://example.com/", Mode),
            ("WEB_AUTH:hidden:https://example.com/", Mode),
            ("WEB_AUTH:external,hidden:https://example.com/", Mode),
            ("WEB_AUTH:https://example.com/", Mode),
            (&long, Length),
            ("OPEN_URL:http://example.com/", Scheme),
            ("OPEN_URL:javascript:alert(1)", Scheme),
            ("OPEN_URL:https:/example.com/", Scheme),
            ("OPEN_URL: https://example.com/", Characters),
            ("OPEN_URL:https://example.com/\n", Characters),
            ("OPEN_URL:https://example.com\\@example.net/", Characters),
            ("OPEN_URL:https://example.com/\u{202e}", Characters),
            ("OPEN_URL:https://b\u{fc}cher.example/", Characters),
            ("OPEN_URL:https://user@example.com/", UserInfo),
            ("OPEN_URL:https://example.com:x@example.net/", UserInfo),
            ("OPEN_URL:https://192.0.2.1/", Host),
            ("OPEN_URL:https://3221225985/", Host),
            ("OPEN_URL:https://192.0.0x2.0x1/", Host),
            ("OPEN_URL:https://[2001:db8::1]/", Host),
            ("OPEN_URL:https://portal/", Host),
            ("OPEN_URL:https://portal.local/", Host),
            ("OPEN_URL:https://a.localhost/", Host),
            ("OPEN_URL:https://example.com./", Host),
            ("OPEN_URL:https://*.example.com/", Host),
            ("OPEN_URL:https://%65xample.com/", Host),
            ("OPEN_URL:https:///", Host),
            ("OPEN_URL:https://xn--a.example/", Host),
            ("OPEN_URL:https://example.com:8443/", Port),
            ("OPEN_URL:https://example.com:/", Port),
        ] {
            assert_eq!(SignInPage::parse(message), Err(refusal), "{message:?}");
        }
    }

    #[test]
    fn provider_names_are_bounded_public_and_normalized() {
        let names = |values: &[&str]| {
            providers(&values.iter().map(|v| v.to_string()).collect::<Vec<_>>())
                .map(|patterns| patterns.iter().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            names(&["*.Example.com", "B\u{fc}cher.example", "*.example.com"]).unwrap(),
            ["*.example.com", "xn--bcher-kva.example"]
        );
        assert_eq!(names(&[]).unwrap(), Vec::<String>::new());
        for refused in ["com", "local", "a.local", "192.0.2.1", "a b.example", ""] {
            assert_eq!(names(&[refused]), Err(ProviderError::Name), "{refused}");
        }
        assert_eq!(
            providers(&vec!["example.com".into(); MAX_PROVIDERS + 1]),
            Err(ProviderError::Limit)
        );
    }

    fn offer(state: u32, text: &[u8]) -> SignInOffer {
        let mut raw = SignInOffer {
            state,
            timeout_seconds: 60,
            length: text.len() as u32,
            ..Default::default()
        };
        raw.text[..text.len()].copy_from_slice(text);
        raw
    }

    #[test]
    fn engine_records_are_checked_before_their_page() {
        let read = |raw: SignInOffer| SignInRequest::read(&raw);
        assert_eq!(read(offer(0, b"")), Ok(SignInRequest::None));
        assert_eq!(read(offer(1, b"")), Ok(SignInRequest::Pending));
        assert!(matches!(
            read(offer(2, b"OPEN_URL:https://example.com/")),
            Ok(SignInRequest::Page { timeout: Some(t), .. }) if t == Duration::from_secs(60)
        ));
        assert_eq!(
            read(offer(2, b"OPEN_URL:\xff")),
            Ok(SignInRequest::Refused(PageRefusal::Characters))
        );
        assert_eq!(
            read(offer(3, b"")),
            Ok(SignInRequest::Refused(PageRefusal::Length))
        );
        let mut hidden = offer(1, b"");
        hidden.text[9] = 1;
        let mut unbounded = offer(2, b"x");
        unbounded.length = u32::MAX;
        for raw in [
            offer(0, b"x"),
            offer(1, b"x"),
            offer(2, b""),
            offer(4, b""),
            hidden,
            unbounded,
        ] {
            assert_eq!(read(raw), Err(SignInError));
        }
    }
}
