//! Which pages an item may be used on. Stricter than Bitwarden clients: a URI allows its own origin (scheme, host and
//! port), never the whole base domain; plain http is for loopback only. Rules that cannot be checked safely (regular expressions) allow nothing.

use url::{Host, Url};
use vwclient::{ItemUri, UriMatch};

pub use crate::address::{origin_of, parse_origin};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Origin,
    Prefix,
    Exact,
}

/// One allowed address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    url: Url,
    kind: Kind,
}

/// The addresses an item may be used on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Binding(Vec<Rule>);

/// True for `localhost`, `*.localhost` and loopback addresses.
#[must_use]
pub fn is_loopback(u: &Url) -> bool {
    match u.host() {
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.');
            d == "localhost" || d.ends_with(".localhost")
        }
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        None => false,
    }
}

/// Whether the host of an address is the relying party id or a subdomain of it. This leaves out related origins, where a site
/// lets other domains use its passkeys. Whether the id is a public suffix such as `co.uk` is for the browser to check.
fn in_rp(u: &Url, rp_id: &str) -> bool {
    let rp = rp_id.to_lowercase();
    match u.host() {
        Some(Host::Domain(h)) => {
            !rp.is_empty() && (h == rp || (rp.contains('.') && h.ends_with(&format!(".{rp}"))))
        }
        _ => false, // WebAuthn knows no numeric addresses
    }
}

fn parse_uri(raw: &str) -> Option<Url> {
    let raw = raw.trim();
    // Bitwarden lets people store a bare host; it means https here.
    if raw.contains("://") {
        Url::parse(raw).ok()
    } else {
        Url::parse(&format!("https://{raw}")).ok()
    }
}

impl Binding {
    /// Builds the binding from the URIs of the item. `narrow` keeps only the listed origins when it is not empty.
    #[must_use]
    pub fn new(uris: &[ItemUri], narrow: &[String]) -> Self {
        let narrow: Vec<String> = narrow.iter().filter_map(|o| parse_origin(o)).collect();
        let rules = uris
            .iter()
            .filter_map(|u| {
                let kind = match u.match_type {
                    UriMatch::Default | UriMatch::Domain | UriMatch::Host => Kind::Origin,
                    UriMatch::StartsWith => Kind::Prefix,
                    UriMatch::Exact => Kind::Exact,
                    UriMatch::Regex | UriMatch::Never | UriMatch::Unknown => return None,
                };
                let url = parse_uri(&u.uri)?;
                let origin = origin_of(&url)?;
                if url.scheme() == "http" && !is_loopback(&url) {
                    return None;
                }
                if !narrow.is_empty() && !narrow.contains(&origin) {
                    return None;
                }
                Some(Rule { url, kind })
            })
            .collect();
        Binding(rules)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the item may be used on this page.
    #[must_use]
    pub fn allows(&self, page: &Url) -> bool {
        let Some(o) = origin_of(page) else {
            return false;
        };
        self.0.iter().any(|r| {
            origin_of(&r.url).as_deref() == Some(o.as_str())
                && match r.kind {
                    Kind::Origin => true,
                    Kind::Prefix => page.as_str().starts_with(r.url.as_str()),
                    Kind::Exact => page == &r.url,
                }
        })
    }

    /// Whether the page is on one of the origins, whatever its path. Enough to wait on, never enough to fill in.
    #[must_use]
    pub fn at_home(&self, page: &Url) -> bool {
        origin_of(page).is_some_and(|o| self.origins().contains(&o))
    }

    /// The rules for the script that checks them again inside the page.
    #[must_use]
    pub fn for_page(&self) -> serde_json::Value {
        self.0
            .iter()
            .filter_map(|r| {
                Some(serde_json::json!({
                    "origin": origin_of(&r.url)?,
                    "url": r.url.as_str(),
                    "kind": match r.kind {
                        Kind::Origin => "origin",
                        Kind::Prefix => "prefix",
                        Kind::Exact => "exact",
                    },
                }))
            })
            .collect()
    }

    /// The distinct origins.
    #[must_use]
    pub fn origins(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.0 {
            if let Some(o) = origin_of(&r.url)
                && !out.contains(&o)
            {
                out.push(o);
            }
        }
        out
    }

    /// Where a sign-in in a browser starts for an agent that named `page`: there, when that is more than the bare site and the item may be
    /// used there, else at the first address of the item on that site. `None` when the page is on none of the origins.
    #[must_use]
    pub fn start(&self, page: &Url) -> Option<Url> {
        let site = origin_of(page)?;
        let own = self.0.iter().map(|r| &r.url);
        let first = own
            .into_iter()
            .find(|u| origin_of(u).as_ref() == Some(&site))?;
        let bare = page.path() == "/" && page.query().is_none();
        let start = if !bare && self.allows(page) {
            page
        } else {
            first
        };
        Some(start.clone())
    }

    /// Whether a passkey of this relying party belongs to one of the addresses.
    #[must_use]
    pub fn matches_rp(&self, rp_id: &str) -> bool {
        self.0.iter().any(|r| in_rp(&r.url, rp_id))
    }

    /// Whether a page may ask for a passkey of this relying party: the address is allowed, and its own host belongs to the
    /// relying party.
    #[must_use]
    pub fn allows_passkey(&self, page: &Url, rp_id: &str) -> bool {
        self.allows(page) && in_rp(page, rp_id)
    }

    /// Whether a cookie of this domain belongs to one of the allowed hosts.
    #[must_use]
    pub fn owns_cookie(&self, domain: &str) -> bool {
        let host_only = !domain.starts_with('.');
        let d = domain.trim_start_matches('.').to_lowercase();
        !d.is_empty()
            && self.0.iter().any(|r| {
                let h = r.url.host_str().unwrap_or("").to_lowercase();
                h == d || (!host_only && h.ends_with(&format!(".{d}")))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(u: &str, m: UriMatch) -> ItemUri {
        ItemUri {
            uri: u.into(),
            match_type: m,
        }
    }
    fn bind(u: &str, m: UriMatch) -> Binding {
        Binding::new(&[uri(u, m)], &[])
    }
    fn ok(b: &Binding, p: &str) -> bool {
        b.allows(&Url::parse(p).unwrap())
    }

    #[test]
    fn origin_is_exact() {
        let b = bind("https://login.example.com/start", UriMatch::Default);
        assert!(ok(&b, "https://login.example.com/other?x=1"));
        assert!(ok(&b, "https://LOGIN.example.com:443/"));
        for bad in [
            "http://login.example.com/",
            "https://login.example.com:8443/",
            "https://example.com/",
            "https://evil.example.com/",
            "https://login.example.com.evil.test/",
            "https://login.example.com@evil.test/",
            "https://user@login.example.com/",
            "https://login.examp1e.com/",
            "https://login.example.com./",
            "data:text/html,x",
            "about:blank",
        ] {
            assert!(!ok(&b, bad), "{bad}");
        }
    }

    #[test]
    fn homograph_is_another_origin() {
        let b = bind("https://apple.com", UriMatch::Domain);
        assert!(!ok(&b, "https://аpple.com/")); // Cyrillic first letter
    }

    #[test]
    fn match_rules() {
        let b = bind("https://a.test/app/", UriMatch::StartsWith);
        assert!(ok(&b, "https://a.test/app/login") && !ok(&b, "https://a.test/other"));
        let b = bind("https://a.test/login", UriMatch::Exact);
        assert!(ok(&b, "https://a.test/login") && !ok(&b, "https://a.test/login2"));
        for m in [UriMatch::Regex, UriMatch::Never, UriMatch::Unknown] {
            assert!(bind("https://a.test", m).is_empty());
        }
    }

    #[test]
    fn a_sign_in_starts_where_the_agent_is_or_at_the_item() {
        let all = [
            uri("https://a.test/login", UriMatch::Default),
            uri("https://b.test/in", UriMatch::Exact),
        ];
        let b = Binding::new(&all, &[]);
        for (page, start) in [
            ("https://a.test", Some("https://a.test/login")),
            ("https://a.test/", Some("https://a.test/login")),
            ("https://a.test/shop?x", Some("https://a.test/shop?x")),
            ("https://b.test/shop", Some("https://b.test/in")),
            ("https://a.test.evil.test/login", None),
            ("http://a.test/login", None),
        ] {
            let s = b.start(&page.parse().unwrap());
            assert_eq!(s.as_ref().map(Url::as_str), start, "{page}");
        }
    }

    #[test]
    fn http_only_on_loopback() {
        assert!(bind("http://a.test", UriMatch::Default).is_empty());
        assert!(!bind("http://127.0.0.1:81", UriMatch::Default).is_empty());
        assert_eq!(
            bind("a.test", UriMatch::Default).origins(),
            ["https://a.test"]
        );
        assert!(bind("androidapp://com.a", UriMatch::Default).is_empty());
        assert!(bind("javascript:alert(1)", UriMatch::Default).is_empty());
    }

    #[test]
    fn policy_only_narrows() {
        let uris = [
            uri("https://a.test", UriMatch::Default),
            uri("https://b.test", UriMatch::Default),
        ];
        let b = Binding::new(&uris, &["https://b.test".into(), "https://c.test".into()]);
        assert_eq!(b.origins(), ["https://b.test"]);
    }

    #[test]
    fn relying_parties() {
        let b = bind("https://login.a.test", UriMatch::Default);
        for ok in ["login.a.test", "a.test", "A.test"] {
            assert!(b.matches_rp(ok), "{ok}");
        }
        for bad in [
            "",
            "test",
            ".a.test",
            "b.test",
            "x.login.a.test",
            "in.a.test",
            "https://a.test",
        ] {
            assert!(!b.matches_rp(bad), "{bad}");
        }
        assert!(bind("http://localhost:81", UriMatch::Default).matches_rp("localhost"));
        assert!(!bind("http://127.0.0.1:81", UriMatch::Default).matches_rp("127.0.0.1"));
        // the page itself counts, not another address of the item
        let two = Binding::new(
            &[
                uri("https://a.test/login", UriMatch::Exact),
                uri("https://b.test", UriMatch::Default),
            ],
            &[],
        );
        let may = |p: &str| two.allows_passkey(&Url::parse(p).unwrap(), "a.test");
        assert!(may("https://a.test/login"));
        assert!(!may("https://a.test/other") && !may("https://b.test/"));
    }

    #[test]
    fn cookies() {
        let b = bind("https://login.a.test", UriMatch::Default);
        assert!(b.owns_cookie("login.a.test") && b.owns_cookie(".a.test"));
        assert!(!b.owns_cookie("a.test") && !b.owns_cookie(".b.test"));
        assert!(!b.owns_cookie("x.login.a.test") && !b.owns_cookie(".n.a.test"));
        assert!(!b.owns_cookie("") && !b.owns_cookie("."));
    }
}
