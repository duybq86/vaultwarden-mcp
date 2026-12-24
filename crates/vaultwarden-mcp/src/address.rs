//! Origins: scheme, host and port.

use url::Url;

/// `scheme://host[:port]` of an http(s) address without user info; `None` for anything else.
#[must_use]
pub fn origin_of(u: &Url) -> Option<String> {
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some()
    {
        return None;
    }
    u.host()?;
    Some(u.origin().ascii_serialization())
}

/// Whether this is an id of a vault item. Its form leaves no room for words.
pub fn is_item_id(s: &str) -> bool {
    s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Parses text that must be an origin and nothing more.
#[must_use]
pub fn parse_origin(s: &str) -> Option<String> {
    let u = Url::parse(s).ok()?;
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
        return None;
    }
    origin_of(&u)
}
