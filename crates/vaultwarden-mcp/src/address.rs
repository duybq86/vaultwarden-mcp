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

/// The id of a vault item in its one form, in lower case. `None` for anything that is not a UUID with its hyphens and nothing around it, so
/// there is no room for words. Rules, counts and answers all use this form.
#[must_use]
pub fn item_id(s: &str) -> Option<String> {
    let fine = s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    fine.then(|| s.to_ascii_lowercase())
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
