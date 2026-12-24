//! What a sign-in over HTTP needs: a client for one origin that follows no redirect, and a reader for login forms.
//! The steps of a sign-in are in the module of the kind of site, such as [`crate::odoo`].

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, COOKIE, HeaderValue, LOCATION, SET_COOKIE};
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

use crate::confine::{Internal, site_addresses};
use crate::error::{AgentError, Result};

const CONNECT: Duration = Duration::from_secs(10);
/// For one request with its answer. The whole sign-in has a limit of its own.
const REQUEST: Duration = Duration::from_secs(20);
const MAX_ANSWER: usize = 2 << 20;
const MAX_COOKIES: usize = 30;
const MAX_COOKIE: usize = 4096;

struct Cookie {
    name: String,
    value: Zeroizing<String>,
}

/// A session that was made here, for a browser.
pub struct Session<'a> {
    /// Name and value of the session cookie. Both are plain: letters, digits, `-` and `_`.
    pub cookie: (&'a str, &'a str),
    /// A page of the site without scripts.
    pub quiet: &'a Url,
    /// An address of the site that takes an empty JSON-RPC call, tells who is signed in as `result.uid`, and sets the cookie again.
    pub renew: &'a Url,
    /// Where the tab goes then.
    pub home: &'a Url,
}

/// What [`Session::question`] gives when the session works and no script can read its cookie.
pub const GOOD: &str = "ok";

impl Session<'_> {
    /// A function, to be run on the page `quiet` in the browser that got the cookie. It asks the site who is signed in. The answer is a fixed
    /// word.
    #[must_use]
    pub fn question(&self) -> String {
        format!(
            "async()=>{{if(location.href!=={})return 'elsewhere';\
             const r=await fetch({},{{method:'POST',headers:{{'Content-Type':'application/json'}},\
             body:'{{\"jsonrpc\":\"2.0\",\"method\":\"call\",\"params\":{{}}}}'}});const j=await r.json();\
             if(!(j.result&&j.result.uid))return 'signed out';\
             return document.cookie.split('; ').some(c=>c.startsWith({}))?'readable':'{GOOD}'}}",
            json!(self.quiet.as_str()),
            json!(self.renew.path()),
            json!(format!("{}=", self.cookie.0)),
        )
    }
}

/// A client that speaks to one origin only and keeps its cookies. Each request has a connection of its own and is sent once:
/// nothing here repeats one that may carry a password.
pub struct Site {
    http: reqwest::Client,
    origin: Url,
    jar: Vec<Cookie>,
    /// The site accepted a secret, so there may be a session to end.
    pub entered: bool,
}

/// An answer of the site. Redirects are answers too.
pub struct Answer {
    pub status: u16,
    /// Media type, in lower case and without parameters.
    pub kind: String,
    /// Where a redirect leads. `None` also when that is not an address.
    pub location: Option<Url>,
    pub body: Zeroizing<Vec<u8>>,
}

/// The certificates of a file that a rule names.
///
/// # Errors
/// A text for the operator.
pub fn read_ca(pem: &[u8]) -> std::result::Result<Vec<reqwest::Certificate>, String> {
    reqwest::Certificate::from_pem_bundle(pem)
        .ok()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| "ca_file of a rule holds no certificate in PEM format".into())
}

impl Site {
    /// Looks up the host of `origin` once and connects to nothing else later. With `ca`, only these certificates vouch for the site;
    /// without, those the system trusts.
    ///
    /// # Errors
    /// See [`site_addresses`].
    pub async fn new(
        origin: &Url,
        internal: Vec<Internal>,
        ca: Option<Vec<reqwest::Certificate>>,
    ) -> Result<Self> {
        let origin = origin.join("/").map_err(|_| AgentError::BadArguments)?;
        let to: Vec<SocketAddr> = site_addresses(&origin, internal)
            .await?
            .into_iter()
            .map(|a| SocketAddr::new(a, 0)) // the port of the address is used
            .collect();
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .http1_only()
            .no_proxy()
            .referer(false)
            .connect_timeout(CONNECT)
            .timeout(REQUEST)
            .resolve_to_addrs(origin.host_str().unwrap_or(""), &to)
            .user_agent(concat!("vaultwarden-mcp/", env!("CARGO_PKG_VERSION")));
        if let Some(ca) = ca {
            b = b.tls_certs_only(ca);
        }
        Ok(Site {
            http: b.build().map_err(|_| AgentError::NavigationFailed)?,
            origin,
            jar: Vec::new(),
            entered: false,
        })
    }

    /// The address of a path on this site.
    ///
    /// # Errors
    /// [`AgentError::BadArguments`] when that is not on this site.
    pub fn at(&self, path: &str) -> Result<Url> {
        self.origin
            .join(path)
            .ok()
            .filter(|u| self.owns(u))
            .ok_or(AgentError::BadArguments)
    }

    /// Whether an address is on this site.
    #[must_use]
    pub fn owns(&self, u: &Url) -> bool {
        u.origin() == self.origin.origin()
    }

    /// The value of a cookie.
    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<&str> {
        let c = self.jar.iter().find(|c| c.name == name)?;
        Some(&c.value)
    }

    /// # Errors
    /// See [`Site::send`].
    pub async fn get(&mut self, path: &str) -> Result<Answer> {
        self.send(Method::GET, path, None).await
    }

    /// Sends a form.
    ///
    /// # Errors
    /// See [`Site::send`].
    pub async fn post_form(&mut self, path: &str, fields: &[(&str, &[u8])]) -> Result<Answer> {
        let mut body = Zeroizing::new(Vec::with_capacity(4096));
        for (k, v) in fields {
            if !body.is_empty() {
                body.push(b'&');
            }
            body.extend_from_slice(k.as_bytes());
            body.push(b'=');
            // piece by piece, straight into the wiped buffer
            for piece in url::form_urlencoded::byte_serialize(v) {
                body.extend_from_slice(piece.as_bytes());
            }
        }
        let form = "application/x-www-form-urlencoded";
        self.send(Method::POST, path, Some((form, body))).await
    }

    /// Sends JSON.
    ///
    /// # Errors
    /// See [`Site::send`].
    pub async fn post_json(&mut self, path: &str, body: &serde_json::Value) -> Result<Answer> {
        let body = Zeroizing::new(body.to_string().into_bytes());
        self.send(Method::POST, path, Some(("application/json", body)))
            .await
    }

    /// Sends one request, once, and reads the answer up to a limit.
    ///
    /// # Errors
    /// [`AgentError::CertificateRefused`], [`AgentError::Timeout`], [`AgentError::NavigationFailed`].
    async fn send(
        &mut self,
        method: Method,
        path: &str,
        body: Option<(&'static str, Zeroizing<Vec<u8>>)>,
    ) -> Result<Answer> {
        let url = self.at(path)?;
        let mut r = self.http.request(method, url.clone());
        if !self.jar.is_empty() {
            let mut line = Zeroizing::new(Vec::new());
            for c in &self.jar {
                if !line.is_empty() {
                    line.extend_from_slice(b"; ");
                }
                line.extend_from_slice(c.name.as_bytes());
                line.push(b'=');
                line.extend_from_slice(c.value.as_bytes());
            }
            let mut v = HeaderValue::from_bytes(&line).map_err(|_| AgentError::NavigationFailed)?;
            v.set_sensitive(true);
            r = r.header(COOKIE, v);
        }
        if let Some((kind, body)) = body {
            r = r
                .header(CONTENT_TYPE, kind)
                .body(Bytes::from_owner(Wiped(body)));
        }
        let mut a = r.send().await.map_err(|e| failure(&e))?;
        for c in a.headers().get_all(SET_COOKIE) {
            self.keep(c.as_bytes());
        }
        let text = |h| a.headers().get(h).and_then(|v| v.to_str().ok());
        let kind = text(CONTENT_TYPE).unwrap_or("");
        let kind = kind.split(';').next().unwrap_or("").trim().to_lowercase();
        let location = text(LOCATION).and_then(|l| url.join(l).ok());
        let status = a.status().as_u16();
        let mut out = Zeroizing::new(Vec::new());
        while let Some(part) = a.chunk().await.map_err(|e| failure(&e))? {
            if out.len() + part.len() > MAX_ANSWER {
                return Err(AgentError::NavigationFailed);
            }
            out.extend_from_slice(&part);
        }
        Ok(Answer {
            status,
            kind,
            location,
            body: out,
        })
    }

    /// Takes one `Set-Cookie` header. A cookie counts for this host only, also when the site offers it to a wider domain, and one for
    /// a foreign domain or a part of the site is left out.
    fn keep(&mut self, header: &[u8]) {
        let Ok(text) = std::str::from_utf8(header) else {
            return;
        };
        let mut parts = text.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
            return;
        };
        let (name, value) = (name.trim(), value.trim());
        let host = self.origin.host_str().unwrap_or("");
        let mut gone = value.is_empty();
        for p in parts {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "domain" if !v.is_empty() => {
                    let d = v.trim_start_matches('.').to_lowercase();
                    if host != d && !host.ends_with(&format!(".{d}")) {
                        return;
                    }
                }
                "path" if v != "/" => return,
                "max-age" => gone |= v.parse::<i64>().is_ok_and(|n| n <= 0),
                _ => {}
            }
        }
        let fine = |s: &str| s.bytes().all(|b| b.is_ascii_graphic() && b != b';');
        if name.is_empty() || !fine(name) || !fine(value) || text.len() > MAX_COOKIE {
            return;
        }
        self.jar.retain(|c| c.name != name);
        if !gone && self.jar.len() < MAX_COOKIES {
            self.jar.push(Cookie {
                name: name.into(),
                value: Zeroizing::new(value.into()),
            });
        }
    }
}

/// Owner of a body that is wiped when the last handle to it goes away.
struct Wiped(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Wiped {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn failure(e: &reqwest::Error) -> AgentError {
    if refused_certificate(e) {
        AgentError::CertificateRefused
    } else if e.is_timeout() {
        AgentError::Timeout
    } else {
        AgentError::NavigationFailed
    }
}

fn refused_certificate(e: &(dyn std::error::Error + 'static)) -> bool {
    if let Some(e) = e.downcast_ref::<rustls::Error>() {
        return matches!(e, rustls::Error::InvalidCertificate(_));
    }
    // an I/O error does not name the error inside it as its source
    if let Some(inner) = e
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
    {
        return refused_certificate(inner);
    }
    e.source().is_some_and(refused_certificate)
}

/// A form of a page: its attributes, and those of its inputs.
#[derive(Default)]
pub struct Form {
    pub attrs: Attrs,
    pub inputs: Vec<Attrs>,
}

/// Attributes with their names in lower case.
#[derive(Default)]
pub struct Attrs(Vec<(String, String)>);

impl Attrs {
    #[must_use]
    pub fn get(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v)
    }
}

impl Form {
    /// The attributes of the one input with this name.
    #[must_use]
    pub fn input(&self, name: &str) -> Option<&Attrs> {
        let mut found = self.inputs.iter().filter(|i| i.get("name") == name);
        found.next().filter(|_| found.next().is_none())
    }
}

/// Reads the forms of a page. This knows just enough HTML for a login page that a server wrote: tags, quoted attributes, comments, and
/// scripts, whose text is not markup. What it does not understand makes a form look incomplete, and then it is not used.
#[must_use]
pub fn forms(page: &str) -> Vec<Form> {
    let mut out: Vec<Form> = Vec::new();
    let mut open = false;
    let mut rest = page;
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        if let Some(r) = rest.strip_prefix("!--") {
            rest = r.find("-->").map_or("", |i| &r[i + 3..]);
            continue;
        }
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '/'))
            .unwrap_or(rest.len());
        let name = rest[..end].to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let (attrs, after) = attributes(&rest[end..]);
        rest = after;
        match name.as_str() {
            "form" => {
                open = true;
                out.push(Form {
                    attrs,
                    inputs: Vec::new(),
                });
            }
            "/form" => open = false,
            "input" if open => {
                if let Some(f) = out.last_mut() {
                    f.inputs.push(attrs);
                }
            }
            "script" | "style" | "textarea" | "title" | "template" => {
                rest = end_of(rest, &name);
            }
            _ => {}
        }
    }
    out
}

/// What starts with the end tag of an element. Looks at each byte once: a page of many such elements must not take long.
fn end_of<'a>(text: &'a str, name: &str) -> &'a str {
    let mut ends = text.match_indices("</").map(|(i, _)| &text[i..]);
    let ours = |r: &&str| {
        let word = r.as_bytes().get(2..2 + name.len());
        word.is_some_and(|w| w.eq_ignore_ascii_case(name.as_bytes()))
    };
    ends.find(ours).unwrap_or("")
}

/// The attributes up to the end of a tag, and what follows it.
fn attributes(mut s: &str) -> (Attrs, &str) {
    let mut out = Vec::new();
    loop {
        s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if s.is_empty() {
            return (Attrs(out), "");
        }
        if let Some(after) = s.strip_prefix('>') {
            return (Attrs(out), after);
        }
        let end = s
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '>' | '/'))
            .unwrap_or(s.len())
            .max(s.chars().next().map_or(1, char::len_utf8));
        let name = s[..end].to_ascii_lowercase();
        s = s[end..].trim_start();
        let mut value = "";
        if let Some(v) = s.strip_prefix('=') {
            let v = v.trim_start();
            let quote = v.chars().next().filter(|c| matches!(c, '"' | '\''));
            (value, s) = match quote {
                Some(q) => v[1..].split_once(q).unwrap_or(("", "")),
                None => v.split_at(
                    v.find(|c: char| c.is_ascii_whitespace() || c == '>')
                        .unwrap_or(v.len()),
                ),
            };
        }
        out.push((name, value.into()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn site(origin: &str) -> Site {
        Site::new(&Url::parse(origin).unwrap(), Vec::new(), None)
            .await
            .unwrap()
    }

    #[test]
    fn reads_forms_and_not_what_looks_like_one() {
        let page = r#"<!-- <form id=no><input name=a> --><script>"<form id=no>"</script><input name="outside">
            <FORM Class='x  y' action="/go?a>b" novalidate><INPUT name=token value="t&quot;1"/><input name = 'p' type=password required>
            <template><input name=p></template></form><input name="after"><form id=two><input name=q><input name=q></form><form "#;
        let f = forms(page);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].attrs.get("action"), "/go?a>b");
        assert_eq!(f[0].attrs.get("class"), "x  y");
        assert_eq!(f[0].inputs.len(), 2);
        assert_eq!(f[0].input("token").unwrap().get("value"), "t&quot;1");
        assert_eq!(f[0].input("p").unwrap().get("type"), "password");
        assert!(f[1].input("q").is_none(), "two of a kind are not one");
        for odd in [
            "<",
            "<form",
            "<form a",
            "<form a=",
            "<form a=\"",
            "<form é=é",
            "<!--",
            "<script>",
            "< form>",
        ] {
            let _ = forms(odd); // ends
        }
    }

    #[test]
    fn a_long_page_takes_no_longer_than_its_length() {
        let begin = std::time::Instant::now();
        for part in ["<title></TITLE>", "<script></x>", "</script><style>"] {
            let mut page = part.repeat(MAX_ANSWER / part.len());
            page += "</title></script></style><form><input name=a></form>";
            assert_eq!(forms(&page).len(), 1, "{part}");
        }
        // milliseconds; copying the rest each time takes minutes
        assert!(begin.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn keeps_only_cookies_of_the_site() {
        let mut s = site("http://127.0.0.1:1").await;
        for c in [
            "a=1; Path=/; HttpOnly",
            "b=2; Domain=evil.test",
            "c=3; Path=/part",
            "d=4; Domain=127.0.0.1",
            "e=5",
            "e=; Max-Age=0; Path=/",
            "f=6; Max-Age=0",
            "g=x y",
            "none",
            "=7",
        ] {
            s.keep(c.as_bytes());
        }
        let names: Vec<_> = s.jar.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["a", "d"]);
        s.keep(b"a=9; Path=/");
        assert_eq!(s.cookie("a"), Some("9"));
        assert_eq!(s.cookie("b"), None);
    }

    #[tokio::test]
    async fn stays_on_its_site() {
        let s = site("http://127.0.0.1:1").await;
        assert!(s.at("/x").is_ok());
        for p in [
            "//evil.test/x",
            "http://127.0.0.1:2/",
            "https://127.0.0.1:1/",
            "\\\\evil.test",
        ] {
            assert!(s.at(p).is_err(), "{p}");
        }
    }

    #[tokio::test]
    async fn private_addresses_need_a_rule() {
        let new = |internal: Vec<Internal>| async move {
            Site::new(&Url::parse("https://10.1.2.3").unwrap(), internal, None).await
        };
        assert_eq!(
            new(Vec::new()).await.err(),
            Some(AgentError::AddressRefused)
        );
        let other = Internal::parse("10.1.2.4=10.1.2.3").unwrap();
        assert_eq!(
            new(vec![other]).await.err(),
            Some(AgentError::AddressRefused)
        );
        let this = Internal::parse("10.1.2.3=10.1.2.3").unwrap();
        assert!(new(vec![this]).await.is_ok());
    }
}
