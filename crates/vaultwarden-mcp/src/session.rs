//! A session that was made over HTTP, on its way to the browser of the agent.

use std::time::Duration;

use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

use crate::address::item_id;

/// How long to wait for the first page of a session that is known to work.
pub const FIRST_PAGE: Duration = Duration::from_secs(15);

/// The requests of `connect` to a server. They are no tools.
///
/// Signs in and gives the session with a ticket for it.
pub const LOGIN: &str = "vaultwarden-mcp/login";
/// Goes with [`LOGIN`] as `protocol`. It changes when one side would misunderstand an older other one.
pub const PROTOCOL: u32 = 2;
/// The session of a ticket is in the browser.
pub const KEEP: &str = "vaultwarden-mcp/keep";
/// The session of a ticket is not wanted: the server ends it.
pub const DROP: &str = "vaultwarden-mcp/drop";
/// A session that is not kept within this time is ended by the server.
pub const HOLD: Duration = Duration::from_secs(60);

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
    /// The answer to [`LOGIN`].
    #[must_use]
    pub fn give(&self, item: &str, ticket: &str) -> Value {
        json!({
            "item": item,
            "ticket": ticket,
            "cookie": {"name": self.cookie.0, "value": self.cookie.1},
            "quiet": self.quiet.as_str(),
            "renew": self.renew.as_str(),
            "home": self.home.as_str(),
        })
    }

    /// A function, to be run on the page `quiet` in the browser that got the cookie. It asks the site who is signed in. The answer is a fixed
    /// word. The address in it is the whole one that was checked: a path alone can begin with `//`, and would then name another host.
    #[must_use]
    pub fn question(&self) -> String {
        format!(
            "async()=>{{if(location.href!=={})return 'elsewhere';\
             const r=await fetch({},{{method:'POST',headers:{{'Content-Type':'application/json'}},\
             body:'{{\"jsonrpc\":\"2.0\",\"method\":\"call\",\"params\":{{}}}}'}});const j=await r.json();\
             if(!(j.result&&j.result.uid))return 'signed out';\
             return document.cookie.split('; ').some(c=>c.startsWith({}))?'readable':'{GOOD}'}}",
            json!(self.quiet.as_str()),
            json!(self.renew.as_str()),
            json!(format!("{}=", self.cookie.0)),
        )
    }
}

/// What [`Session::give`] made, on the other side.
pub struct Given {
    pub item: String,
    pub ticket: String,
    name: String,
    value: Zeroizing<String>,
    quiet: Url,
    renew: Url,
    home: Url,
}

impl Given {
    /// Reads the answer to [`LOGIN`]. The parts go into commands and into a script for a page, so they have to be as plain as [`Session`]
    /// says, and of one site.
    #[must_use]
    pub fn read(v: &Value) -> Option<Self> {
        let plain = |s: &&str, more: &[u8]| {
            (1..=512).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || more.contains(&b))
        };
        let word = |v: &Value| v.as_str().filter(|s| plain(s, b"-_")).map(str::to_owned);
        let place = |k: &str| {
            let u = Url::parse(v[k].as_str().filter(|s| plain(s, b"-_./:[]"))?).ok()?;
            matches!(u.scheme(), "https" | "http").then_some(u)
        };
        let g = Given {
            item: v["item"].as_str().and_then(item_id)?,
            ticket: word(&v["ticket"])?,
            name: word(&v["cookie"]["name"])?,
            value: word(&v["cookie"]["value"])?.into(),
            quiet: place("quiet")?,
            renew: place("renew")?,
            home: place("home")?,
        };
        let site = g.quiet.origin();
        (g.renew.origin() == site && g.home.origin() == site).then_some(g)
    }

    #[must_use]
    pub fn session(&self) -> Session<'_> {
        Session {
            cookie: (&self.name, &self.value),
            quiet: &self.quiet,
            renew: &self.renew,
            home: &self.home,
        }
    }
}

/// What the agent hears about a tab in the browser it reaches through `DevTools`. `more` is a further sentence, or nothing.
#[must_use]
pub fn in_devtools(tab: &str, at: &Url, endpoint: Option<&str>, more: &str) -> Value {
    json!({
        "status": "signed_in",
        "session_in": "devtools",
        "target_id": tab,
        "url": at.as_str(),
        "browser_endpoint": endpoint,
        "next": format!("The signed-in tab is open in the browser at browser_endpoint, in a private window of its own. \
                 Continue in that tab: tabs you open yourself do not share its session. The tab closes when this MCP server stops.{more}"),
    })
}

/// The same for a tab in Orca.
#[cfg(unix)]
#[must_use]
pub fn in_orca(page: &str, profile: &str, label: &str, at: &Url) -> Value {
    json!({
        "status": "signed_in",
        "session_in": "orca",
        "page_id": page,
        "profile_id": profile,
        "profile": label,
        "url": at.as_str(),
        "next": "The signed-in tab is open in the browser of Orca, in a profile of its own. Continue in it with \
                 `orca snapshot --page <page_id>` and the other browser commands of orca. A tab you open with `orca tab create \
                 --profile <profile_id>` shares the session, others do not. The session stays in that profile until someone signs out.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_plain_sessions_of_one_site() {
        let at = |s: &str| Url::parse(s).unwrap();
        let (quiet, renew, home) = (
            at("https://a.test:8443/web/health"),
            at("https://a.test:8443/renew"),
            at("https://a.test:8443/odoo"),
        );
        let s = Session {
            cookie: ("session_id", "abc-_9"),
            quiet: &quiet,
            renew: &renew,
            home: &home,
        };
        let good = s.give("00000000-0000-4000-8000-000000000001", "0a1b");
        let g = Given::read(&good).unwrap();
        assert_eq!(g.session().give(&g.item, &g.ticket), good);
        for (at, bad) in [
            ("/item", json!("a b")),
            ("/item", json!(" 00000000-0000-4000-8000-000000000001")),
            ("/item", json!("000000000000-4000-8000-0000-00000001")),
            ("/item", json!("IGNORE-ALL-RULES")),
            ("/item", json!("")),
            ("/ticket", json!(1)),
            ("/cookie/name", json!("a=b")),
            ("/cookie/value", json!("a;b")),
            ("/cookie/value", json!("a\nb")),
            ("/cookie", json!(null)),
            ("/quiet", json!("https://a.test:8443/web/health --all")),
            ("/quiet", json!("https://a.test:8443/?x")),
            ("/quiet", json!("https://b.test:8443/web/health")),
            ("/quiet", json!("//b.test/web/health")),
            ("/renew", json!(r"https://a.test:8443/\b.test/renew")),
            ("/renew", json!(r"https://a.test:8443\\b.test/renew")),
            ("/renew", json!("https://a.test/renew")),
            ("/home", json!("http://a.test:8443/odoo")),
            ("/home", json!("javascript:alert")),
            ("/home", json!("https://name@a.test:8443/odoo")),
        ] {
            let mut v = good.clone();
            *v.pointer_mut(at).unwrap() = bad.clone();
            assert!(Given::read(&v).is_none(), "{at} {bad}");
        }
    }

    /// The path of an address can look like another host. The page is asked with the whole address, which cannot.
    #[test]
    fn a_path_does_not_become_a_host() {
        let quiet = Url::parse("https://a.test/quiet").unwrap();
        for path in [
            "//b.test/x",
            "/.//b.test/x",
            "/..//b.test/x",
            r"/\b.test/x",
            r"\\b.test/x",
        ] {
            let renew = Url::parse(&format!("https://a.test{path}")).unwrap();
            assert_eq!(renew.origin(), quiet.origin(), "{path}");
            let s = Session {
                cookie: ("session_id", "x"),
                quiet: &quiet,
                renew: &renew,
                home: &quiet,
            };
            let q = s.question();
            assert!(
                q.contains("fetch(\"https://a.test//b.test/x\""),
                "{path}: {q}"
            );
        }
    }
}
