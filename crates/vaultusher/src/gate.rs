//! The network gate of the private browser. The browser holds back the requests that DevTools shows (redirects, frames, popups and
//! workers included) until it is judged here. From the moment the first secret is written into a page, requests may only go to the
//! origins of the item, and no address may contain a secret.
//!
//! Some ways to the network do not pass the gate. The private browser is started with those turned off that can be, but WebRTC
//! over TCP and WebTransport stay open. So the gate lowers the risk; it is not a network boundary (docs/design.md, section 6).

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use url::Url;

use crate::cdp::Cdp;
use crate::confine::Filter;
use crate::error::Result;
use crate::guard::Guard;
use crate::origin::{Binding, origin_of};
use crate::passkey::Authenticator;

pub struct Gate<'a> {
    origins: Vec<String>,
    guard: &'a Guard,
    /// For a sign-in with a passkey.
    key: Option<&'a Authenticator<'a>>,
    /// The network filter around the browser, if there is one.
    filter: Option<&'a Filter>,
    /// The top frame of the tab of the sign-in.
    top: &'a str,
    armed: AtomicBool,
    tripped: AtomicBool,
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    /// Dropped quietly: a script, picture or beacon of a third party.
    Drop,
    /// Dropped, and the sign-in fails.
    Trip,
}

impl<'a> Gate<'a> {
    #[must_use]
    pub fn new(
        binding: &Binding,
        guard: &'a Guard,
        key: Option<&'a Authenticator<'a>>,
        filter: Option<&'a Filter>,
        top: &'a str,
    ) -> Self {
        Gate {
            origins: binding.origins(),
            guard,
            key,
            filter,
            top,
            armed: AtomicBool::new(false),
            tripped: AtomicBool::new(false),
        }
    }

    /// Call before a secret is written into a page. After it only the item's origins can be reached.
    pub async fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
        if let Some(f) = self.filter {
            f.narrow().await;
        }
    }

    /// Whether a page tried to leave with, or right after, a secret.
    #[must_use]
    pub fn tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    fn judge(&self, url: &str, document: bool) -> Verdict {
        if !self.armed.load(Ordering::SeqCst) {
            return Verdict::Pass;
        }
        if self.guard.leaks(url) {
            return Verdict::Trip;
        }
        let known = Url::parse(url).ok().is_some_and(|u| {
            // these never reach the network
            matches!(u.scheme(), "data" | "blob" | "about")
                || origin_of(&u).is_some_and(|o| self.origins.contains(&o))
        });
        match (known, document) {
            (true, _) => Verdict::Pass,
            (false, true) => Verdict::Trip,
            (false, false) => Verdict::Drop,
        }
    }

    /// Makes the browser hold back all requests; with `answers` also the documents that come back.
    ///
    /// # Errors
    /// See [`Cdp::call`].
    pub async fn install(cdp: &Cdp, answers: bool) -> Result<()> {
        let mut patterns = vec![json!({"urlPattern": "*"})];
        if answers {
            patterns.push(
                json!({"urlPattern": "*", "resourceType": "Document", "requestStage": "Response"}),
            );
        }
        // On the browser itself, not on a tab: a tab would miss popups, service workers and shared workers.
        cdp.call(None, "Fetch.enable", json!({"patterns": patterns}))
            .await
            .map(|_| ())
    }

    /// Judges requests until the browser is gone. When this stops running, requests stay held back.
    pub async fn run(&self, cdp: &Cdp) {
        while let Some(p) = cdp.paused().await {
            let url = p["request"]["url"].as_str().unwrap_or("");
            // a frame counts as a document too: a sign-in in progress has no reason to load a foreign one
            let document = p["resourceType"] == json!("Document");
            let top = document && p["frameId"] == json!(self.top);
            let answer =
                p.get("responseStatusCode").is_some() || p.get("responseErrorReason").is_some();
            let redirect = p["responseStatusCode"]
                .as_u64()
                .is_some_and(|c| (300..400).contains(&c));
            let mut verdict = self.judge(url, document);
            if let Some(key) = self.key
                && verdict == Verdict::Pass
            {
                let to = top.then(|| Url::parse(url).ok()).flatten();
                if key.before(to.as_ref(), !answer).await.is_err() {
                    verdict = Verdict::Trip;
                }
            }
            if verdict == Verdict::Trip {
                self.tripped.store(true, Ordering::SeqCst);
            }
            let id: &Value = &p["requestId"];
            if verdict != Verdict::Pass {
                cdp.post(
                    "Fetch.failRequest",
                    &json!({"requestId": id, "errorReason": "BlockedByClient"}),
                );
            } else if let (Some(_), true, Some(h)) = (
                self.key,
                answer && !redirect,
                p["responseHeaders"].as_array(),
            ) {
                // No frame that comes from the network may ask for a passkey, whatever the page allows it. Frames without
                // an answer of their own (`about:blank`, `srcdoc`, `blob:`) follow the page they are in.
                let mut h = h.clone();
                let who = if top { "(self)" } else { "()" };
                h.push(json!({"name": "Permissions-Policy",
                    "value": format!("publickey-credentials-get={who}")}));
                cdp.post(
                    "Fetch.continueResponse",
                    &json!({"requestId": id, "responseCode": p["responseStatusCode"], "responseHeaders": h}),
                );
            } else {
                cdp.post("Fetch.continueRequest", &json!({"requestId": id}));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vwclient::{ItemUri, UriMatch};

    #[tokio::test]
    async fn judges_only_after_arming() {
        let uri = ItemUri {
            uri: "https://a.test/login".into(),
            match_type: UriMatch::Exact,
        };
        let g = Guard::new();
        g.protect(b"p&ss word/1", "x");
        let gate = Gate::new(&Binding::new(&[uri], &[]), &g, None, None, "");
        assert_eq!(gate.judge("https://cdn.test/x.js", false), Verdict::Pass);
        gate.arm().await;
        for (url, document, want) in [
            ("https://a.test/api", false, Verdict::Pass),
            ("https://a.test/home", true, Verdict::Pass),
            ("data:text/css,x", false, Verdict::Pass),
            ("https://cdn.test/x.js", false, Verdict::Drop),
            ("http://a.test/", false, Verdict::Drop),
            ("https://a.test:444/", true, Verdict::Trip),
            ("https://b.a.test/", true, Verdict::Trip),
            ("nonsense", false, Verdict::Drop),
            // the form encoding of a browser, even to the right site
            (
                "https://a.test/login?p=p%26ss+word%2F1",
                true,
                Verdict::Trip,
            ),
        ] {
            assert_eq!(gate.judge(url, document), want, "{url}");
        }
    }
}
