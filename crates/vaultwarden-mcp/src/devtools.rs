//! Opens a session in the agent's browser through its DevTools.

use std::time::Duration;

use serde_json::{Value, json};
use url::{Host, Url};

use crate::cdp::{Cdp, Page};
use crate::error::{AgentError, Result};
use crate::session::{FIRST_PAGE, GOOD, Session};

/// Checks the configured endpoint. The connection is not encrypted and carries sessions, so it must be a loopback address,
/// written as a number: a name could resolve to another machine. Nothing but host and port is accepted, since agents get to
/// see the endpoint and a user name, path or query could hold a credential.
#[must_use]
pub fn endpoint(text: &str) -> Option<Url> {
    let u = Url::parse(text).ok()?;
    let local = match u.host() {
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        _ => false,
    };
    let bare = u.username().is_empty()
        && u.password().is_none()
        && u.path() == "/"
        && u.query().is_none()
        && u.fragment().is_none();
    (u.scheme() == "http" && local && bare).then_some(u)
}

/// Makes a browser context that the browser itself removes, with its tabs and cookies, when the connection `cdp` ends.
/// That holds however it ends: an error, a cancelled call, or the death of this process.
pub(crate) async fn new_context(cdp: &Cdp) -> Result<String> {
    let c = cdp
        .call(
            None,
            "Target.createBrowserContext",
            json!({"disposeOnDetach": true}),
        )
        .await?;
    c["browserContextId"]
        .as_str()
        .map(str::to_owned)
        .ok_or(AgentError::BrowserCommand)
}

/// Opens a session that was made without a browser, in a context of its own, and returns the target id of the tab. The site itself is
/// asked whether the session works, and then `confirm` has the last word. All of it has to happen within `limit`. When it does not, the
/// connection ends and the browser forgets the session.
///
/// # Errors
/// [`AgentError::SessionNotTransferred`], [`AgentError::Timeout`], those of `confirm`, or see [`Cdp::call`].
pub async fn open(
    to: Cdp,
    s: &Session<'_>,
    limit: Duration,
    confirm: impl Future<Output = Result<()>>,
) -> Result<String> {
    let put = async {
        let r = fill(&to, s).await?;
        confirm.await?;
        Ok(r)
    };
    let (context, page) = tokio::time::timeout(limit, put)
        .await
        .unwrap_or(Err(AgentError::Timeout))?;
    // The session works. How long the site takes to show its first page does not matter.
    let _ = tokio::time::timeout(FIRST_PAGE, page.navigate(s.home.as_str())).await;
    page.detach().await;
    let target = page.target;
    tokio::spawn(keep(to, context));
    Ok(target)
}

async fn fill<'a>(to: &'a Cdp, s: &Session<'_>) -> Result<(String, Page<'a>)> {
    let (name, value) = s.cookie;
    let cookie = json!({"name": name, "value": value, "url": s.quiet.as_str(), "path": "/",
        "secure": s.quiet.scheme() == "https", "httpOnly": true, "sameSite": "Lax"});
    let context = new_context(to).await?;
    to.call(
        None,
        "Storage.setCookies",
        json!({"cookies": [cookie], "browserContextId": context}),
    )
    .await?;
    let page = Page::open(to, Some(&context)).await?;
    page.navigate(s.quiet.as_str()).await?;
    if page.run(&s.question(), &[]).await? != GOOD {
        return Err(AgentError::SessionNotTransferred);
    }
    Ok((context, page))
}

/// Holds the connection while the context has a tab. The agent may open more tabs in it and close the first one.
pub(crate) async fn keep(cdp: Cdp, context: String) {
    let discover = json!({"discover": true, "filter": [{"type": "page"}]});
    if cdp
        .call(None, "Target.setDiscoverTargets", discover)
        .await
        .is_err()
    {
        return;
    }
    while let Ok(t) = cdp.call(None, "Target.getTargets", json!({})).await {
        let tabs = t["targetInfos"].as_array();
        let open = |t: &Value| t["type"] == "page" && t["browserContextId"] == json!(context);
        if !tabs.is_some_and(|t| t.iter().any(open)) {
            return;
        }
        cdp.tab_closed().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_must_be_a_loopback_address() {
        let ok = |e: &str| endpoint(e).is_some();
        assert!(ok("http://127.0.0.1:9222") && ok("http://[::1]:9222"));
        for bad in [
            "http://browser.test:9222",
            "http://localhost:9222",
            "http://10.0.0.1:9222",
            "http://0.0.0.0:9222",
            "ws://127.0.0.1:9222",
            "file:///x",
            "http://name@127.0.0.1:9222",
            "http://:secret@127.0.0.1:9222",
            "http://127.0.0.1:9222/path",
            "http://127.0.0.1:9222/?token=x",
            "http://127.0.0.1:9222/#x",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }
}
