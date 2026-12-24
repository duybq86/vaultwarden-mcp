//! A small client for the Chrome DevTools protocol: commands, answers, and a few events.
//!
//! Written for this project because messages carry secrets: nothing here logs or stores a message, and an error keeps
//! neither the text of the browser nor the parameters.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use zeroize::Zeroizing;

use crate::error::{AgentError, Result};

const CALL_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HTTP_ANSWER: u64 = 1 << 20;

/// The network gate judges a request. Events other than those here are dropped.
const PAUSED: &str = "Fetch.requestPaused";
/// A virtual authenticator signed. Its parameters hold the private key, so only the fact is passed on.
const SIGNED: &str = "WebAuthn.credentialAsserted";
/// A tab was closed.
const CLOSED: &str = "Target.targetDestroyed";

/// A frame got a new document.
const COMMITTED: &str = "Page.frameNavigated";

/// Counts events, and wakes those who wait for one. A signal that nobody waits for yet is kept.
#[derive(Default)]
struct Signals {
    signed: Notify,
    signatures: AtomicU64,
    /// New documents of top frames.
    commits: AtomicU64,
    closed: Notify,
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

/// A connection to one browser.
pub struct Cdp {
    tx: mpsc::UnboundedSender<Zeroizing<String>>,
    pending: Pending,
    closed: Arc<AtomicBool>,
    next: AtomicU64,
    events: tokio::sync::Mutex<mpsc::UnboundedReceiver<Value>>,
    signals: Arc<Signals>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Cdp {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

fn deliver(
    pending: &Pending,
    events: &mpsc::UnboundedSender<Value>,
    signals: &Signals,
    text: &[u8],
) {
    let Ok(mut v) = serde_json::from_slice::<Value>(text) else {
        return;
    };
    let Some(id) = v.get("id").and_then(Value::as_u64) else {
        match v["method"].as_str() {
            Some(PAUSED) => {
                let _ = events.send(v["params"].take());
            }
            Some(SIGNED) => {
                signals.signatures.fetch_add(1, Ordering::SeqCst);
                signals.signed.notify_one();
            }
            Some(COMMITTED) if v["params"]["frame"].get("parentId").is_none() => {
                signals.commits.fetch_add(1, Ordering::SeqCst);
            }
            Some(CLOSED) => signals.closed.notify_one(),
            _ => {}
        }
        return;
    };
    let slot = pending
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&id);
    if let Some(tx) = slot {
        let _ = tx.send(if v.get("error").is_some() {
            Err(AgentError::BrowserCommand)
        } else {
            Ok(v["result"].take())
        });
    }
}

/// Marks the connection as gone and fails every waiting call.
fn hang_up(pending: &Pending, closed: &AtomicBool, signals: &Signals) {
    closed.store(true, Ordering::SeqCst);
    pending
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    signals.closed.notify_one();
}

/// `GET` of a small JSON document from the DevTools endpoint.
pub(crate) async fn get_json(host: &str, port: u16, path: &str) -> Option<Value> {
    let mut s = TcpStream::connect((host.trim_matches(['[', ']']), port))
        .await
        .ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.ok()?;
    let mut r = BufReader::new(s.take(MAX_HTTP_ANSWER));
    let mut line = String::new();
    r.read_line(&mut line).await.ok()?;
    if line.split(' ').nth(1) != Some("200") {
        return None;
    }
    let mut len = 0usize;
    loop {
        line.clear();
        if r.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let l = line.trim();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            len = v.trim().parse().ok()?;
        }
    }
    if len as u64 > MAX_HTTP_ANSWER {
        return None;
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.ok()?;
    serde_json::from_slice(&body).ok()
}

impl Cdp {
    fn new(
        tx: mpsc::UnboundedSender<Zeroizing<String>>,
        pending: Pending,
        closed: Arc<AtomicBool>,
        events: mpsc::UnboundedReceiver<Value>,
        signals: Arc<Signals>,
        tasks: Vec<JoinHandle<()>>,
    ) -> Self {
        Cdp {
            tx,
            pending,
            closed,
            next: AtomicU64::new(1),
            events: tokio::sync::Mutex::new(events),
            signals,
            tasks,
        }
    }

    /// Connects to `http://host:port`. The answer of the browser names a WebSocket address, of which only the path is
    /// used: the connection always goes to the configured host.
    ///
    /// # Errors
    /// [`AgentError::BrowserUnavailable`].
    pub async fn connect(endpoint: &Url) -> Result<Self> {
        let gone = AgentError::BrowserUnavailable;
        let host = endpoint.host_str().ok_or(gone)?;
        let port = endpoint.port_or_known_default().ok_or(gone)?;
        let open = async {
            let v = get_json(host, port, "/json/version").await?;
            let ws = Url::parse(v["webSocketDebuggerUrl"].as_str()?).ok()?;
            let url = format!("ws://{host}:{port}{}", ws.path());
            let sock = TcpStream::connect((host.trim_matches(['[', ']']), port))
                .await
                .ok()?;
            tokio_tungstenite::client_async(url, sock).await.ok()
        };
        let (ws, _) = tokio::time::timeout(Duration::from_secs(10), open)
            .await
            .map_err(|_| gone)?
            .ok_or(gone)?;
        let (mut sink, mut stream) = ws.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Zeroizing<String>>();
        let (etx, events) = mpsc::unbounded_channel();
        let pending = Pending::default();
        let closed = Arc::new(AtomicBool::new(false));
        let signals = Arc::new(Signals::default());
        let (p, c, s) = (
            Arc::clone(&pending),
            Arc::clone(&closed),
            Arc::clone(&signals),
        );
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if sink.send(Message::text(m.as_str())).await.is_err() {
                    return;
                }
            }
        });
        let reader = tokio::spawn(async move {
            while let Some(Ok(m)) = stream.next().await {
                if let Message::Text(t) = m {
                    deliver(&p, &etx, &s, t.as_bytes());
                }
            }
            hang_up(&p, &c, &s);
        });
        Ok(Self::new(
            tx,
            pending,
            closed,
            events,
            signals,
            vec![writer, reader],
        ))
    }

    /// Speaks over the pipes of `--remote-debugging-pipe`: messages end with a zero byte.
    #[cfg(unix)]
    #[must_use]
    pub fn over_pipe(
        mut to: tokio::net::unix::pipe::Sender,
        from: tokio::net::unix::pipe::Receiver,
    ) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<Zeroizing<String>>();
        let (etx, events) = mpsc::unbounded_channel();
        let pending = Pending::default();
        let closed = Arc::new(AtomicBool::new(false));
        let signals = Arc::new(Signals::default());
        let (p, c, s) = (
            Arc::clone(&pending),
            Arc::clone(&closed),
            Arc::clone(&signals),
        );
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if to.write_all(m.as_bytes()).await.is_err() || to.write_all(&[0]).await.is_err() {
                    return;
                }
            }
        });
        let reader = tokio::spawn(async move {
            let mut r = BufReader::new(from);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match r.read_until(0, &mut buf).await {
                    Ok(n) if n > 0 => deliver(&p, &etx, &s, buf.strip_suffix(&[0]).unwrap_or(&buf)),
                    _ => break,
                }
            }
            hang_up(&p, &c, &s);
        });
        Self::new(tx, pending, closed, events, signals, vec![writer, reader])
    }

    /// Waits until a virtual authenticator of this browser signed something.
    pub async fn signed(&self) {
        self.signals.signed.notified().await;
    }

    /// How many signatures virtual authenticators of this browser reported. When a page names several credentials, Chrome
    /// first tries them out, and reports that try as well.
    #[must_use]
    pub fn signatures(&self) -> u64 {
        self.signals.signatures.load(Ordering::SeqCst)
    }

    /// How many documents the attached tabs have loaded.
    #[must_use]
    pub fn commits(&self) -> u64 {
        self.signals.commits.load(Ordering::SeqCst)
    }

    /// Waits until a tab closed (after `Target.setDiscoverTargets`) or the browser is gone.
    pub async fn tab_closed(&self) {
        self.signals.closed.notified().await;
    }

    /// The next request the browser holds back. `None` when the browser is gone.
    pub async fn paused(&self) -> Option<Value> {
        self.events.lock().await.recv().await
    }

    /// Sends a command without waiting for its answer.
    pub fn post(&self, method: &str, params: &Value) {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let m = json!({"id": id, "method": method, "params": params});
        let _ = self.tx.send(Zeroizing::new(m.to_string()));
    }

    /// Sends a command and waits for its answer.
    ///
    /// # Errors
    /// [`AgentError::BrowserCommand`] when the browser refuses, [`AgentError::BrowserUnavailable`] when it is gone.
    pub async fn call(&self, session: Option<&str>, method: &str, params: Value) -> Result<Value> {
        let gone = AgentError::BrowserUnavailable;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, tx);
        // checked after the insert: `hang_up` sets the flag before it clears the table
        if self.closed.load(Ordering::SeqCst)
            || self.tx.send(Zeroizing::new(m.to_string())).is_err()
        {
            return Err(gone);
        }
        match tokio::time::timeout(CALL_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(gone),
            Err(_) => {
                self.pending
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
                Err(AgentError::BrowserCommand)
            }
        }
    }
}

/// One tab, driven through its own session.
pub struct Page<'a> {
    cdp: &'a Cdp,
    session: String,
    /// DevTools target id of the tab.
    pub target: String,
}

impl<'a> Page<'a> {
    /// Opens an empty tab, in the given browser context or in the default one.
    ///
    /// # Errors
    /// See [`Cdp::call`].
    pub async fn open(cdp: &'a Cdp, context: Option<&str>) -> Result<Page<'a>> {
        let bad = AgentError::BrowserCommand;
        let t = cdp
            .call(
                None,
                "Target.createTarget",
                context.map_or_else(
                    || json!({"url": "about:blank"}),
                    |c| json!({"url": "about:blank", "browserContextId": c}),
                ),
            )
            .await?;
        let target = t["targetId"].as_str().ok_or(bad)?.to_owned();
        let s = cdp
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
            )
            .await?;
        let session = s["sessionId"].as_str().ok_or(bad)?.to_owned();
        let page = Page {
            cdp,
            session,
            target,
        };
        page.call("Page.enable", json!({})).await?;
        Ok(page)
    }

    /// A command for this tab.
    ///
    /// # Errors
    /// See [`Cdp::call`].
    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.cdp.call(Some(&self.session), method, params).await
    }

    /// Starts loading an address.
    ///
    /// # Errors
    /// [`AgentError::NavigationFailed`] when the browser reports a network or certificate error.
    pub async fn navigate(&self, url: &str) -> Result<()> {
        let r = self.call("Page.navigate", json!({"url": url})).await?;
        match r.get("errorText").and_then(Value::as_str) {
            Some(e) if !e.is_empty() && e != "net::ERR_ABORTED" => {
                Err(AgentError::NavigationFailed)
            }
            _ => Ok(()),
        }
    }

    /// Runs a function in an isolated world of the top frame: page scripts share the DOM with it, but cannot replace
    /// the built-ins it uses or read its variables. Arguments travel as data, never as source text.
    ///
    /// # Errors
    /// [`AgentError::BrowserCommand`] when the document went away or the function threw.
    pub async fn run(&self, function: &str, args: &[Value]) -> Result<Value> {
        let tree = self.call("Page.getFrameTree", json!({})).await?;
        let w = self
            .call(
                "Page.createIsolatedWorld",
                json!({"frameId": tree["frameTree"]["frame"]["id"], "worldName": "vaultwarden-mcp"}),
            )
            .await?;
        let args: Vec<Value> = args.iter().map(|a| json!({"value": a})).collect();
        let r = self
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": function,
                    "executionContextId": w["executionContextId"],
                    "arguments": args,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
            )
            .await?;
        if r.get("exceptionDetails").is_some() {
            return Err(AgentError::BrowserCommand);
        }
        Ok(r["result"]["value"].clone())
    }

    /// Lets go of the tab without closing it.
    pub async fn detach(&self) {
        let _ = self
            .cdp
            .call(
                None,
                "Target.detachFromTarget",
                json!({"sessionId": self.session}),
            )
            .await;
    }
}
