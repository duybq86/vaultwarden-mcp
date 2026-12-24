//! MCP over HTTP (the streamable HTTP transport, answers as plain JSON), and the DevTools of the agent's browser at the same
//! address. Everything needs the token. See docs/design.md, section 7.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use url::Url;

use crate::config::read_checked;
use crate::service::Service;
use crate::{cdp, mcp};

const MAX_BODY: usize = 1 << 20;
const MAX_HEAD: usize = 16 << 10;
/// Connections whose caller has shown the token.
const MAX_CONNECTIONS: usize = 64;
/// Those of all others. Beyond this, whoever has waited for longer than a user needs to show the token has to go.
const MAX_STRANGERS: usize = 512;
const TO_SHOW_IT: Duration = Duration::from_secs(1);
/// Beyond this, or half of the files that this process may open, the oldest has to go at once.
const MAX_WAITING: usize = 4096;
/// Calls that may come at once, and how many are added in a second.
const CALLS: f64 = 50.0;
const CALLS_PER_SECOND: f64 = 10.0;
/// WebSockets to the agent's browser. They live long, so they have a limit of their own.
const MAX_TUNNELS: usize = 16;
const HEAD_TIME: Duration = Duration::from_secs(10);
const BODY_TIME: Duration = Duration::from_secs(10);
/// Shorter tokens are refused, since somebody may have made them up.
const MIN_TOKEN: usize = 32;

type Answer = Response<Full<Bytes>>;

/// What callers must send. Only its hash is kept.
pub struct Token([u8; 32]);

impl Token {
    /// Reads the token file. Its owner and group may read it, nobody else.
    ///
    /// # Errors
    /// A text for the operator.
    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let raw = read_checked(path, 0o027)
            .map_err(|_| "daemon.token_file is missing, or others can read or change it")?;
        let t = raw.trim_ascii();
        if t.len() < MIN_TOKEN || !t.iter().all(u8::is_ascii_graphic) {
            return Err(
                "daemon.token_file must hold at least 32 characters without spaces, for example from: openssl rand -hex 32",
            );
        }
        Ok(Token(Sha256::digest(t).into()))
    }

    /// Compares hashes, in constant time. There has to be one header only.
    fn fits(&self, headers: &HeaderMap) -> bool {
        let mut all = headers.get_all(header::AUTHORIZATION).iter();
        all.next()
            .filter(|_| all.next().is_none())
            .and_then(|v| v.as_bytes().split_at_checked(7))
            .filter(|(kind, _)| kind.eq_ignore_ascii_case(b"bearer "))
            .is_some_and(|(_, t)| <[u8; 32]>::from(Sha256::digest(t)).ct_eq(&self.0).into())
    }
}

/// Who is connected. A caller is a stranger until it has shown the token. When there are too many strangers, the one that has been here
/// longest has to go. So they cannot keep a user out by holding on to connections: a user sends the token at once.
struct Door {
    strangers: Mutex<VecDeque<(Instant, Arc<Notify>)>>,
    most: usize,
    users: Arc<Semaphore>,
}

/// One connection.
struct Place {
    door: Arc<Door>,
    /// Told when the connection has to end.
    out: Arc<Notify>,
    user: Mutex<Option<OwnedSemaphorePermit>>,
}

impl Door {
    fn new() -> Arc<Self> {
        let files = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
        let files = files.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
        Arc::new(Door {
            strangers: Mutex::default(),
            most: MAX_WAITING.min(files / 2),
            users: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        })
    }

    fn enter(self: &Arc<Self>) -> Arc<Place> {
        let out = Arc::new(Notify::new());
        let mut all = self
            .strangers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        all.push_back((Instant::now(), Arc::clone(&out)));
        let late = |(since, _): &(Instant, _)| since.elapsed() > TO_SHOW_IT;
        while all.len() > self.most || all.len() > MAX_STRANGERS && all.front().is_some_and(late) {
            if let Some((_, oldest)) = all.pop_front() {
                oldest.notify_one();
            }
        }
        drop(all);
        Arc::new(Place {
            door: Arc::clone(self),
            out,
            user: Mutex::default(),
        })
    }
}

impl Place {
    fn leave_strangers(&self) {
        self.door
            .strangers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, o)| !Arc::ptr_eq(o, &self.out));
    }

    /// The caller has shown the token. False when there are too many users.
    fn is_user(&self) -> bool {
        let mut user = self.user.lock().unwrap_or_else(PoisonError::into_inner);
        if user.is_none() {
            *user = Arc::clone(&self.door.users).try_acquire_owned().ok();
            if user.is_some() {
                self.leave_strangers();
            }
        }
        user.is_some()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.leave_strangers();
    }
}

/// How many calls may come now, and when that was worked out. Only calls with the token count.
struct Calls(Mutex<(f64, Instant)>);

impl Calls {
    fn take(&self, now: Instant) -> bool {
        let mut c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let more = now.saturating_duration_since(c.1).as_secs_f64() * CALLS_PER_SECOND;
        *c = ((c.0 + more).min(CALLS), now);
        let one = c.0 >= 1.0;
        if one {
            c.0 -= 1.0;
        }
        one
    }
}

struct Server {
    service: Arc<Service>,
    token: Token,
    /// Accepted values of the `Host` header.
    hosts: Vec<String>,
    /// The browser to pass DevTools on for, and the URL agents know this server by.
    browser: Option<(Url, String)>,
    tunnels: Arc<Semaphore>,
    calls: Calls,
}

/// An answer without content. It says so little on purpose: whoever has no token learns nothing else.
fn plain(code: StatusCode) -> Answer {
    let mut a = Response::new(Full::default());
    *a.status_mut() = code;
    let kind = HeaderValue::from_static("text/plain; charset=utf-8");
    a.headers_mut().insert(header::CONTENT_TYPE, kind);
    a
}

/// Goes on every answer. The address may share its origin with something else, like the web vault, so no answer may ever be taken for a
/// page or a script of it, or be kept.
fn harmless(mut a: Answer) -> Answer {
    for (k, v) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; sandbox",
        ),
    ] {
        a.headers_mut().insert(k, HeaderValue::from_static(v));
    }
    a
}

fn json(v: &Value) -> Answer {
    let mut a = Response::new(Full::from(v.to_string()));
    let kind = HeaderValue::from_static("application/json");
    a.headers_mut().insert(header::CONTENT_TYPE, kind);
    a
}

impl Server {
    /// Refuses whatever is not a client with the token. The first two checks stop web pages, also after DNS rebinding.
    fn check(&self, headers: &HeaderMap) -> Result<(), StatusCode> {
        let mut hosts = headers.get_all(header::HOST).iter();
        let host = hosts.next().and_then(|h| h.to_str().ok());
        let known = |h: &str| self.hosts.iter().any(|k| k.eq_ignore_ascii_case(h));
        if headers.contains_key(header::ORIGIN)
            || hosts.next().is_some()
            || !host.is_some_and(known)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if self.token.fits(headers) {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }

    async fn answer(&self, r: Request<Incoming>, place: &Place) -> Answer {
        let known = self.check(r.headers()).and_then(|()| {
            let room = place.is_user();
            room.then_some(()).ok_or(StatusCode::SERVICE_UNAVAILABLE)
        });
        if let Err(code) = known {
            let mut a = plain(code);
            // a caller without the token does not get to keep its place
            let close = HeaderValue::from_static("close");
            a.headers_mut().insert(header::CONNECTION, close);
            if code == StatusCode::UNAUTHORIZED {
                let how = HeaderValue::from_static("Bearer");
                a.headers_mut().insert(header::WWW_AUTHENTICATE, how);
            }
            return a;
        }
        let path = r.uri().path().trim_end_matches('/').to_owned();
        match (r.method(), path.as_str(), &self.browser) {
            (&Method::POST, "/mcp", _) if !self.calls.take(Instant::now()) => {
                let mut a = plain(StatusCode::TOO_MANY_REQUESTS);
                let soon = HeaderValue::from_static("1");
                a.headers_mut().insert(header::RETRY_AFTER, soon);
                a
            }
            (&Method::POST, "/mcp", _) => self.mcp(r).await,
            // no event stream and no sessions
            (_, "/mcp", _) => plain(StatusCode::METHOD_NOT_ALLOWED),
            (&Method::GET, "/json" | "/json/list" | "/json/version", Some((to, us))) => {
                list(to, us, &path).await
            }
            (&Method::GET, p, Some((to, _))) if p.starts_with("/devtools/") => {
                let Ok(place) = Arc::clone(&self.tunnels).try_acquire_owned() else {
                    return plain(StatusCode::SERVICE_UNAVAILABLE);
                };
                tunnel(to, &path, r, place).await
            }
            _ => plain(StatusCode::NOT_FOUND),
        }
    }

    async fn mcp(&self, r: Request<Incoming>) -> Answer {
        let is_json = r
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()?.split(';').next())
            .is_some_and(|k| k.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return plain(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let version = r.headers().get("mcp-protocol-version");
        if version.is_some_and(|v| !v.to_str().is_ok_and(mcp::knows)) {
            return plain(StatusCode::BAD_REQUEST);
        }
        let body = Limited::new(r.into_body(), MAX_BODY).collect();
        let body = match tokio::time::timeout(BODY_TIME, body).await {
            Ok(Ok(b)) => b,
            Ok(Err(_)) => return plain(StatusCode::PAYLOAD_TOO_LARGE),
            Err(_) => return plain(StatusCode::REQUEST_TIMEOUT),
        };
        match mcp::handle(&self.service, &body.to_bytes()).await {
            Some(v) => json(&v),
            None => plain(StatusCode::ACCEPTED),
        }
    }
}

/// The lists of the browser, with our URL instead of its own.
async fn list(to: &Url, us: &str, path: &str) -> Answer {
    let host = to.host_str().unwrap_or_default();
    let port = to.port_or_known_default().unwrap_or_default();
    let get = tokio::time::timeout(HEAD_TIME, cdp::get_json(host, port, path));
    let Ok(Some(mut v)) = get.await else {
        return plain(StatusCode::BAD_GATEWAY);
    };
    let us = us.replacen("http", "ws", 1); // https gives wss
    let fix = |o: &mut Value| {
        let Some(o) = o.as_object_mut() else { return };
        o.remove("devtoolsFrontendUrl");
        if let Some(w) = o.get_mut("webSocketDebuggerUrl") {
            let path = w.as_str().and_then(|w| Url::parse(w).ok());
            *w = path.map_or(Value::Null, |p| format!("{us}{}", p.path()).into());
        }
    };
    match &mut v {
        Value::Array(a) => a.iter_mut().for_each(fix),
        o => fix(o),
    }
    json(&v)
}

/// Passes a WebSocket on to the browser, byte by byte. The browser gets none of the caller's headers but those of the
/// WebSocket itself.
async fn tunnel(to: &Url, path: &str, r: Request<Incoming>, place: OwnedSemaphorePermit) -> Answer {
    let word = |b: u8| b.is_ascii_alphanumeric() || b"/-_".contains(&b);
    let socket = r
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|u| u.as_bytes().eq_ignore_ascii_case(b"websocket"));
    if !socket || !path.bytes().all(word) {
        return plain(StatusCode::BAD_REQUEST);
    }
    let Ok(Some((head, rest, mut browser))) =
        tokio::time::timeout(HEAD_TIME, open(to, path, r.headers())).await
    else {
        return plain(StatusCode::BAD_GATEWAY);
    };
    tokio::spawn(async move {
        let _place = place;
        let Ok(client) = hyper::upgrade::on(r).await else {
            return;
        };
        let mut client = TokioIo::new(client);
        if client.write_all(&rest).await.is_ok() {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut browser).await;
        }
    });
    let mut a = plain(StatusCode::SWITCHING_PROTOCOLS);
    *a.headers_mut() = head;
    a
}

/// Opens a WebSocket of the browser. Gives the headers of its answer, what came after them, and the connection.
async fn open(to: &Url, path: &str, from: &HeaderMap) -> Option<(HeaderMap, Vec<u8>, TcpStream)> {
    const PASSED: [&str; 3] = [
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
    ];
    let host = to.host_str()?;
    let port = to.port_or_known_default()?;
    let mut c = TcpStream::connect((host.trim_matches(['[', ']']), port))
        .await
        .ok()?;
    let mut ask = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for n in PASSED {
        if let Some(v) = from.get(n) {
            ask += &format!("{n}: {}\r\n", v.to_str().ok()?);
        }
    }
    ask += "\r\n";
    c.write_all(ask.as_bytes()).await.ok()?;
    let mut got = Vec::new();
    let end = loop {
        if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if got.len() > MAX_HEAD || c.read_buf(&mut got).await.ok()? == 0 {
            return None;
        }
    };
    let rest = got.split_off(end + 4);
    let head = std::str::from_utf8(&got).ok()?;
    let mut lines = head.trim_end().split("\r\n");
    if lines.next()?.split(' ').nth(1) != Some("101") {
        return None;
    }
    let mut headers = HeaderMap::new();
    for l in lines {
        let (k, v) = l.split_once(':')?;
        let k: http::HeaderName = k.trim().parse().ok()?;
        headers.append(k, v.trim().parse().ok()?);
    }
    Some((headers, rest, c))
}

/// The `Host` headers of a client that was given this URL. The port may be left out when it is the usual one.
fn names(url: &str) -> Vec<String> {
    let host = url.split_once("://").map_or(url, |(_, h)| h);
    let usual = Url::parse(url).ok().filter(|u| u.port().is_none());
    let port = usual.and_then(|u| u.port_or_known_default());
    let with_port = port.map(|p| format!("{host}:{p}"));
    [host.to_owned()].into_iter().chain(with_port).collect()
}

/// Ends connections whose other side is gone without a word, so that they do not take a place for ever.
fn keep_alive(c: &TcpStream) {
    use rustix::net::sockopt;
    let _ = sockopt::set_socket_keepalive(c, true);
    #[cfg(target_os = "linux")]
    {
        let _ = sockopt::set_tcp_keepidle(c, Duration::from_secs(60));
        let _ = sockopt::set_tcp_keepintvl(c, Duration::from_secs(10));
        let _ = sockopt::set_tcp_keepcnt(c, 6);
    }
}

/// Serves until the caller stops waiting.
///
/// # Errors
/// When the address cannot be used.
pub async fn serve(service: Arc<Service>, token: Token, listen: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    let own = listener.local_addr()?;
    let mut hosts = vec![own.to_string()];
    if own.ip().is_loopback() {
        hosts.push(format!("localhost:{}", own.port()));
    }
    let browser = service.shared_browser();
    hosts.extend(service.public_url().into_iter().flat_map(names));
    eprintln!("{{\"event\":\"listening\",\"at\":\"{own}\"}}");
    let server = Arc::new(Server {
        service,
        token,
        hosts,
        browser,
        tunnels: Arc::new(Semaphore::new(MAX_TUNNELS)),
        calls: Calls(Mutex::new((CALLS, Instant::now()))),
    });
    let door = Door::new();
    loop {
        let Ok((c, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        keep_alive(&c);
        let s = Arc::clone(&server);
        let place = door.enter();
        tokio::spawn(async move {
            let p = Arc::clone(&place);
            let handler = hyper::service::service_fn(move |r| {
                let (s, p) = (Arc::clone(&s), Arc::clone(&p));
                async move { Ok::<_, Infallible>(harmless(s.answer(r, &p).await)) }
            });
            // When the client hangs up, the handler is dropped, and a sign-in that is under way stops and cleans up.
            let served = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEAD_TIME)
                .max_buf_size(MAX_HEAD)
                .serve_connection(TokioIo::new(c), handler)
                .with_upgrades();
            tokio::select! {
                _ = served => {}
                () = place.out.notified() => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_must_be_long_and_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("t");
        let good = "0123456789abcdef0123456789abcdef";
        assert!(Token::load(&f).is_err());
        for (text, mode, ok) in [
            (good, 0o600, true),
            (good, 0o440, true),
            (good, 0o644, false),
            ("", 0o600, false),
            (&good[1..], 0o600, false),
            ("0123456789abcdef 0123456789abcdef", 0o600, false),
        ] {
            let _ = std::fs::remove_file(&f);
            std::fs::write(&f, format!("{text}\n")).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(Token::load(&f).is_ok(), ok, "{text} {mode:o}");
        }
    }

    #[test]
    fn hosts_of_a_url() {
        for (url, want) in [
            ("https://a.test", &["a.test", "a.test:443"][..]),
            ("http://a.test", &["a.test", "a.test:80"]),
            ("https://a.test:8443", &["a.test:8443"]),
            ("http://[::1]:8787", &["[::1]:8787"]),
        ] {
            assert_eq!(names(url), want);
        }
    }

    #[test]
    fn only_the_whole_token_fits() {
        let t = Token(Sha256::digest("0123456789abcdef0123456789abcdef").into());
        for (v, ok) in [
            ("Bearer 0123456789abcdef0123456789abcdef", true),
            ("bearer 0123456789abcdef0123456789abcdef", true),
            ("Bearer 0123456789abcdef0123456789abcde", false),
            ("Bearer ", false),
            ("Bearer", false),
            ("Basic 0123456789abcdef0123456789abcdef", false),
            ("0123456789abcdef0123456789abcdef", false),
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::AUTHORIZATION, v.parse().unwrap());
            assert_eq!(t.fits(&h), ok, "{v}");
        }
        assert!(!t.fits(&HeaderMap::new()));
        let good = "Bearer 0123456789abcdef0123456789abcdef";
        for two in [[good, "x"], ["x", good], [good, good]] {
            let mut h = HeaderMap::new();
            for v in two {
                h.append(header::AUTHORIZATION, v.parse().unwrap());
            }
            assert!(!t.fits(&h), "{two:?}");
        }
    }

    #[test]
    fn calls_have_a_limit_that_grows_back() {
        let begin = Instant::now();
        let c = Calls(Mutex::new((CALLS, begin)));
        let at = |ms| begin + Duration::from_millis(ms);
        assert_eq!((0..100).filter(|_| c.take(at(0))).count(), 50);
        assert_eq!((0..100).filter(|_| c.take(at(1050))).count(), 10);
        assert_eq!((0..100).filter(|_| c.take(at(3_600_000))).count(), 50);
    }
}
