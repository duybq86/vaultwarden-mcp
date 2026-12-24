// Changed for Vaultwarden MCP in 2026 (see NOTICE): user agent; proxies are never used.

//! HTTP transport: no redirects, bounded response size, request and response bodies in wiped buffers.

use std::time::Duration;

use bytes::Bytes;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, redirect};
use zeroize::Zeroizing;

use crate::error::{Error, Result, ServerErrorKind};

/// Owner of a buffer that is zeroed when the last `Bytes` handle to it goes away.
struct WipeOnDrop(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for WipeOnDrop {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn wiping_bytes(v: Zeroizing<Vec<u8>>) -> Bytes {
    Bytes::from_owner(WipeOnDrop(v))
}

pub(crate) struct Request<'a> {
    pub op: &'static str,
    pub method: Method,
    pub url: &'a str,
    /// Bearer token; the header value is built in a wiped buffer and marked sensitive.
    pub token: Option<&'a [u8]>,
    pub content_type: Option<&'static str>,
    pub body: Option<Zeroizing<Vec<u8>>>,
    pub extra: Vec<(&'static str, String)>,
}

pub(crate) struct Transport {
    http: reqwest::Client,
    max_response: u64,
    static_headers: Vec<(HeaderName, HeaderValue)>,
}

pub(crate) struct TransportConfig<'a> {
    pub timeout: Duration,
    pub root_ca_pem: Option<&'a [u8]>,
    pub insecure_skip_verify: bool,
    pub max_response: u64,
    pub client_name: &'a str,
    pub client_version: &'a str,
    pub device_type: u8,
}

fn hv(s: &str) -> Result<HeaderValue> {
    HeaderValue::from_str(s).map_err(|_| Error::Config("header value"))
}

impl Transport {
    pub(crate) fn new(c: &TransportConfig<'_>) -> Result<Self> {
        let mut b = reqwest::Client::builder()
            // Redirects would carry the Authorization header to another place: any 3xx is an error.
            .redirect(redirect::Policy::none())
            // A proxy from the environment would see the login of a plain http server on loopback.
            .no_proxy()
            .timeout(c.timeout)
            .connect_timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(2)
            .user_agent("vaultwarden-mcp");
        if c.insecure_skip_verify {
            b = b.tls_danger_accept_invalid_certs(true);
        }
        if let Some(pem) = c.root_ca_pem.filter(|p| !p.is_empty()) {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_| Error::Config("root certificate is not valid PEM"))?;
            if certs.is_empty() {
                return Err(Error::Config("root certificate is not valid PEM"));
            }
            for cert in certs {
                b = b.tls_certs_merge([cert]);
            }
        }
        let http = b.build().map_err(|_| Error::Config("http client"))?;
        let static_headers = vec![
            (
                HeaderName::from_static("accept"),
                HeaderValue::from_static("application/json"),
            ),
            (
                HeaderName::from_static("bitwarden-client-name"),
                hv(c.client_name)?,
            ),
            (
                HeaderName::from_static("bitwarden-client-version"),
                hv(c.client_version)?,
            ),
            (
                HeaderName::from_static("device-type"),
                hv(&c.device_type.to_string())?,
            ),
        ];
        Ok(Transport {
            http,
            max_response: c.max_response,
            static_headers,
        })
    }

    /// Sends the request and reads at most `max_response` bytes of the answer into a wiped buffer.
    pub(crate) async fn send(&self, r: Request<'_>) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let op = r.op;
        let mut headers = HeaderMap::new();
        for (k, v) in &self.static_headers {
            headers.insert(k.clone(), v.clone());
        }
        if let Some(ct) = r.content_type {
            headers.insert(reqwest::header::CONTENT_TYPE, HeaderValue::from_static(ct));
        }
        if let Some(tok) = r.token {
            let mut buf = Zeroizing::new(Vec::with_capacity(7 + tok.len()));
            buf.extend_from_slice(b"Bearer ");
            buf.extend_from_slice(tok);
            let mut v = HeaderValue::from_maybe_shared(wiping_bytes(buf))
                .map_err(|_| Error::malformed(op, "token"))?;
            v.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, v);
        }
        for (k, v) in r.extra {
            headers.insert(HeaderName::from_static(k), hv(&v)?);
        }
        let mut req = self.http.request(r.method, r.url).headers(headers);
        if let Some(body) = r.body {
            req = req.body(reqwest::Body::from(wiping_bytes(body)));
        }
        let mut resp = req.send().await.map_err(|_| Error::transport(op))?;
        let status = resp.status().as_u16();
        if resp.content_length().is_some_and(|n| n > self.max_response) {
            return Err(Error::server(op, ServerErrorKind::TooLarge));
        }
        let hint = resp.content_length().unwrap_or(0).min(self.max_response);
        // Reserve the announced size up front so that growth does not leave unwiped copies behind.
        let mut data = Zeroizing::new(Vec::with_capacity(usize::try_from(hint).unwrap_or(0)));
        while let Some(chunk) = resp.chunk().await.map_err(|_| Error::transport(op))? {
            if (data.len() as u64).saturating_add(chunk.len() as u64) > self.max_response {
                return Err(Error::server(op, ServerErrorKind::TooLarge));
            }
            data.extend_from_slice(&chunk);
        }
        Ok((status, data))
    }
}

/// `application/x-www-form-urlencoded` body builder. Values live in wiped buffers.
pub(crate) struct Form {
    pairs: Vec<(&'static str, Zeroizing<Vec<u8>>)>,
}

impl Form {
    pub(crate) fn new() -> Self {
        Form { pairs: Vec::new() }
    }

    /// Sets (or replaces) a field.
    pub(crate) fn set(&mut self, key: &'static str, value: &[u8]) {
        let v = Zeroizing::new(value.to_vec());
        if let Some(p) = self.pairs.iter_mut().find(|p| p.0 == key) {
            p.1 = v;
        } else {
            self.pairs.push((key, v));
        }
    }

    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        for (i, (k, v)) in self.pairs.iter().enumerate() {
            if i > 0 {
                out.push(b'&');
            }
            pct(&mut out, k.as_bytes());
            out.push(b'=');
            pct(&mut out, v);
        }
        out
    }
}

fn pct(out: &mut Vec<u8>, s: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &c in s {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => out.push(c),
            b' ' => out.push(b'+'),
            _ => {
                out.push(b'%');
                out.push(HEX[usize::from(c >> 4)]);
                out.push(HEX[usize::from(c & 15)]);
            }
        }
    }
}
