//! What every HTTP client here that carries a secret has in common.

use std::time::Duration;

use zeroize::Zeroizing;

const CONNECT: Duration = Duration::from_secs(10);

/// A client that follows no redirect, repeats nothing, uses no proxy, and has a connection of its own for each request.
pub(crate) fn strict() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
        .http1_only()
        .no_proxy()
        .referer(false)
        .connect_timeout(CONNECT)
        .user_agent(concat!("vaultwarden-mcp/", env!("CARGO_PKG_VERSION")))
}

/// Owner of a body that is wiped when the last handle to it goes away.
pub(crate) struct Wiped(pub Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Wiped {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Whether a request failed because the certificate of the other side was not accepted.
pub(crate) fn refused_certificate(e: &(dyn std::error::Error + 'static)) -> bool {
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
