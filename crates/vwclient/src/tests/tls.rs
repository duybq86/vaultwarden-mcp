//! TLS: a custom root certificate is trusted, an unknown one is not. Certificates are generated per run.

use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;

use super::kit::*;
use crate::{Client, Config, Credentials, Error, ServerErrorKind};

struct Ca {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn new_ca(name: &str) -> Ca {
    let key = KeyPair::generate().expect("ca key");
    let mut params = CertificateParams::new(Vec::new()).expect("params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let cert = params.self_signed(&key).expect("self-signed");
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

fn acceptor_signed_by(ca: &Ca) -> tokio_rustls::TlsAcceptor {
    let key = KeyPair::generate().expect("server key");
    let mut params = CertificateParams::new(Vec::new()).expect("params");
    params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().expect("ip"))];
    params
        .distinguished_name
        .push(DnType::CommonName, "vwclient test server");
    let cert = params.signed_by(&key, &ca.issuer).expect("signed");
    let chain = vec![CertificateDer::from(cert.der().to_vec())];
    let pk = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(chain, pk)
    .expect("server config");
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

/// A server that answers prelogin and rejects the login: reaching `AuthFailed` proves the TLS exchange worked.
async fn https_server(ca: &Ca) -> Server {
    Server::start_with(Some(acceptor_signed_by(ca)), |r| {
        if r.path.ends_with("/prelogin") {
            Resp::json(200, &json!({"kdf": 0, "kdfIterations": 5000}))
        } else {
            Resp::json(400, &json!({"error": "invalid_grant", "error_description": "invalid_username_or_password"}))
        }
    })
    .await
}

fn creds() -> Credentials {
    Credentials::new("tls@example.test", "pw")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_root_certificate() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = new_ca("vwclient test CA");
    let other = new_ca("some other CA");
    let srv = https_server(&ca).await;

    // trusted through root_ca_pem: the exchange completes and the login is refused by the application
    let mut cfg = Config::new(srv.url.clone());
    cfg.allow_weak_kdf = true;
    cfg.root_ca_pem = Some(ca.pem.clone().into_bytes());
    let c = Client::new(cfg).expect("client");
    assert!(
        matches!(c.unlock(creds()).await, Err(Error::AuthFailed)),
        "trusted CA"
    );

    // not configured: the certificate chain is rejected (a transport failure, no details)
    let c = Client::new(Config::new(srv.url.clone())).expect("client");
    let err = c.unlock(creds()).await.expect_err("untrusted");
    assert!(
        matches!(&err, Error::Server(s) if s.kind == ServerErrorKind::Transport),
        "{err:?}"
    );

    // a different CA does not vouch for this server
    let mut cfg = Config::new(srv.url.clone());
    cfg.allow_weak_kdf = true;
    cfg.root_ca_pem = Some(other.pem.into_bytes());
    let c = Client::new(cfg).expect("client");
    let err = c.unlock(creds()).await.expect_err("wrong CA");
    assert!(
        matches!(&err, Error::Server(s) if s.kind == ServerErrorKind::Transport),
        "{err:?}"
    );

    // verification can be switched off for tests only
    let mut cfg = Config::new(srv.url.clone());
    cfg.allow_weak_kdf = true;
    cfg.insecure_skip_verify = true;
    let c = Client::new(cfg).expect("client");
    assert!(
        matches!(c.unlock(creds()).await, Err(Error::AuthFailed)),
        "insecure_skip_verify"
    );
}
