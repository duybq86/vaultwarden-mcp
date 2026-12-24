//! Certificate and private key from the notes of an item.

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::{PemObject as _, SectionKind};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

use crate::error::{AgentError, Result};

const BEGIN: &[u8] = b"-----BEGIN";

/// PEM texts of a certificate with its chain, and of its key.
#[derive(Debug)]
pub struct Pair {
    pub certificates: String,
    pub key: Zeroizing<String>,
}

fn pem(out: &mut String, label: &str, der: &[u8]) {
    use base64::Engine as _;
    let b = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    let mut rest = b.as_str();
    while !rest.is_empty() {
        let (line, more) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = more;
    }
    out.push_str(&format!("-----END {label}-----\n"));
}

impl Pair {
    /// Reads the notes: certificates, the one of the key first, and exactly one key, which has to belong to it. Only these are
    /// taken over. Text around them stays behind, but a PEM block of any other kind is an error.
    ///
    /// # Errors
    /// [`AgentError::BadTlsItem`].
    pub fn parse(notes: &[u8]) -> Result<Self> {
        let bad = AgentError::BadTlsItem;
        let mut certs = Vec::new();
        let mut blocks = 0;
        let mut key: Option<(&str, PrivateKeyDer<'static>)> = None;
        for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(notes) {
            let (kind, der) = section.map_err(|_| bad)?;
            blocks += 1;
            let found = match kind {
                SectionKind::Certificate => {
                    certs.push(CertificateDer::from(der));
                    continue;
                }
                SectionKind::PrivateKey => ("PRIVATE KEY", PrivateKeyDer::Pkcs8(der.into())),
                SectionKind::RsaPrivateKey => ("RSA PRIVATE KEY", PrivateKeyDer::Pkcs1(der.into())),
                SectionKind::EcPrivateKey => ("EC PRIVATE KEY", PrivateKeyDer::Sec1(der.into())),
                _ => return Err(bad),
            };
            if key.replace(found).is_some() {
                return Err(bad);
            }
        }
        let (label, key) = key.ok_or(bad)?;
        // the parser passes over blocks it does not know, such as an encrypted key
        let begins = notes.windows(BEGIN.len()).filter(|w| *w == BEGIN).count();
        // each one, not only the first: anything can be labelled as a certificate, also a key
        let real = |c| ParsedCertificate::try_from(c).is_ok();
        if certs.is_empty() || begins != blocks || !certs.iter().all(real) {
            return Err(bad);
        }
        let mut out = Pair {
            certificates: String::new(),
            key: Zeroizing::new(String::new()),
        };
        for c in &certs {
            pem(&mut out.certificates, "CERTIFICATE", c);
        }
        pem(&mut out.key, label, key.secret_der());
        CertifiedKey::from_der(certs, key, &default_provider())
            .and_then(|k| k.keys_match())
            .map_err(|_| bad)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_one_key_and_its_certificate() {
        let make = || rcgen::generate_simple_self_signed(vec!["a.test".into()]).unwrap();
        let (a, b) = (make(), make());
        let (cert, key) = (a.cert.pem(), a.signing_key.serialize_pem());
        let other = b.cert.pem();
        let lines = |s: &str| s.lines().map(str::to_owned).collect::<Vec<_>>();
        // with a chain, in any order of key and certificates, and with text around
        for notes in [
            format!("renew in May\n{cert}\n{other}{key}thanks"),
            format!("{key}\r\n{cert}{other}"),
        ] {
            let p = Pair::parse(notes.as_bytes()).unwrap();
            assert_eq!(lines(&p.certificates), lines(&format!("{cert}{other}")));
            assert_eq!(lines(&p.key), lines(&key));
        }
        let der = |label: &str| {
            let mut s = String::new();
            pem(&mut s, label, &a.signing_key.serialize_der());
            s
        };
        let encrypted = key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        for bad in [
            String::new(),
            cert.clone(),
            key.clone(),
            format!("{cert}{key}{key}"),
            format!("{cert}{encrypted}"),
            // more than what belongs there
            format!("{cert}{key}{encrypted}"),
            format!("{cert}{}{key}", der("EC PARAMETERS")),
            format!("{cert}{key}{}", der("PUBLIC KEY")),
            // a key with the label of a certificate, at each place
            format!("{cert}{}{key}", der("CERTIFICATE")),
            format!("{}{cert}{key}", der("CERTIFICATE")),
            format!("{cert}{key}{}", der("CERTIFICATE")),
            // the certificate of the key is not the first one
            format!("{other}{cert}{key}"),
            format!("{other}{key}"),
            // on one line, as in a custom field
            format!("{cert}{key}").replace('\n', " "),
            format!("{cert}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
            format!("{cert}{}", key.replace("-----END PRIVATE KEY-----", "")),
        ] {
            assert_eq!(
                Pair::parse(bad.as_bytes()).unwrap_err(),
                AgentError::BadTlsItem,
                "{bad}"
            );
        }
    }
}
