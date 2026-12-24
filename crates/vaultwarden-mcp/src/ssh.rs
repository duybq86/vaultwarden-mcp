//! An SSH agent that signs one thing only: the sign-in of a session at a server the rule of the key lists.
//!
//! The messages are those of RFC 9987 and of `PROTOCOL.agent` of OpenSSH. Three kinds are answered: the list of keys, a request
//! to sign, and the binding of the connection to a session.

use std::sync::Arc;
use std::time::Duration;

use signature::{Signer as _, Verifier as _};
use ssh_encoding::{Decode as _, Decoder, Encode as _};
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey, Signature};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use crate::error::{AgentError, Result};
use crate::guard::Guard;
use crate::service::Service;

const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;

const MAX_MESSAGE: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 16;
/// How long a client may stay silent: before its first message, which `ssh` sends at once, and later, while the server
/// thinks. `ssh` closes its connection when the sign-in is over.
const FIRST: Duration = Duration::from_secs(5);
const SILENCE: Duration = Duration::from_secs(30);

/// Why a signature was refused. For the log: a client only learns that it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The connection is not bound to a session, or not in the way this agent wants.
    NotBound,
    /// No rule offers this key.
    NotAllowed,
    /// The rule of the key does not list the server.
    HostNotListed,
    /// The data is not a sign-in with this key in the session of the connection.
    NotASignIn,
    /// An RSA signature with SHA-1.
    Sha1,
    Other(AgentError),
}

impl Refusal {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::NotBound => "not_bound",
            Self::NotAllowed => "not_allowed",
            Self::HostNotListed => "host_not_listed",
            Self::NotASignIn => "not_a_sign_in",
            Self::Sha1 => "sha1_refused",
            Self::Other(e) => e.code(),
        }
    }
}

impl From<AgentError> for Refusal {
    fn from(e: AgentError) -> Self {
        Refusal::Other(e)
    }
}

/// A server key from the configuration: one line as in `known_hosts` or `authorized_keys`, without the host name.
#[must_use]
pub fn host_key(line: &str) -> Option<KeyData> {
    let k = PublicKey::from_openssh(line).ok()?;
    let known = match k.algorithm() {
        Algorithm::Ed25519 | Algorithm::Rsa { .. } => true,
        Algorithm::Ecdsa { curve } => curve == ssh_key::EcdsaCurve::NistP256,
        _ => false,
    };
    known.then(|| k.key_data().clone())
}

/// A public key that belongs to a private one of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    key: KeyData,
    /// The key as it is in messages.
    pub blob: Vec<u8>,
}

impl Public {
    /// The key as one line, without a comment.
    ///
    /// # Errors
    /// [`AgentError::UnsupportedSshKey`].
    pub fn line(&self) -> Result<String> {
        PublicKey::from(self.key.clone())
            .to_openssh()
            .map_err(|_| AgentError::UnsupportedSshKey)
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.key)
    }

    /// The signature algorithm that the flags of a request ask for.
    fn algorithm(&self, flags: u32) -> std::result::Result<Algorithm, Refusal> {
        if self.key.algorithm() == Algorithm::Ed25519 {
            return Ok(Algorithm::Ed25519);
        }
        let hash = match flags {
            2 => HashAlg::Sha256,
            4 => HashAlg::Sha512,
            _ => return Err(Refusal::Sha1),
        };
        Ok(Algorithm::Rsa { hash: Some(hash) })
    }
}

/// A private key of an item.
pub struct Key(PrivateKey);

/// The exact length of an RSA key. The library rounds it up to bytes.
fn bits(k: &ssh_key::private::RsaKeypair) -> usize {
    let n = k.public().n().as_bytes();
    n.first()
        .map_or(0, |b| n.len() * 8 - b.leading_zeros() as usize)
}

impl Key {
    /// Reads a key in OpenSSH format.
    ///
    /// # Errors
    /// [`AgentError::UnsupportedSshKey`] for anything but Ed25519 and RSA with 2048 to 8192 bits, and with a passphrase.
    pub fn read(pem: &[u8]) -> Result<Self> {
        let no = AgentError::UnsupportedSshKey;
        let stored = PrivateKey::from_openssh(pem.trim_ascii()).map_err(|_| no)?;
        let ok = match stored.key_data() {
            ssh_key::private::KeypairData::Ed25519(_) => true,
            ssh_key::private::KeypairData::Rsa(k) => (2048..=8192).contains(&bits(k)),
            _ => false,
        };
        ok.then_some(Key(stored)).ok_or(no)
    }

    /// Its public key. The file holds that twice, and nothing says that either belongs to the private one. A signature does, which
    /// takes a while with RSA.
    ///
    /// # Errors
    /// [`AgentError::UnsupportedSshKey`].
    pub fn public(&self) -> Result<Public> {
        let no = AgentError::UnsupportedSshKey;
        let key = self.0.public_key().key_data();
        let probe = b"vaultwarden-mcp key check";
        let signed: Signature = self.0.key_data().try_sign(probe).map_err(|_| no)?;
        key.verify(probe, &signed).map_err(|_| no)?;
        Ok(Public {
            key: key.clone(),
            blob: key.encode_vec().map_err(|_| no)?,
        })
    }

    /// The signature as it is in messages.
    #[must_use]
    pub fn sign(&self, algorithm: &Algorithm, data: &[u8]) -> Option<Vec<u8>> {
        let signature: Option<Signature> = match (self.0.key_data(), algorithm) {
            (ssh_key::private::KeypairData::Rsa(k), Algorithm::Rsa { hash: Some(h) }) => {
                (k, Some(*h)).try_sign(data).ok()
            }
            (k, _) => k.try_sign(data).ok(),
        };
        signature?.encode_vec().ok()
    }
}

/// SHA-256 fingerprint, as `ssh-keygen -l` shows it.
#[must_use]
pub fn fingerprint(k: &KeyData) -> String {
    k.fingerprint(HashAlg::Sha256).to_string()
}

/// The session a connection is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub host: KeyData,
    host_blob: Vec<u8>,
    id: Vec<u8>,
}

impl Session {
    /// Reads a binding and checks that the server signed the session. `None` also for a forwarded connection.
    fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Decoder::from_bytes(body).ok()?;
        let host_blob = r.read_string_bytes_ref().ok()?;
        let id = r.read_string_bytes_ref().ok()?;
        let signature = r.read_string_bytes_ref().ok()?;
        let forwarding = u8::decode(&mut r).ok()?;
        if !r.is_finished() || forwarding != 0 || id.is_empty() {
            return None;
        }
        let mut h = Decoder::from_bytes(host_blob).ok()?;
        let host = KeyData::decode(&mut h).ok()?;
        let signature = Signature::try_from(signature).ok()?;
        if !h.is_finished() || host.verify(id, &signature).is_err() {
            return None;
        }
        Some(Session {
            host,
            host_blob: host_blob.to_vec(),
            id: id.to_vec(),
        })
    }

    /// Whether the data is the sign-in with this key and algorithm in this session (RFC 4252, section 7).
    fn is_sign_in(&self, data: &[u8], key: &[u8], algorithm: &str) -> bool {
        let read = || -> ssh_encoding::Result<bool> {
            let mut r = Decoder::from_bytes(data)?;
            let session = r.read_string_bytes_ref()?;
            let kind = u8::decode(&mut r)?;
            let _user = r.read_string_bytes_ref()?;
            let service = r.read_string_bytes_ref()?;
            let method = r.read_string_bytes_ref()?;
            let signed = u8::decode(&mut r)?;
            let named = r.read_string_bytes_ref()?;
            let blob = r.read_string_bytes_ref()?;
            let host_fits = match method {
                b"publickey" => true,
                b"publickey-hostbound-v00@openssh.com" => {
                    r.read_string_bytes_ref()? == self.host_blob
                }
                _ => false,
            };
            Ok(r.is_finished()
                && session == self.id
                && kind == 50
                && service == b"ssh-connection"
                && signed == 1
                && named == algorithm.as_bytes()
                && blob == key
                && host_fits)
        };
        read().unwrap_or(false)
    }
}

/// What a client has shown about its connection.
#[derive(Debug, Default)]
enum Binding {
    #[default]
    None,
    To(Session),
    /// A binding failed, came twice or was for forwarding. This does not change any more.
    Refused,
}

/// A request to sign.
pub struct Request<'a> {
    pub key: &'a [u8],
    pub data: &'a [u8],
    flags: u32,
}

impl<'a> Request<'a> {
    fn parse(body: &'a [u8]) -> Option<Self> {
        let mut r = Decoder::from_bytes(body).ok()?;
        let key = r.read_string_bytes_ref().ok()?;
        let data = r.read_string_bytes_ref().ok()?;
        let flags = u32::decode(&mut r).ok()?;
        r.is_finished().then_some(Request { key, data, flags })
    }

    /// Checks the request against the session, and returns the algorithm to sign with.
    ///
    /// # Errors
    /// [`Refusal::Sha1`], [`Refusal::NotASignIn`].
    pub fn check(
        &self,
        key: &Public,
        session: &Session,
    ) -> std::result::Result<Algorithm, Refusal> {
        let algorithm = key.algorithm(self.flags)?;
        if key.blob != self.key || !session.is_sign_in(self.data, self.key, algorithm.as_str()) {
            return Err(Refusal::NotASignIn);
        }
        Ok(algorithm)
    }
}

fn put(out: &mut Vec<u8>, part: &[u8]) {
    out.extend(u32::try_from(part.len()).unwrap_or(0).to_be_bytes());
    out.extend(part);
}

/// Answers one message.
async fn answer(service: &Service, binding: &mut Binding, message: &[u8]) -> Vec<u8> {
    let failed = vec![FAILURE];
    let Some((kind, body)) = message.split_first() else {
        return failed;
    };
    match *kind {
        REQUEST_IDENTITIES if body.is_empty() => {
            let keys = match binding {
                Binding::None => service.ssh_offers(None).await,
                Binding::To(s) => service.ssh_offers(Some(s)).await,
                Binding::Refused => Ok(Vec::new()),
            };
            let Ok(keys) = keys else {
                return failed;
            };
            let mut out = vec![IDENTITIES_ANSWER];
            out.extend(u32::try_from(keys.len()).unwrap_or(0).to_be_bytes());
            for (item, blob) in keys {
                put(&mut out, &blob);
                put(&mut out, item.as_bytes());
            }
            out
        }
        SIGN_REQUEST => {
            let Some(request) = Request::parse(body) else {
                refused_unread("malformed");
                return failed;
            };
            let session = match binding {
                Binding::To(s) => Some(&*s),
                _ => None,
            };
            match service.ssh_sign(&request, session).await {
                Some(signature) => {
                    let mut out = vec![SIGN_RESPONSE];
                    put(&mut out, &signature);
                    out
                }
                None => failed,
            }
        }
        EXTENSION => {
            const BIND: &[u8] = b"\0\0\0\x18session-bind@openssh.com";
            let Some(body) = body.strip_prefix(BIND) else {
                return failed;
            };
            *binding = match (&*binding, Session::parse(body)) {
                (Binding::None, Some(s)) => Binding::To(s),
                _ => Binding::Refused,
            };
            match binding {
                Binding::To(_) => vec![SUCCESS],
                _ => failed,
            }
        }
        _ => failed,
    }
}

/// The log line of a request that could not be read.
fn refused_unread(result: &str) {
    Guard::new().log(
        "ssh_sign",
        serde_json::json!({"item": null, "result": result}),
    );
}

async fn connection(service: &Service, mut stream: UnixStream) -> std::io::Result<()> {
    let mut binding = Binding::None;
    let mut patience = FIRST;
    loop {
        let read = async {
            let n = stream.read_u32().await? as usize;
            if n == 0 || n > MAX_MESSAGE {
                refused_unread("bad_length"); // whatever was asked
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let mut message = vec![0; n];
            stream.read_exact(&mut message).await?;
            Ok::<_, std::io::Error>(message)
        };
        let message = tokio::time::timeout(patience, read).await??;
        patience = SILENCE;
        let mut out = Vec::new();
        put(&mut out, &answer(service, &mut binding, &message).await);
        tokio::time::timeout(SILENCE, stream.write_all(&out)).await??;
    }
}

/// Answers clients until it is dropped.
pub async fn serve(service: Arc<Service>, listener: UnixListener) {
    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(place) = Arc::clone(&places).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            // out of file handles, for example
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            let _ = connection(&service, stream).await;
            drop(place);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::LineEnding;
    use ssh_key::private::RsaKeypair;

    #[test]
    fn rsa_keys_have_at_least_2048_bits() {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        for (size, good) in [(2041, false), (2047, false), (2048, true)] {
            let k = RsaKeypair::random(&mut rng, size).unwrap();
            assert_eq!(bits(&k), size);
            let pem = PrivateKey::from(k).to_openssh(LineEnding::LF).unwrap();
            assert_eq!(Key::read(pem.as_bytes()).is_ok(), good, "{size}");
        }
    }
}
