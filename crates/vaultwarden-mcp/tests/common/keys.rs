//! SSH keys and vault items for the tests, and a client of the SSH agent that can also do what `ssh` never does.

use signature::Signer as _;
use ssh_encoding::Encode as _;
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey, Signature};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use vwclient::testkit::Item;

pub fn make_key(a: Algorithm) -> PrivateKey {
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    PrivateKey::random(&mut rng, a).unwrap()
}

pub fn pem(k: &PrivateKey) -> String {
    k.to_openssh(LineEnding::LF).unwrap().to_string()
}

pub fn line(k: &PrivateKey) -> String {
    let k = PublicKey::from(k.public_key().key_data().clone());
    k.to_openssh().unwrap()
}

pub fn blob(k: &PrivateKey) -> Vec<u8> {
    k.public_key().key_data().encode_vec().unwrap()
}

/// An item as Bitwarden clients store it.
pub fn ssh_item(name: &str, private: &str, public: &str) -> Item {
    Item {
        kind: 5,
        name: name.into(),
        ssh_key: [private.into(), public.into(), "SHA256:made-up".into()],
        item_key: true,
        ..Item::default()
    }
}

pub fn note(name: &str, notes: &str) -> Item {
    Item {
        kind: 2,
        name: name.into(),
        notes: notes.into(),
        item_key: true,
        ..Item::default()
    }
}

pub fn string(out: &mut Vec<u8>, part: &[u8]) {
    out.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
    out.extend(part);
}

pub struct Client(pub UnixStream);

impl Client {
    pub async fn new(socket: &str) -> Self {
        Client(UnixStream::connect(socket).await.unwrap())
    }

    pub async fn ask(&mut self, message: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        string(&mut m, message);
        self.0.write_all(&m).await.unwrap();
        let n = self.0.read_u32().await.unwrap() as usize;
        let mut out = vec![0; n];
        self.0.read_exact(&mut out).await.unwrap();
        out
    }

    /// The public keys on offer.
    pub async fn keys(&mut self) -> Vec<Vec<u8>> {
        let a = self.ask(&[11]).await;
        assert_eq!(a[0], 12);
        let mut r = &a[5..];
        let mut next = || {
            let n = u32::from_be_bytes(r[..4].try_into().unwrap()) as usize;
            let v = r[4..4 + n].to_vec();
            r = &r[4 + n..];
            v
        };
        let n = u32::from_be_bytes(a[1..5].try_into().unwrap());
        (0..n)
            .map(|_| {
                let key = next();
                next(); // comment
                key
            })
            .collect()
    }

    pub async fn bind(
        &mut self,
        host: &PrivateKey,
        signer: &PrivateKey,
        id: &[u8],
        fwd: u8,
    ) -> bool {
        let mut m = vec![27];
        string(&mut m, b"session-bind@openssh.com");
        string(&mut m, &blob(host));
        string(&mut m, id);
        let s: Signature = signer.key_data().try_sign(id).unwrap();
        string(&mut m, &s.encode_vec().unwrap());
        m.push(fwd);
        let a = self.ask(&m).await;
        assert!(a == [6] || a == [5], "{a:?}");
        a == [6]
    }

    pub async fn sign(&mut self, key: &PrivateKey, data: &[u8], flags: u32) -> Option<Signature> {
        let mut m = vec![13];
        string(&mut m, &blob(key));
        string(&mut m, data);
        m.extend(flags.to_be_bytes());
        let a = self.ask(&m).await;
        if a == [5] {
            return None;
        }
        assert_eq!(a[0], 14);
        Some(Signature::try_from(&a[5..]).unwrap())
    }
}

/// The data of a sign-in; `host` for the variant that names the server.
pub fn sign_in(id: &[u8], key: &PrivateKey, algorithm: &str, host: Option<&PrivateKey>) -> Vec<u8> {
    let mut d = Vec::new();
    string(&mut d, id);
    d.push(50);
    string(&mut d, b"git");
    string(&mut d, b"ssh-connection");
    let method: &[u8] = match host {
        Some(_) => b"publickey-hostbound-v00@openssh.com",
        None => b"publickey",
    };
    string(&mut d, method);
    d.push(1);
    string(&mut d, algorithm.as_bytes());
    string(&mut d, &blob(key));
    if let Some(h) = host {
        string(&mut d, &blob(h));
    }
    d
}
