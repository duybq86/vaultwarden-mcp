//! Secret byte containers that are wiped on drop.

use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard};

use serde::{Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// A decrypted value. The buffer is zeroed when the value is dropped (the whole allocation, including spare
/// capacity). `Debug`, `Display` and `Serialize` print `[REDACTED]`, never the value; there is no way to
/// format the bytes by accident. Use [`Secret::expose`] where the value is really needed.
#[derive(Clone)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Takes ownership of `bytes` without copying.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Secret(Zeroizing::new(bytes))
    }

    /// Copies `bytes` into a new secret.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Secret(Zeroizing::new(bytes.to_vec()))
    }

    /// The value. The caller must not copy it into places that are not wiped.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The value as UTF-8 text, if it is valid UTF-8.
    #[must_use]
    pub fn expose_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True for an empty value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Zeroes the value now and makes it empty (it is also done on drop).
    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl From<Vec<u8>> for Secret {
    fn from(v: Vec<u8>) -> Self {
        Secret::new(v)
    }
}
impl From<String> for Secret {
    fn from(s: String) -> Self {
        Secret::new(s.into_bytes())
    }
}
impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret::from_slice(s.as_bytes())
    }
}
impl From<&[u8]> for Secret {
    fn from(s: &[u8]) -> Self {
        Secret::from_slice(s)
    }
}
impl From<Zeroizing<Vec<u8>>> for Secret {
    fn from(z: Zeroizing<Vec<u8>>) -> Self {
        Secret(z)
    }
}

impl PartialEq for Secret {
    /// Constant-time for values of the same length.
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}
impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}
impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str("[REDACTED]")
    }
}

/// A key or token held by a session. It can be wiped in place while other handles to it exist: after
/// [`KeyCell::wipe`] every byte is zero and [`KeyCell::bytes`] reports the cell as gone.
pub(crate) struct KeyCell {
    bytes: RwLock<Vec<u8>>,
    wiped: AtomicBool,
}

/// Borrowed view of a [`KeyCell`]; holds a read lock, so a concurrent wipe waits until it is dropped.
pub(crate) struct KeyRef<'a>(RwLockReadGuard<'a, Vec<u8>>);

impl Deref for KeyRef<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl KeyCell {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        KeyCell {
            bytes: RwLock::new(bytes),
            wiped: AtomicBool::new(false),
        }
    }

    /// `None` after the cell was wiped.
    pub(crate) fn bytes(&self) -> Option<KeyRef<'_>> {
        let g = self.bytes.read().unwrap_or_else(PoisonError::into_inner);
        if self.wiped.load(Ordering::Acquire) {
            None
        } else {
            Some(KeyRef(g))
        }
    }

    /// Zeroes the bytes in place (the length is kept, so the zeroing can be observed).
    pub(crate) fn wipe(&self) {
        let mut g = self.bytes.write().unwrap_or_else(PoisonError::into_inner);
        g.as_mut_slice().zeroize();
        self.wiped.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn is_all_zero_and_wiped(&self) -> bool {
        let g = self.bytes.read().unwrap_or_else(PoisonError::into_inner);
        self.wiped.load(Ordering::Acquire) && !g.is_empty() && g.iter().all(|b| *b == 0)
    }
}

impl Drop for KeyCell {
    fn drop(&mut self) {
        self.bytes
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .zeroize();
    }
}

impl fmt::Debug for KeyCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyCell([REDACTED])")
    }
}
