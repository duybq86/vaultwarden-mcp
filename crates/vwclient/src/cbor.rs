//! The part of CBOR (RFC 8949) that the version 2 encryption of Bitwarden uses. Strict: a value has to be the whole input, lengths
//! have to be written out, and what is not needed here (tags, floating point numbers, undefined) is refused.
//!
//! A parsed value borrows its bytes and texts from the input, so a secret inside is never copied.

use crate::error::{Error, Result};

/// Nothing that is read here is nested deeper than an item: item, type, list of passkeys, passkey, value.
const DEPTH: u8 = 8;

/// No map that is read here has more entries. Looking for equal keys takes long in a big one.
const ENTRIES: u64 = 64;

/// Nor has a list more elements: the fields, addresses and passkeys of an item.
const ELEMENTS: u64 = 1000;

/// All values of one input together. A value takes many times the memory of the one byte that it may be in the input.
const VALUES: u32 = 20_000;

const BAD: Error = Error::Decrypt("bad cbor");

/// It has no `Debug`, and [`Map`] neither: the content can be secret.
#[derive(PartialEq, Eq)]
pub(crate) enum Value<'a> {
    Int(i128),
    Bytes(&'a [u8]),
    Text(&'a str),
    List(Vec<Value<'a>>),
    Map(Map<'a>),
    Bool(bool),
    Null,
}

/// A map without two equal keys.
#[derive(PartialEq, Eq)]
pub(crate) struct Map<'a>(Vec<(Value<'a>, Value<'a>)>);

impl<'a> Value<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self> {
        let (mut rest, mut left) = (data, VALUES);
        let v = value(&mut rest, DEPTH, &mut left)?;
        if rest.is_empty() { Ok(v) } else { Err(BAD) }
    }

    /// The input as one map.
    pub(crate) fn parse_map(data: &'a [u8]) -> Result<Map<'a>> {
        match Self::parse(data)? {
            Value::Map(m) => Ok(m),
            _ => Err(BAD),
        }
    }

    pub(crate) fn int(&self) -> Option<i128> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn bytes(&self) -> Option<&'a [u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub(crate) fn text(&self) -> Option<&'a str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub(crate) fn list(&self) -> Option<&[Value<'a>]> {
        match self {
            Value::List(l) => Some(l),
            _ => None,
        }
    }

    pub(crate) fn map(&self) -> Option<&Map<'a>> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }
}

impl<'a> Map<'a> {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// The value with this number.
    pub(crate) fn at(&self, label: i128) -> Option<&Value<'a>> {
        self.find(&Value::Int(label))
    }

    /// The value with this name.
    pub(crate) fn get(&self, name: &str) -> Option<&Value<'a>> {
        self.0
            .iter()
            .find(|(k, _)| k.text() == Some(name))
            .map(|(_, v)| v)
    }

    fn find(&self, key: &Value<'_>) -> Option<&Value<'a>> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

fn take<'a>(rest: &mut &'a [u8], n: u64) -> Result<&'a [u8]> {
    let n = usize::try_from(n).map_err(|_| BAD)?;
    let (out, r) = rest.split_at_checked(n).ok_or(BAD)?;
    *rest = r;
    Ok(out)
}

/// `left` is how many values the input may still have.
fn value<'a>(rest: &mut &'a [u8], depth: u8, left: &mut u32) -> Result<Value<'a>> {
    *left = left.checked_sub(1).ok_or(BAD)?;
    let depth = depth.checked_sub(1).ok_or(BAD)?;
    let first = take(rest, 1)?[0];
    let (major, low) = (first >> 5, first & 0x1f);
    if major == 7 {
        return match low {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            _ => Err(BAD),
        };
    }
    let n = match low {
        0..=23 => u64::from(low),
        24..=27 => take(rest, 1 << (low - 24))?
            .iter()
            .fold(0, |n, b| n << 8 | u64::from(*b)),
        _ => return Err(BAD),
    };
    Ok(match major {
        0 => Value::Int(i128::from(n)),
        1 => Value::Int(-1 - i128::from(n)),
        2 => Value::Bytes(take(rest, n)?),
        3 => Value::Text(std::str::from_utf8(take(rest, n)?).map_err(|_| BAD)?),
        4 if n <= ELEMENTS => {
            let mut out = Vec::new();
            for _ in 0..n {
                out.push(value(rest, depth, left)?);
            }
            Value::List(out)
        }
        5 if n <= ENTRIES => {
            let mut out = Map(Vec::new());
            for _ in 0..n {
                let k = value(rest, depth, left)?;
                if !matches!(k, Value::Int(_) | Value::Text(_)) || out.find(&k).is_some() {
                    return Err(BAD);
                }
                let v = value(rest, depth, left)?;
                out.0.push((k, v));
            }
            Value::Map(out)
        }
        _ => return Err(BAD),
    })
}

/// Appends the head of a value: its kind and its number or length.
pub(crate) fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let b = n.to_be_bytes();
    let (low, len) = match n {
        0..=23 => return out.push(major << 5 | b[7]),
        24..=0xff => (24, 1),
        0x100..=0xffff => (25, 2),
        0x1_0000..=0xffff_ffff => (26, 4),
        _ => (27, 8),
    };
    out.push(major << 5 | low);
    out.extend_from_slice(&b[8 - len..]);
}

/// Appends a byte string.
pub(crate) fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}

/// Appends a text.
pub(crate) fn put_text(out: &mut Vec<u8>, s: &str) {
    head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list with `n` elements of these bytes.
    fn list(n: u64, element: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        head(&mut out, 4, n);
        (0..n).for_each(|_| out.extend_from_slice(element));
        out
    }

    #[test]
    fn a_big_input_is_refused() {
        let ok = |b: &[u8]| Value::parse(b).is_ok();
        assert!(ok(&list(ELEMENTS, &[0])));
        assert!(!ok(&list(ELEMENTS + 1, &[0])));
        // lists in a list: each one is small enough, and all together count
        let inner = list(ELEMENTS - 1, &[0]);
        let most = u64::from(VALUES) / ELEMENTS;
        assert!(ok(&list(most - 1, &inner)));
        assert!(!ok(&list(most, &inner)));
        // so do the entries of maps
        let mut entries = vec![0xa2];
        entries.extend([0, 0, 1, 0]); // five values
        assert!(ok(&list(9, &list(400, &entries))));
        assert!(!ok(&list(10, &list(400, &entries))));
        // a length that is only claimed
        assert!(!ok(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]));
    }
}
