//! Encoders used both to build the scrub variants of a value and by the tools.
//!
//! They follow Go's `net/url` and `encoding/json` byte for byte, because the scrubber has to recognise what
//! servers echo back.

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 (standard or URL alphabet, with or without padding).
#[must_use]
pub fn base64(data: &[u8], url_alphabet: bool, pad: bool) -> String {
    let tbl = if url_alphabet { B64_URL } else { B64_STD };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for ch in data.chunks(3) {
        let n = (u32::from(ch[0]) << 16)
            | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
            | u32::from(*ch.get(2).unwrap_or(&0));
        out.push(tbl[(n >> 18) as usize & 63] as char);
        out.push(tbl[(n >> 12) as usize & 63] as char);
        if ch.len() > 1 {
            out.push(tbl[(n >> 6) as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
        if ch.len() > 2 {
            out.push(tbl[n as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

/// Standard base64 with padding.
#[must_use]
pub fn base64_std(data: &[u8]) -> String {
    base64(data, false, true)
}

/// Lower-case hex.
#[must_use]
pub fn hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    s
}

/// Percent-encodes every byte for which `keep` is false.
#[must_use]
pub fn pct_encode(s: &str, keep: fn(u8) -> bool, upper: bool) -> String {
    let digits: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(s.len() * 3);
    for &c in s.as_bytes() {
        if keep(c) {
            out.push(c as char);
        } else {
            out.push('%');
            out.push(digits[usize::from(c >> 4)] as char);
            out.push(digits[usize::from(c & 15)] as char);
        }
    }
    out
}

/// Characters left alone by JavaScript `encodeURIComponent`.
#[must_use]
pub fn is_unreserved_component(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&c)
}

/// Characters left alone by JavaScript `encodeURI`.
#[must_use]
pub fn is_unreserved_uri(c: u8) -> bool {
    is_unreserved_component(c) || b";,/?:@&=+$#".contains(&c)
}

fn is_go_unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-_.~".contains(&c)
}

/// Go `url.QueryEscape`: space becomes `+`.
#[must_use]
pub fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for &c in s.as_bytes() {
        if is_go_unreserved(c) {
            out.push(c as char);
        } else if c == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(b"0123456789ABCDEF"[usize::from(c >> 4)]));
            out.push(char::from(b"0123456789ABCDEF"[usize::from(c & 15)]));
        }
    }
    out
}

/// Go `url.PathEscape` (path segment mode).
#[must_use]
pub fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for &c in s.as_bytes() {
        let keep = is_go_unreserved(c) || b"$&+:=@".contains(&c);
        if keep {
            out.push(c as char);
        } else {
            out.push('%');
            out.push(char::from(b"0123456789ABCDEF"[usize::from(c >> 4)]));
            out.push(char::from(b"0123456789ABCDEF"[usize::from(c & 15)]));
        }
    }
    out
}

/// JSON string body (no quotes) as a server would emit it: `"` `\` and control characters escaped.
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut b = String::with_capacity(s.len() + 8);
    for r in s.chars() {
        match r {
            '"' => b.push_str("\\\""),
            '\\' => b.push_str("\\\\"),
            '\n' => b.push_str("\\n"),
            '\r' => b.push_str("\\r"),
            '\t' => b.push_str("\\t"),
            r if (r as u32) < 0x20 => {
                b.push_str("\\u00");
                b.push(char::from(b"0123456789abcdef"[(r as usize) >> 4]));
                b.push(char::from(b"0123456789abcdef"[(r as usize) & 15]));
            }
            r => b.push(r),
        }
    }
    b
}

/// JSON escaping in the style of Go `encoding/json`: `<`, `>` and `&` become `<`, `>`, `&`.
#[must_use]
pub fn json_escape_go(s: &str) -> String {
    json_escape(s)
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// JSON escaping in the style of `serde_json` (and most other encoders): only `"`, `\` and control characters;
/// control characters use the short forms (`\b`, `\f`) where they exist.
#[must_use]
pub fn json_escape_serde(s: &str) -> String {
    let mut b = String::with_capacity(s.len() + 8);
    for r in s.chars() {
        match r {
            '"' => b.push_str("\\\""),
            '\\' => b.push_str("\\\\"),
            '\n' => b.push_str("\\n"),
            '\r' => b.push_str("\\r"),
            '\t' => b.push_str("\\t"),
            '\u{8}' => b.push_str("\\b"),
            '\u{c}' => b.push_str("\\f"),
            r if (r as u32) < 0x20 => {
                b.push_str("\\u00");
                b.push(char::from(b"0123456789abcdef"[(r as usize) >> 4]));
                b.push(char::from(b"0123456789abcdef"[(r as usize) & 15]));
            }
            r => b.push(r),
        }
    }
    b
}

/// HTML escaping of `& < > " '`.
#[must_use]
pub fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// Reverses by characters.
#[must_use]
pub fn reverse_chars(s: &str) -> String {
    s.chars().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_vectors() {
        assert_eq!(base64_std(b""), "");
        assert_eq!(base64_std(b"f"), "Zg==");
        assert_eq!(base64_std(b"fo"), "Zm8=");
        assert_eq!(base64_std(b"foo"), "Zm9v");
        assert_eq!(base64(b"fo", false, false), "Zm8");
        assert_eq!(base64(&[0xfb, 0xff], true, true), "-_8=");
        assert_eq!(base64(&[0xfb, 0xff], false, true), "+/8=");
    }

    #[test]
    fn go_escapes() {
        assert_eq!(query_escape("a b&c/d~"), "a+b%26c%2Fd~");
        assert_eq!(path_escape("a b&c/d;"), "a%20b&c%2Fd%3B");
        assert_eq!(json_escape_go("<&>\""), "\\u003c\\u0026\\u003e\\\"");
        assert_eq!(pct_encode("a b'", is_unreserved_component, true), "a%20b'");
    }
}
