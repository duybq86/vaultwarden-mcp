// Changed for Vaultwarden MCP in 2026 (see NOTICE): unused method removed.

//! Output scrubbing: removes secret values, and their common encodings, from text.
//!
//! Every registered value is expanded into about 40 byte patterns (base64, hex, URL forms, reversed, case
//! variants, JSON/HTML escapes, ...). All patterns of all values go into one Aho-Corasick automaton. Values of
//! at least 8 characters are also searched "fuzzily": the characters of the value with 0 to 3 separators
//! between neighbours (agents like to echo a token spaced out or split in blocks). Overlapping hits merge into
//! one mask `[REDACTED:record:field]`.
//!
//! The set of values lives for the whole session: a value used in one call is scrubbed in all later ones.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use aho_corasick::AhoCorasick;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::encode::{
    base64, hex, html_escape, is_unreserved_component, is_unreserved_uri, json_escape,
    json_escape_go, json_escape_serde, path_escape, pct_encode, query_escape, reverse_chars,
};

/// Values shorter than this are not scrubbed: too many false hits.
pub const MIN_SCRUB_LEN: usize = 4;

/// Fuzzy search applies to values of at least this many characters.
const FUZZY_MIN_CHARS: usize = 8;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Span {
    pub start: usize,
    pub end: usize,
    pub label: usize,
}

struct Entry {
    label: String,
    value: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct State {
    seen: HashSet<[u8; 32]>,
    order: Vec<Entry>,
}

struct FuzzyPat {
    runes: Vec<char>,
    label: usize,
}

impl Drop for FuzzyPat {
    fn drop(&mut self) {
        self.runes.zeroize();
    }
}

pub(crate) struct ScrubSet {
    ac: AhoCorasick,
    pat_label: Vec<usize>,
    labels: Vec<String>,
    fuzzy: Vec<FuzzyPat>,
    max_span: usize,
}

/// Session-wide set of secret values and the logic to cut them out of text.
#[derive(Default)]
pub struct Scrubber {
    state: Mutex<State>,
    set: RwLock<Option<Arc<ScrubSet>>>,
}

impl Scrubber {
    /// An empty scrubber.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a value (a copy is kept and wiped by [`Scrubber::wipe`] or on drop). Returns false if the value
    /// is shorter than [`MIN_SCRUB_LEN`].
    pub fn add(&self, value: &[u8], label: &str) -> bool {
        if value.len() < MIN_SCRUB_LEN {
            return false;
        }
        let h: [u8; 32] = Sha256::digest(value).into();
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !st.seen.insert(h) {
            return true;
        }
        st.order.push(Entry {
            label: label.to_string(),
            value: Zeroizing::new(value.to_vec()),
        });
        let set = build_set(&st.order);
        *self.set.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(set));
        true
    }

    /// True if there is anything to scrub.
    #[must_use]
    pub fn active(&self) -> bool {
        self.set
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Wipes all values and tables.
    pub fn wipe(&self) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.order.clear(); // Zeroizing wipes on drop
        st.seen.clear();
        *self.set.write().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn current(&self) -> Option<Arc<ScrubSet>> {
        self.set
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn spans(&self, text: &[u8]) -> (Vec<Span>, Option<Arc<ScrubSet>>) {
        let Some(set) = self.current() else {
            return (Vec::new(), None);
        };
        if text.is_empty() {
            return (Vec::new(), Some(set));
        }
        let mut sp: Vec<Span> = set
            .ac
            .find_overlapping_iter(text)
            .map(|m| Span {
                start: m.start(),
                end: m.end(),
                label: set.pat_label[m.pattern().as_usize()],
            })
            .collect();
        for f in &set.fuzzy {
            fuzzy_scan(text, f, &mut sp);
        }
        (merge_spans(sp), Some(set))
    }

    /// Replaces values with `[REDACTED:record:field]`. If nothing is found the input is returned as is.
    #[must_use]
    pub fn scrub<'a>(&self, text: &'a [u8]) -> Cow<'a, [u8]> {
        let (sp, set) = self.spans(text);
        match (sp.is_empty(), set) {
            (false, Some(set)) => Cow::Owned(apply_spans(text, &sp, &set)),
            _ => Cow::Borrowed(text),
        }
    }

    /// [`Scrubber::scrub`] for text.
    #[must_use]
    pub fn scrub_string(&self, t: &str) -> String {
        if t.is_empty() || !self.active() {
            return t.to_string();
        }
        match self.scrub(t.as_bytes()) {
            Cow::Borrowed(_) => t.to_string(),
            Cow::Owned(b) => String::from_utf8_lossy(&b).into_owned(),
        }
    }

    /// True if the text holds a value or one of its encodings.
    #[must_use]
    pub fn contains(&self, text: &[u8]) -> bool {
        !self.spans(text).0.is_empty()
    }

    /// A stream scrubber for chunked data (stderr of a child).
    #[must_use]
    pub fn new_stream(self: &Arc<Self>) -> Stream {
        Stream {
            s: Arc::clone(self),
            buf: Vec::new(),
        }
    }
}

fn build_set(entries: &[Entry]) -> ScrubSet {
    let mut pats: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut pat_label = Vec::new();
    let mut labels = Vec::new();
    let mut fuzzy = Vec::new();
    let mut max_span = 0usize;
    for (i, e) in entries.iter().enumerate() {
        labels.push(e.label.clone());
        for v in variants(&e.value) {
            max_span = max_span.max(v.len());
            pats.push(Zeroizing::new(v));
            pat_label.push(i);
        }
        let text = String::from_utf8_lossy(&e.value);
        let runes: Vec<char> = text.chars().collect();
        if runes.len() >= FUZZY_MIN_CHARS {
            max_span = max_span.max(e.value.len() + runes.len() * 6);
            fuzzy.push(FuzzyPat { runes, label: i });
        }
    }
    // Only fails for absurd pattern counts; the message carries no pattern.
    let ac = AhoCorasick::new(pats.iter().map(|p| p.as_slice())).expect("aho-corasick automaton");
    ScrubSet {
        ac,
        pat_label,
        labels,
        fuzzy,
        max_span,
    }
}

fn merge_spans(mut sp: Vec<Span>) -> Vec<Span> {
    if sp.len() < 2 {
        return sp;
    }
    sp.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(b.end.cmp(&a.end))
            .then(a.label.cmp(&b.label))
    });
    let mut out: Vec<Span> = Vec::with_capacity(sp.len());
    for s in sp {
        match out.last_mut() {
            Some(last) if s.start < last.end => {
                if s.end > last.end {
                    last.end = s.end;
                }
            }
            _ => out.push(s),
        }
    }
    out
}

fn apply_spans(text: &[u8], sp: &[Span], set: &ScrubSet) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut last = 0;
    for x in sp {
        out.extend_from_slice(&text[last..x.start]);
        out.extend_from_slice(b"[REDACTED:");
        out.extend_from_slice(set.labels[x.label].as_bytes());
        out.push(b']');
        last = x.end;
    }
    out.extend_from_slice(&text[last..]);
    out
}

// ---- fuzzy matching: characters of the value with 0..3 separators between them ----

fn sep_len(text: &[u8], p: usize) -> usize {
    match text.get(p) {
        Some(
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | b'-' | b'_' | b'.' | b',' | b':' | b';'
            | b'|' | b'/',
        ) => 1,
        Some(b'\\') if matches!(text.get(p + 1), Some(b'n' | b'r' | b't')) => 2,
        _ => 0,
    }
}

fn decode_rune(b: &[u8]) -> (char, usize) {
    let first = b[0];
    if first < 0x80 {
        return (char::from(first), 1);
    }
    let n = match first {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return ('\u{FFFD}', 1),
    };
    match b
        .get(..n)
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.chars().next())
    {
        Some(c) => (c, n),
        None => ('\u{FFFD}', 1),
    }
}

fn lower1(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

fn fold_eq(a: char, b: char) -> bool {
    a == b || lower1(a) == lower1(b)
}

fn fuzzy_scan(text: &[u8], f: &FuzzyPat, out: &mut Vec<Span>) {
    let first = f.runes[0];
    let first_ascii_lower = first.is_ascii().then(|| first.to_ascii_lowercase() as u8);
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        let (matches_first, sz) = match first_ascii_lower {
            Some(fl) if c < 0x80 => (c.to_ascii_lowercase() == fl, 1),
            _ => {
                let (r, sz) = decode_rune(&text[i..]);
                (fold_eq(r, first), sz)
            }
        };
        if !matches_first {
            i += sz;
            continue;
        }
        if let Some(end) = fuzzy_match(text, i + sz, &f.runes) {
            out.push(Span {
                start: i,
                end,
                label: f.label,
            });
            i = end;
            continue;
        }
        i += sz;
    }
}

fn fuzzy_match(text: &[u8], mut q: usize, rs: &[char]) -> Option<usize> {
    for &want in &rs[1..] {
        let mut matched = false;
        let mut pos = q;
        for _ in 0..=3 {
            if pos < text.len() {
                let (r, sz) = decode_rune(&text[pos..]);
                if fold_eq(r, want) {
                    q = pos + sz;
                    matched = true;
                    break;
                }
            }
            let n = sep_len(text, pos);
            if n == 0 {
                break;
            }
            pos += n;
        }
        if !matched {
            return None;
        }
    }
    Some(q)
}

// ---- value variants ----

fn variants(val: &[u8]) -> Vec<Vec<u8>> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut add = |b: Vec<u8>| {
        if b.len() >= MIN_SCRUB_LEN && !seen.contains(&b) {
            seen.insert(b.clone());
            out.push(b);
        }
    };
    let text = String::from_utf8_lossy(val);
    let v: &str = &text;

    add(val.to_vec());
    add(reverse_chars(v).into_bytes());
    add(v.to_lowercase().into_bytes());
    add(v.to_uppercase().into_bytes());

    let comp = pct_encode(v, is_unreserved_component, true);
    add(comp.clone().into_bytes());
    add(pct_encode(v, is_unreserved_component, false).into_bytes());
    add(comp.replace("%20", "+").into_bytes());
    add(pct_encode(v, is_unreserved_uri, true).into_bytes());
    add(pct_encode(v, is_unreserved_uri, false).into_bytes());
    add(query_escape(v).into_bytes());
    add(path_escape(v).into_bytes());
    add(hex(val).into_bytes());
    add(hex(val).to_uppercase().into_bytes());
    add(json_escape(v).into_bytes());
    add(json_escape_serde(v).into_bytes());
    add(html_escape(v).into_bytes());
    add(json_escape_go(v).into_bytes());
    add(v.replace('\\', "\\\\").replace('\'', "\\'").into_bytes());

    // base64 of the value embedded after 0..2 unknown bytes: keep only the fully determined characters
    for pad in 0..3usize {
        let mut full = vec![b'A'; pad];
        full.extend_from_slice(val);
        for (url, padded) in [(false, true), (true, true), (false, false), (true, false)] {
            let s = base64(&full, url, padded);
            let lo = if pad > 0 { 4 } else { 0 };
            let hi = ((pad + val.len()) / 3 * 4).min(s.len());
            if lo < hi && hi - lo >= 6 {
                add(s.as_bytes()[lo..hi].to_vec());
            }
        }
        full.zeroize();
    }
    for (url, padded) in [(false, true), (true, true), (false, false), (true, false)] {
        add(base64(val, url, padded).into_bytes());
    }
    out
}

// ---- stream scrubbing: chunk boundaries ----

/// Scrubs data that arrives in pieces. Complete lines go out at once; an unfinished last line is held back (up
/// to the longest possible match) so that a value cut by a chunk boundary cannot slip through. `flush` releases
/// the rest.
pub struct Stream {
    s: Arc<Scrubber>,
    buf: Vec<u8>,
}

impl Stream {
    /// Feeds a chunk; returns what is safe to emit now.
    pub fn write(&mut self, p: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(p);
        let window = self.s.current().map_or(0, |s| s.max_span);
        let mut cut = self
            .buf
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        if self.buf.len() - cut > window {
            cut = self.buf.len() - window;
        }
        if cut == 0 {
            return Vec::new();
        }
        let (sp, set) = self.s.spans(&self.buf);
        for x in &sp {
            if x.start < cut && x.end > cut {
                cut = x.start;
            }
        }
        if cut == 0 {
            return Vec::new();
        }
        let emit = match set {
            Some(set) if !sp.is_empty() => {
                let before: Vec<Span> = sp.iter().filter(|x| x.end <= cut).copied().collect();
                apply_spans(&self.buf[..cut], &before, &set)
            }
            _ => self.buf[..cut].to_vec(),
        };
        self.buf.drain(..cut);
        emit
    }

    /// Releases and scrubs what is still held.
    pub fn flush(&mut self) -> Vec<u8> {
        if self.buf.is_empty() {
            return Vec::new();
        }
        let out = self.s.scrub(&self.buf).into_owned();
        self.buf.zeroize();
        self.buf.clear();
        out
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "SPIKE-tok-AbC987xyz";
    const SPECIAL: &str = "p&w|\"x^%y!<>$z'q";

    fn scrubber(vals: &[&str]) -> Arc<Scrubber> {
        let s = Arc::new(Scrubber::new());
        for (i, v) in vals.iter().enumerate() {
            s.add(v.as_bytes(), &format!("rec:f{i}"));
        }
        s
    }

    #[test]
    fn about_forty_variants() {
        let n = variants(SPECIAL.as_bytes()).len();
        assert!((20..=60).contains(&n), "{n} variants");
    }

    #[test]
    fn short_values_and_empty_scrubber() {
        let s = Scrubber::new();
        assert!(!s.add(b"abc", "x"));
        assert!(!s.active());
        s.add(b"long-enough-1", "rec:f");
        assert_eq!(s.scrub_string("abc long-enough-1"), "abc [REDACTED:rec:f]");
        assert_eq!(s.scrub_string("ничего"), "ничего");
    }

    #[test]
    fn overlap_of_two_values() {
        let s = scrubber(&["ABCD-first-1", "first-1-ZZZZ"]);
        let out = s.scrub_string("x ABCD-first-1-ZZZZ y");
        assert!(!out.contains("ZZZZ") && !out.contains("first"), "{out}");
    }

    #[test]
    fn wipe_forgets() {
        let s = scrubber(&[TOKEN]);
        s.wipe();
        assert!(!s.active());
        assert_eq!(s.scrub_string(TOKEN), TOKEN);
    }

    #[test]
    fn mask_label() {
        let s = Scrubber::new();
        s.add(TOKEN.as_bytes(), "sample-item:token");
        assert_eq!(
            s.scrub_string(&format!("a {TOKEN}")),
            "a [REDACTED:sample-item:token]"
        );
    }

    #[test]
    fn stream_any_cut() {
        for v in [TOKEN, SPECIAL] {
            let s = scrubber(&[v]);
            let text = format!("line one\nstderr: {v} tail\nnext line {v}\nno newline {v}");
            let want = s.scrub_string(&text);
            for cut in 1..text.len() {
                if !text.is_char_boundary(cut) {
                    continue;
                }
                let mut st = s.new_stream();
                let mut got = st.write(&text.as_bytes()[..cut]);
                got.extend(st.write(&text.as_bytes()[cut..]));
                got.extend(st.flush());
                let got = String::from_utf8(got).unwrap();
                assert!(!got.contains(v), "cut {cut}: {got}");
                assert_eq!(got, want, "cut {cut}");
            }
            let mut st = s.new_stream();
            let mut got = Vec::new();
            for b in text.as_bytes() {
                got.extend(st.write(&[*b]));
            }
            got.extend(st.flush());
            assert_eq!(String::from_utf8(got).unwrap(), want);
        }
    }

    #[test]
    fn stream_complete_lines_at_once() {
        let s = scrubber(&[TOKEN]);
        let mut st = s.new_stream();
        assert_eq!(st.write(b"hello\n"), b"hello\n");
        assert!(st.write(b"par").is_empty());
        assert_eq!(st.flush(), b"par");
    }
}
