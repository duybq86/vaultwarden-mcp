//! Log lines, and the scrubber for the time of one sign-in.

use std::io::Write as _;

use scrub::Scrubber;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Knows the secret values of one sign-in and removes them from anything that leaves the process. It lives as long as
/// that sign-in, so the values do not stay in memory afterwards.
#[derive(Default)]
pub struct Guard {
    scrubber: Scrubber,
}

impl Guard {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a value before its first use.
    pub fn protect(&self, value: &[u8], label: &str) {
        self.scrubber.add(value, label);
    }

    /// True when the text holds a protected value in any known encoding.
    #[must_use]
    pub fn leaks(&self, text: &str) -> bool {
        // The scrubber knows the usual percent encodings, but any character may be written as `%XX`, also twice.
        let mut b = text.as_bytes().to_vec();
        for _ in 0..3 {
            if self.scrubber.contains(&b) {
                return true;
            }
            let d = percent_decode(&b);
            if d == b {
                return false;
            }
            b = d;
        }
        self.scrubber.contains(&b)
    }

    /// Cleans every string of a JSON value, keys included.
    #[must_use]
    pub fn clean(&self, v: Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.scrubber.scrub_string(&s)),
            Value::Array(a) => Value::Array(a.into_iter().map(|x| self.clean(x)).collect()),
            Value::Object(o) => Value::Object(
                o.into_iter()
                    .map(|(k, x)| (self.scrubber.scrub_string(&k), self.clean(x)))
                    .collect(),
            ),
            other => other,
        }
    }

    /// Writes one JSON line to stderr. Callers pass codes, item ids and origins, never values; the line is
    /// scrubbed all the same.
    pub fn log(&self, event: &'static str, fields: Value) {
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        let line = self.clean(json!({"event": event, "data": fields}));
        let line = json!({"time": now, "event": line["event"], "data": line["data"]});
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}

fn percent_decode(b: &[u8]) -> Vec<u8> {
    let hex = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some([h, l]) = b.get(i + 1..i + 3)
            && let (Some(h), Some(l)) = (hex(*h), hex(*l))
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Replaces the default panic report, which prints the message of the panic, with the place only.
pub fn quiet_panics() {
    std::panic::set_hook(Box::new(|info| {
        let at = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let _ = writeln!(
            std::io::stderr().lock(),
            "{{\"event\":\"panic\",\"at\":\"{at}\"}}"
        );
    }));
}

/// Forbids core dumps and, on Linux, reading this process's memory by other processes of the same user.
pub fn harden_process() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let _ = setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        );
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        let _ = set_dumpable_behavior(DumpableBehavior::NotDumpable);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_nested_values_and_keys() {
        let g = Guard::new();
        g.protect(b"S3cret-Value-1", "item:password");
        let out = g
            .clean(json!({"a": ["x S3cret-Value-1 y"], "S3cret-Value-1": {"b": "UzNjcmV0LVZhbHVlLTE="}}))
            .to_string();
        assert!(
            !out.contains("S3cret-Value-1") && !out.contains("UzNjcmV0"),
            "{out}"
        );
        assert!(g.leaks("https://x.test/?p=S3cret-Value-1"));
        assert!(!g.leaks("https://x.test/"));
        let all = |s: &str| s.bytes().map(|b| format!("%{b:02x}")).collect::<String>();
        let once = all("S3cret-Value-1");
        assert!(g.leaks(&once) && g.leaks(&all(&once)));
        assert!(!g.leaks("100% %zz %4"));
    }
}
