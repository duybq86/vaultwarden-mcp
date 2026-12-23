//! The single way out: every tool result and every log line passes through [`Guard`].

use std::io::Write as _;

use scrub::Scrubber;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Knows the secret values used so far and removes them from anything that leaves the process.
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
        self.scrubber.contains(text.as_bytes())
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
    }
}
