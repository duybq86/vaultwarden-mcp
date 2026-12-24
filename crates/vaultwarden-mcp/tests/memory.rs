//! After a sign-in is over its secrets must not stay in freed memory. Runs with the allocator of the program and looks
//! through the memory of this process.
#![cfg(target_os = "linux")]

use std::io::{Read as _, Seek as _, SeekFrom};

use serde_json::json;
use vaultwarden_mcp::guard::Guard;

#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

/// The made-up secret, stored changed so that the test itself does not hold it.
const MASKED: [u8; 24] = {
    let mut m = *b"Mem-Secret-0a1b2c3d4e5f!";
    let mut i = 0;
    while i < m.len() {
        m[i] ^= 0x55;
        i += 1;
    }
    m
};

fn copies() -> usize {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut mem = std::fs::File::open("/proc/self/mem").unwrap();
    let mut found = 0;
    for l in maps
        .lines()
        .filter(|l| l.contains(" rw-p ") && !l.contains("[v"))
    {
        let (a, b) = l.split_once(' ').unwrap().0.split_once('-').unwrap();
        let (a, b) = (
            u64::from_str_radix(a, 16).unwrap(),
            u64::from_str_radix(b, 16).unwrap(),
        );
        let mut buf = vec![0u8; usize::try_from(b - a).unwrap().min(64 << 20)];
        mem.seek(SeekFrom::Start(a)).unwrap();
        if mem.read_exact(&mut buf).is_err() {
            continue;
        }
        for i in &mut buf {
            *i ^= 0x55;
        }
        found += buf.windows(MASKED.len()).filter(|w| *w == MASKED).count();
    }
    found
}

fn secret() -> String {
    MASKED.iter().map(|b| char::from(b ^ 0x55)).collect()
}

#[test]
fn nothing_stays_after_use() {
    let kept = secret();
    assert!(copies() >= 1, "the search finds a live copy");
    drop(kept);
    {
        // what a sign-in does with a password: scrubber, message to the browser, growing buffers
        let s = secret();
        let g = Guard::new();
        g.protect(s.as_bytes(), "item:password");
        let m =
            json!({"method": "Runtime.callFunctionOn", "params": {"arguments": [{"value": s}]}});
        let mut wire = Vec::new();
        for _ in 0..50 {
            wire.extend_from_slice(m.to_string().as_bytes());
        }
        assert!(g.leaks(std::str::from_utf8(&wire).unwrap()));
        let back: serde_json::Value = serde_json::from_str(&m.to_string()).unwrap();
        assert!(!g.clean(back).to_string().contains(&s));
    }
    assert_eq!(copies(), 0);
}
