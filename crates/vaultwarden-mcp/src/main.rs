use std::process::ExitCode;

use vaultwarden_mcp::connect;
use vaultwarden_mcp::guard::{harden_process, quiet_panics};

/// Overwrites every buffer when it is freed: the copies that JSON, TLS and pipes make of a secret end there.
#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(unix)]
    if let Some(code) = vaultwarden_mcp::cli::early(&args) {
        return code;
    }
    quiet_panics();
    harden_process();
    match args.first().map(String::as_str) {
        Some("connect") => connect::run(&args[1..]),
        Some("--version") if args.len() == 1 => {
            println!("vaultwarden-mcp {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        #[cfg(unix)]
        _ => vaultwarden_mcp::cli::run(&args),
        #[cfg(not(unix))]
        _ => {
            eprintln!(
                "{}\nThe server itself does not run on this system.",
                connect::USAGE
            );
            ExitCode::from(2)
        }
    }
}
