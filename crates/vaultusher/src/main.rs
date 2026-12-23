use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use vaultusher::config::Config;
use vaultusher::guard::{harden_process, quiet_panics};
use vaultusher::mcp;
use vaultusher::service::Service;

/// Overwrites every buffer when it is freed: the copies that JSON, TLS and pipes make of a secret end there.
#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

const USAGE: &str =
    "usage: vaultusher serve --config <file>    MCP server on standard input and output
       vaultusher check --config <file>    check the configuration without contacting anything";

fn main() -> ExitCode {
    quiet_panics();
    harden_process();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (serve, path) = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", "--config", p] => (true, PathBuf::from(p)),
        ["check", "--config", p] => (false, PathBuf::from(p)),
        ["--version"] => {
            println!("vaultusher {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let made = Config::load(&path)
        .map_err(|e| e.to_string())
        .and_then(Service::new);
    let service = match made {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("vaultusher: {e}");
            return ExitCode::from(2);
        }
    };
    if !serve {
        println!("configuration ok");
        return ExitCode::SUCCESS;
    }
    vaultusher::browser::sweep(&std::env::temp_dir());
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    rt.block_on(async {
        let input = tokio::io::BufReader::new(tokio::io::stdin());
        tokio::select! {
            () = mcp::serve(Arc::clone(&service), input, tokio::io::stdout()) => {}
            () = stop_signal() => {}
        }
    });
    // Drops the tasks, which closes a private browser. A thread blocked on standard input is left behind.
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
    service.lock();
    ExitCode::SUCCESS
}

async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    if let Ok(mut t) = signal(SignalKind::terminate()) {
        tokio::select! {
            _ = t.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
}
