use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use vaultwarden_mcp::config::{Config, DaemonConfig};
use vaultwarden_mcp::confine;
use vaultwarden_mcp::guard::{harden_process, quiet_panics};
use vaultwarden_mcp::http::Token;
use vaultwarden_mcp::service::Service;
use vaultwarden_mcp::{agent, http, mcp, ssh};

/// Overwrites every buffer when it is freed: the copies that JSON, TLS and pipes make of a secret end there.
#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroAlloc<std::alloc::System> =
    zeroizing_alloc::ZeroAlloc(std::alloc::System);

const USAGE: &str =
    "usage: vaultwarden-mcp serve --config <file>    MCP server on standard input and output
       vaultwarden-mcp daemon --config <file> [--vault-host <host>]
                                           MCP server over HTTP; the host is the one that agent-browser was given
       vaultwarden-mcp check --config <file>    check the configuration without contacting anything
       vaultwarden-mcp agent-browser --vault-host <host> [--internal <host>[:<port>]=<address>[/<bits>]]... -- <browser> [<argument>]...
                                           the agent's browser, kept away from internal addresses and from the vault";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == confine::COMMAND) {
        // Nothing before this: the process must have one thread, and be allowed to write its own id maps.
        let e = confine::enter(&args[1..]);
        eprintln!("vaultwarden-mcp: no network namespace: {e}");
        return ExitCode::FAILURE;
    }
    if args.first().is_some_and(|a| a == agent::INSIDE) {
        let e = agent::inside(&args[1..]);
        eprintln!("vaultwarden-mcp: the agent's browser did not start: {e}");
        return ExitCode::FAILURE;
    }
    quiet_panics();
    harden_process();
    if args.first().is_some_and(|a| a == agent::COMMAND) {
        let Some(options) = agent::Options::parse(&args[1..]) else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        let Ok(rt) = tokio::runtime::Runtime::new() else {
            return ExitCode::FAILURE;
        };
        let end = rt.block_on(async {
            tokio::select! {
                e = agent::run(options) => Some(e),
                () = stop_signal() => None,
            }
        });
        rt.shutdown_timeout(Duration::from_secs(2));
        let Some(e) = end else {
            return ExitCode::SUCCESS;
        };
        eprintln!("vaultwarden-mcp: {e}");
        return ExitCode::FAILURE;
    }
    let mut vault_host = None;
    let (mode, path) = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve", "--config", p] => (Mode::Stdio, PathBuf::from(p)),
        ["daemon", "--config", p] => (Mode::Http, PathBuf::from(p)),
        ["daemon", "--config", p, "--vault-host", h] => {
            vault_host = Some(h.to_owned());
            (Mode::Http, PathBuf::from(p))
        }
        ["check", "--config", p] => (Mode::Check, PathBuf::from(p)),
        ["--version"] => {
            println!("vaultwarden-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let (service, http) = match prepare(&path, mode, vault_host.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("vaultwarden-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    if mode == Mode::Check {
        println!("configuration ok");
        return ExitCode::SUCCESS;
    }
    vaultwarden_mcp::browser::DIRS.sweep(&std::env::temp_dir());
    vaultwarden_mcp::orca::sweep();
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return ExitCode::FAILURE;
    };
    let socket = match service.open_share() {
        Ok(s) => s,
        Err(e) => {
            service.close();
            eprintln!("vaultwarden-mcp: {e}");
            return ExitCode::from(2);
        }
    };
    let code = rt.block_on(async {
        if let Some(l) = socket.and_then(|l| tokio::net::UnixListener::from_std(l).ok()) {
            tokio::spawn(ssh::serve(Arc::clone(&service), l));
        }
        let files = Arc::clone(&service);
        tokio::spawn(async move { files.expire_files().await });
        let code = if let Some((token, daemon)) = http {
            let idle = Duration::from_secs(u64::from(daemon.idle_lock_minutes) * 60);
            tokio::select! {
                r = http::serve(Arc::clone(&service), token, daemon.listen) => {
                    if r.is_err() {
                        eprintln!("vaultwarden-mcp: cannot listen on {}", daemon.listen);
                    }
                    ExitCode::FAILURE
                }
                () = service.lock_when_idle(idle) => ExitCode::FAILURE,
                () = stop_signal() => ExitCode::SUCCESS,
            }
        } else {
            let input = tokio::io::BufReader::new(tokio::io::stdin());
            tokio::select! {
                () = mcp::serve(Arc::clone(&service), input, tokio::io::stdout()) => {}
                () = stop_signal() => {}
            }
            ExitCode::SUCCESS
        };
        service.stop().await;
        code
    });
    // Drops the tasks. A thread blocked on standard input is left behind.
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
    service.close();
    code
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Stdio,
    Http,
    Check,
}

/// The service, and for HTTP what the daemon needs.
type Prepared = (Arc<Service>, Option<(Token, DaemonConfig)>);

/// In the container, the vault is named twice: in the configuration, and to the proxy of the agent's browser, which must not see the
/// configuration. A proxy that keeps the agent away from the wrong host would be of no use, so both have to be the same.
fn same_vault(cfg: &Config, vault_host: Option<&str>) -> Result<(), String> {
    let shared =
        cfg.browser.confine_network && cfg.daemon.as_ref().is_some_and(|d| d.url.is_some());
    let url = url::Url::parse(&cfg.vault.url).ok();
    let own = url.as_ref().and_then(url::Url::host_str);
    let own = own.map(|h| h.trim_matches(['[', ']']));
    match vault_host {
        Some(h) if own == Some(h) => Ok(()),
        Some(_) => Err("--vault-host is not the host of vault.url in the configuration".into()),
        None if shared => Err("with confine_network and daemon.url, --vault-host has to say the same host here and to \
                               agent-browser"
            .into()),
        None => Ok(()),
    }
}

/// Reads the configuration, and for HTTP the token. Fails when something that protects the secrets is missing.
fn prepare(path: &Path, mode: Mode, vault_host: Option<&str>) -> Result<Prepared, String> {
    let mut cfg = Config::load(path).map_err(|e| e.to_string())?;
    if mode == Mode::Stdio {
        cfg.daemon = None;
    }
    if mode == Mode::Http {
        same_vault(&cfg, vault_host)?;
    }
    let http = match &cfg.daemon {
        Some(d) => Some((Token::load(&d.token_file)?, d.clone())),
        None if mode == Mode::Http => {
            return Err("the configuration has no [daemon] section".into());
        }
        _ => None,
    };
    if cfg.browser.confine_network && !confine::possible() {
        return Err("browser.confine_network is set, but this system does not let a program without root make a network \
                    namespace; in a container, use the seccomp profile from deploy/"
            .into());
    }
    Ok((Arc::new(Service::new(cfg)?), http))
}

async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    // Without the last one, closing the terminal would end the program before it has removed its files.
    if let (Ok(mut t), Ok(mut h)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) {
        tokio::select! {
            _ = t.recv() => {}
            _ = h.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
}
