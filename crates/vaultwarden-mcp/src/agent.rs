//! The browser of the agent in a network namespace of its own (`vaultwarden-mcp agent-browser`), for a container that shares its
//! network with Vaultwarden MCP. The agent controls this browser fully, so what the browser cannot reach is decided outside of it: by
//! the kernel, and by the proxy of [`crate::confine`]. See docs/design.md, section 7.
//!
//! Two processes: this one stays in the network of the container and runs the proxy. The other one ([`INSIDE`]) moves into the
//! new namespace, starts the browser, and passes DevTools connections on to it. It takes them from a socket that was opened
//! out here and still belongs here, so DevTools stay where they were: on the loopback of the container.

use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process_group};
use tokio::io::AsyncReadExt as _;
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::browser::ENVIRONMENT;
use crate::confine::{Filter, Internal, PROXY, Reach};

/// The first argument that starts the agent's browser.
pub const COMMAND: &str = "agent-browser";
/// The first argument of the process in the new namespace.
pub const INSIDE: &str = "agent-browser-inside";
/// Where DevTools listen, inside and outside.
const DEVTOOLS: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 9222);
const MAX_CONNECTIONS: usize = 32;

/// The command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    vault_host: String,
    internal: Vec<Internal>,
    browser: Vec<String>,
}

impl Options {
    #[must_use]
    pub fn parse(args: &[String]) -> Option<Self> {
        let end = args.iter().position(|a| a == "--")?;
        let (mut vault_host, mut internal) = (None, Vec::new());
        let (pairs, rest) = args[..end].as_chunks::<2>();
        for [k, v] in pairs {
            match k.as_str() {
                "--vault-host" if vault_host.is_none() => vault_host = Some(host(v)?),
                "--internal" => internal.push(Internal::parse(v)?),
                _ => return None,
            }
        }
        let browser = args[end + 1..].to_vec();
        (rest.is_empty() && !browser.is_empty()).then_some(Options {
            vault_host: vault_host?,
            internal,
            browser,
        })
    }
}

/// A host name or address, and nothing around it.
#[must_use]
pub fn host(s: &str) -> Option<String> {
    let bare = |u: &url::Url| u.host_str().map(|h| h.trim_matches(['[', ']']) == s);
    let six = s.contains(':');
    let u = url::Url::parse(&if six {
        format!("http://[{s}]")
    } else {
        format!("http://{s}")
    });
    (u.ok().as_ref().and_then(bare) == Some(true)).then(|| s.to_owned())
}

/// Runs the browser. Returns only when something failed or the browser ended.
pub async fn run(o: Options) -> std::io::Error {
    match start(o).await {
        Ok(()) => std::io::Error::other("the agent's browser ended"),
        Err(e) => e,
    }
}

async fn start(o: Options) -> std::io::Result<()> {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    let door = std::net::TcpListener::bind(DEVTOOLS)?;
    door.set_nonblocking(true)?;
    // The other process ends when this end closes, however this process ends.
    let _alive = ours.try_clone()?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg(INSIDE)
        .args(&o.browser)
        .arg(format!("--remote-debugging-port={}", DEVTOOLS.1))
        .arg(format!("--proxy-server=socks5://{PROXY}"))
        .arg("--proxy-bypass-list=<-loopback>")
        .env_clear()
        .envs(
            ENVIRONMENT
                .iter()
                .filter_map(|n| Some((n, std::env::var_os(n)?))),
        )
        .stdin(OwnedFd::from(theirs))
        .stdout(OwnedFd::from(door));
    let mut child = cmd.spawn()?;
    drop(cmd); // closes our copies
    let reach = Reach::agent(&o.vault_host, o.internal);
    let _filter = Filter::start(ours, reach)
        .await
        .ok_or_else(|| std::io::Error::other("no network namespace"))?;
    child.wait().await?;
    Ok(())
}

/// The process in the namespace: makes it, starts the browser (`args`) and passes DevTools connections on. Standard input is the
/// socket to the process outside, standard output the listening socket. Must be called while the process has one thread.
#[cfg(target_os = "linux")]
#[must_use]
pub fn inside(args: &[String]) -> std::io::Error {
    let run = || {
        crate::confine::isolate()?;
        // Threads from here on are in the namespace too.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(serve(args))
    };
    run().map_or_else(|e| e, |()| std::io::Error::other("it ended"))
}

#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn inside(_args: &[String]) -> std::io::Error {
    std::io::ErrorKind::Unsupported.into()
}

async fn serve(args: &[String]) -> std::io::Result<()> {
    let outside = std::io::stdin().as_fd().try_clone_to_owned()?;
    let outside = std::os::unix::net::UnixStream::from(outside);
    outside.set_nonblocking(true)?;
    let mut outside = UnixStream::from_std(outside)?;
    let door = std::io::stdout().as_fd().try_clone_to_owned()?;
    let door = TcpListener::from_std(std::net::TcpListener::from(door))?;
    let (program, args) = args.split_first().ok_or(std::io::ErrorKind::InvalidInput)?;
    let mut browser = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()?;
    let group = browser
        .id()
        .and_then(|p| i32::try_from(p).ok())
        .and_then(Pid::from_raw);
    let room = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let pass = async {
        loop {
            let Ok(place) = Arc::clone(&room).acquire_owned().await else {
                return;
            };
            let Ok((mut c, _)) = door.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            tokio::spawn(async move {
                let _place = place;
                if let Ok(mut to) = TcpStream::connect(DEVTOOLS).await {
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut to).await;
                }
            });
        }
    };
    let mut b = [0];
    let r = tokio::select! {
        r = browser.wait() => r.map(|_| ()),
        _ = outside.read(&mut b) => Ok(()), // the process outside is gone
        () = pass => Ok(()),
    };
    if let Some(g) = group {
        let _ = kill_process_group(g, Signal::KILL);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line() {
        let parse = |s: &str| Options::parse(&s.split(' ').map(str::to_owned).collect::<Vec<_>>());
        let o = parse("--vault-host v.test --internal a.test:8443=10.0.0.1 -- chrome --headless")
            .unwrap();
        assert_eq!(o.vault_host, "v.test");
        assert_eq!((o.internal.len(), o.browser.len()), (1, 2));
        assert!(parse("--vault-host fd00::1 -- chrome").is_some());
        for bad in [
            "-- chrome", // the vault has to be named
            "--vault-host v.test chrome",
            "--vault-host v.test --",
            "--vault-host https://v.test -- chrome",
            "--vault-host v.test:443 -- chrome",
            "--vault-host v.test/x -- chrome",
            "--vault-host v.test --internal a.test -- chrome",
            "--vault-host v.test --other x -- chrome",
            "--vault-host v.test --internal -- chrome",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }
}
