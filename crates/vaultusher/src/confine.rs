//! The network filter around the private browser: a network namespace without any way out, and a proxy that is the only door.
//!
//! The browser is started through this same program ([`COMMAND`]). That process moves into new user and network namespaces,
//! opens a listening socket there, hands it to Vaultusher through its standard input, and becomes the browser. Vaultusher
//! accepts connections on that socket and dials from its own namespace. See docs/design.md, section 7.

use std::collections::{BTreeSet, HashSet};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::task::{JoinHandle, JoinSet};

/// The first argument that makes this program start another one in a namespace of its own.
pub const COMMAND: &str = "confined";
/// The proxy as the browser sees it. The namespace is new, so the port is free.
pub const PROXY: &str = "127.0.0.1:1080";

const START: Duration = Duration::from_secs(10);
const DIAL: Duration = Duration::from_secs(20);
/// How many refused hosts are kept for the log.
const REFUSED: usize = 20;

/// Host name in lower case, or address as text, and port.
type Place = (String, u16);

/// Splits origins (`https://host:port`) into places.
fn places(origins: &[String]) -> HashSet<Place> {
    origins
        .iter()
        .filter_map(|o| {
            let u = url::Url::parse(o).ok()?;
            let host = u.host_str()?.trim_matches(['[', ']']).to_lowercase();
            Some((host, u.port_or_known_default()?))
        })
        .collect()
}

struct Rules {
    item: HashSet<Place>,
    /// Open until the first secret goes in.
    early: HashSet<Place>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    narrow: bool,
    /// Connections to early places.
    early: Vec<JoinHandle<()>>,
    refused: BTreeSet<String>,
}

impl Rules {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The proxy. It ends, with every connection, when this value is dropped.
pub struct Filter {
    rules: Arc<Rules>,
    task: JoinHandle<()>,
}

impl Drop for Filter {
    fn drop(&mut self) {
        self.task.abort();
        for t in self.rules.state().early.drain(..) {
            t.abort();
        }
    }
}

impl Filter {
    /// Takes the listening socket from the other end of `from` and starts to serve it. `None` when none comes.
    pub async fn start(
        from: std::os::unix::net::UnixStream,
        item: &[String],
        early: &[String],
    ) -> Option<Self> {
        from.set_nonblocking(true).ok()?;
        let from = UnixStream::from_std(from).ok()?;
        let fd = tokio::time::timeout(START, receive(&from)).await.ok()??;
        let listener = std::net::TcpListener::from(fd);
        listener.set_nonblocking(true).ok()?;
        let listener = TcpListener::from_std(listener).ok()?;
        Some(Self::serve(listener, item, early))
    }

    fn serve(listener: TcpListener, item: &[String], early: &[String]) -> Self {
        let rules = Arc::new(Rules {
            item: places(item),
            early: places(early),
            state: Mutex::default(),
        });
        let r = Arc::clone(&rules);
        let task = tokio::spawn(async move {
            let mut open = JoinSet::new();
            loop {
                tokio::select! {
                    c = listener.accept() => match c {
                        Ok((c, _)) => { open.spawn(client(c, Arc::clone(&r))); }
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    },
                    Some(_) = open.join_next() => {}
                }
            }
        });
        Filter { rules, task }
    }

    /// From now on only the item's own places. Returns when every connection to another one is closed.
    pub async fn narrow(&self) {
        let early = {
            let mut s = self.rules.state();
            s.narrow = true;
            std::mem::take(&mut s.early)
        };
        for t in early {
            t.abort();
            let _ = t.await;
        }
    }

    /// Hosts that were refused before [`Filter::narrow`]. Later ones are not kept: a page could put a secret into a name.
    #[must_use]
    pub fn refused(&self) -> Vec<String> {
        self.rules.state().refused.iter().cloned().collect()
    }
}

/// One connection of the browser: SOCKS 5 (RFC 1928), no authentication, `CONNECT` only.
async fn client(mut c: TcpStream, rules: Arc<Rules>) {
    let Ok(Some(place)) = tokio::time::timeout(START, request(&mut c)).await else {
        return;
    };
    if rules.item.contains(&place) {
        return tunnel(c, place).await;
    }
    let refused = {
        let mut s = rules.state();
        if !s.narrow && rules.early.contains(&place) {
            // Under the lock: `narrow` finds every one that was let through.
            s.early.retain(|t| !t.is_finished());
            s.early.push(tokio::spawn(tunnel(c, place)));
            None
        } else {
            if !s.narrow && s.refused.len() < REFUSED {
                s.refused.insert(format!("{}:{}", place.0, place.1));
            }
            Some(c)
        }
    };
    if let Some(mut c) = refused {
        answer(&mut c, 2).await; // not allowed by the rules
    }
}

async fn answer(c: &mut TcpStream, code: u8) -> bool {
    c.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .is_ok()
}

async fn tunnel(mut c: TcpStream, place: Place) {
    let dial = TcpStream::connect((place.0.as_str(), place.1));
    if let Ok(Ok(mut to)) = tokio::time::timeout(DIAL, dial).await {
        if answer(&mut c, 0).await {
            let _ = tokio::io::copy_bidirectional(&mut c, &mut to).await;
        }
    } else {
        answer(&mut c, 4).await; // host unreachable
    }
}

/// Reads greeting and request. `None` for anything but a well-formed `CONNECT`.
async fn request(c: &mut TcpStream) -> Option<Place> {
    let mut b = [0; 255];
    c.read_exact(&mut b[..2]).await.ok()?;
    let methods = usize::from(b[1]);
    if b[0] != 5 {
        return None;
    }
    c.read_exact(&mut b[..methods]).await.ok()?;
    if !b[..methods].contains(&0) {
        return None;
    }
    c.write_all(&[5, 0]).await.ok()?;
    c.read_exact(&mut b[..4]).await.ok()?;
    if b[..3] != [5, 1, 0] {
        return None;
    }
    let host = match b[3] {
        1 => std::net::Ipv4Addr::from(c.read_u32().await.ok()?).to_string(),
        4 => std::net::Ipv6Addr::from(c.read_u128().await.ok()?).to_string(),
        3 => {
            let n = usize::from(c.read_u8().await.ok()?);
            c.read_exact(&mut b[..n]).await.ok()?;
            let h = std::str::from_utf8(&b[..n]).ok()?;
            let fine = |c: u8| c.is_ascii_alphanumeric() || b"-._".contains(&c);
            if h.is_empty() || !h.bytes().all(fine) {
                return None;
            }
            h.to_ascii_lowercase()
        }
        _ => return None,
    };
    Some((host, c.read_u16().await.ok()?))
}

/// Waits for one open file.
async fn receive(from: &UnixStream) -> Option<OwnedFd> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    loop {
        from.readable().await.ok()?;
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let mut byte = [0];
        let r = from.try_io(tokio::io::Interest::READABLE, || {
            Ok(recvmsg(
                from,
                &mut [std::io::IoSliceMut::new(&mut byte)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            )?)
        });
        match r {
            Ok(m) if m.bytes == 1 => {
                return control.drain().find_map(|m| match m {
                    RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
                    _ => None,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            _ => return None,
        }
    }
}

/// Runs `args` (a program and its arguments) in a network namespace of its own. Standard input must be the socket that
/// [`Filter::start`] reads from. Returns only when that failed. Must be called while the process has one thread.
#[cfg(target_os = "linux")]
#[must_use]
pub fn enter(args: &[String]) -> std::io::Error {
    use std::os::unix::process::CommandExt as _;
    let Some((program, args)) = args.split_first() else {
        return std::io::ErrorKind::InvalidInput.into();
    };
    if let Err(e) = isolate() {
        return e;
    }
    std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .exec()
}

#[cfg(target_os = "linux")]
fn isolate() -> std::io::Result<()> {
    use nix::sched::{CloneFlags, unshare};
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::os::fd::AsFd as _;
    let (uid, gid) = (rustix::process::geteuid(), rustix::process::getegid());
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)?;
    // The same user as before. Without this Chrome would see "nobody".
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("{0} {0} 1", uid.as_raw()))?;
    std::fs::write("/proc/self/gid_map", format!("{0} {0} 1", gid.as_raw()))?;
    loopback_up()?;
    let listener = std::net::TcpListener::bind(PROXY)?;
    let fds = [listener.as_fd()];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    control.push(SendAncillaryMessage::ScmRights(&fds));
    sendmsg(
        std::io::stdin(),
        &[std::io::IoSlice::new(&[1])],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

/// `ip link set lo up`, as a message to the kernel (rtnetlink).
#[cfg(target_os = "linux")]
fn loopback_up() -> std::io::Result<()> {
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, send, socket_with,
    };
    const NEW_LINK: u16 = 16;
    const REQUEST_AND_ACK: u16 = 1 | 4;
    const UP: u32 = 1;
    let s = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None, // routing: number 0
    )?;
    let mut m = Vec::with_capacity(32);
    // header: length, type, flags, sequence, sender
    m.extend(32u32.to_ne_bytes());
    m.extend(NEW_LINK.to_ne_bytes());
    m.extend(REQUEST_AND_ACK.to_ne_bytes());
    m.extend([0; 8]);
    // body: family and type, index (loopback is always 1), flags, which flags to change
    m.extend([0; 4]);
    m.extend(1i32.to_ne_bytes());
    m.extend(UP.to_ne_bytes());
    m.extend(UP.to_ne_bytes());
    send(&s, &m, SendFlags::empty())?;
    let mut b = [0u8; 256];
    let (n, _) = recv(&s, &mut b[..], RecvFlags::empty())?;
    // an answer of type 2 with error number 0 means done
    if n >= 20 && b[4..6] == 2u16.to_ne_bytes() && b[16..20] == [0; 4] {
        Ok(())
    } else {
        Err(std::io::Error::other("the loopback interface stayed down"))
    }
}

/// Without namespaces there is no filter.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn enter(_args: &[String]) -> std::io::Error {
    std::io::ErrorKind::Unsupported.into()
}

/// Whether this system lets a program make the namespace. Tries it.
#[must_use]
pub fn possible() -> bool {
    let Ok((ours, theirs)) = std::os::unix::net::UnixStream::pair() else {
        return false;
    };
    let ran = std::env::current_exe().and_then(|me| {
        std::process::Command::new(&me)
            .arg(COMMAND)
            .arg(&me)
            .arg("--version")
            .stdin(OwnedFd::from(theirs))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
    });
    drop(ours);
    ran.is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn ask(proxy: &str, host: &str, port: u16) -> (u8, TcpStream) {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut two = [0; 2];
        c.read_exact(&mut two).await.unwrap();
        assert_eq!(two, [5, 0]);
        let mut m = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
        m.extend(host.bytes());
        m.extend(port.to_be_bytes());
        c.write_all(&m).await.unwrap();
        let mut a = [0; 10];
        c.read_exact(&mut a).await.unwrap();
        (a[1], c)
    }

    #[tokio::test]
    async fn lets_through_only_the_item_once_narrowed() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut b = [0; 1];
                    while c.read_exact(&mut b).await.is_ok() {
                        c.write_all(&b).await.unwrap();
                    }
                });
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap().to_string();
        // two names of the same server
        let item = [format!("http://localhost:{port}")];
        let early = [format!("http://127.0.0.1:{port}")];
        let f = Filter::serve(listener, &item, &early);

        let (code, mut home) = ask(&proxy, "LocalHost", port).await;
        assert_eq!(code, 0);
        let (code, mut other) = ask(&proxy, "127.0.0.1", port).await;
        assert_eq!(code, 0);
        for (host, port) in [("evil.test", 443), ("localhost", port ^ 1)] {
            assert_eq!(ask(&proxy, host, port).await.0, 2, "{host}");
        }
        assert_eq!(f.refused().len(), 2);

        f.narrow().await;
        let mut b = [0; 1];
        other.write_all(b"x").await.ok();
        assert!(!other.read(&mut b).await.is_ok_and(|n| n > 0), "cut");
        assert_eq!(ask(&proxy, "127.0.0.1", port).await.0, 2);
        assert_eq!(ask(&proxy, "s3cret.evil.test", 443).await.0, 2);
        assert_eq!(f.refused().len(), 2, "names are not kept any more");
        home.write_all(b"x").await.unwrap();
        home.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"x");
        drop(f);
        assert!(!home.read(&mut b).await.is_ok_and(|n| n > 0));
    }
}
