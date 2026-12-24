//! The network filter around the private browser: a network namespace without any way out, and a proxy that is the only door.
//!
//! The browser is started through this same program ([`COMMAND`]). That process moves into new user and network namespaces,
//! opens a listening socket there, hands it to Vaultwarden MCP through its standard input, and becomes the browser. Vaultwarden MCP
//! accepts connections on that socket and dials from its own namespace. See docs/design.md, section 7.
//!
//! [`crate::agent`] puts the browser of the agent behind the same kind of proxy, with other rules.

use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::error::{AgentError, Result};
use crate::origin::is_loopback;

/// The first argument that makes this program start another one in a namespace of its own.
pub const COMMAND: &str = "confined";
/// The proxy as the browser sees it. The namespace is new, so the port is free.
pub const PROXY: &str = "127.0.0.1:1080";

const START: Duration = Duration::from_secs(10);
const DIAL: Duration = Duration::from_secs(20);
/// How many refused hosts are kept for the log.
const REFUSED: usize = 20;
/// Connections of one browser at the same time. Chrome opens 32 to one proxy, and WebSockets on top. More have to wait.
const MAX_CONNECTIONS: usize = 128;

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

/// Addresses that are not public and that the operator opened for one host and port, written `host=address` or
/// `host:port=address/bits`. Without a port it is 443.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Internal {
    place: Place,
    net: IpAddr,
    bits: u32,
}

impl Internal {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (to, net) = s.split_once('=')?;
        // an IPv6 address as host stands in brackets
        let after = to.rfind(']').map_or(0, |i| i + 1);
        let (host, port) = match to[after..].rfind(':') {
            Some(i) => (&to[..after + i], to[after + i + 1..].parse().ok()?),
            None => (to, 443),
        };
        let u = url::Url::parse(&format!("https://{host}/")).ok()?;
        if u.host_str() != Some(host) || port == 0 {
            return None;
        }
        let (net, bits) = match net.split_once('/') {
            Some((n, b)) => (n.parse::<IpAddr>().ok()?, Some(b.parse().ok()?)),
            None => (net.parse().ok()?, None),
        };
        let (least, all) = if net.is_ipv4() { (8, 32) } else { (16, 128) };
        let bits = bits.unwrap_or(all);
        let fine = (least..=all).contains(&bits) && net == net.to_canonical();
        fine.then(|| Internal {
            place: (host.trim_matches(['[', ']']).into(), port),
            net,
            bits,
        })
    }

    /// Whether it is for the host and port of this address.
    #[must_use]
    pub fn is_for(&self, u: &url::Url) -> bool {
        let host = u.host_str().unwrap_or("").trim_matches(['[', ']']);
        self.place.0 == host && Some(self.place.1) == u.port_or_known_default()
    }

    fn covers(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => (n.to_bits() ^ i.to_bits()) >> (32 - self.bits) == 0,
            (IpAddr::V6(n), IpAddr::V6(i)) => (n.to_bits() ^ i.to_bits()) >> (128 - self.bits) == 0,
            _ => false,
        }
    }
}

/// Whether an address belongs to the public internet, as far as the address itself tells. Loopback, private, link-local and all
/// other special ranges do not, nor do IPv6 ranges that lead to an IPv4 address (NAT64, 6to4, Teredo) and known services of
/// cloud platforms. A gateway with a prefix of its own cannot be told from here.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        _ if is_platform(ip) => false,
        IpAddr::V4(i) => {
            let [a, b, c, _] = i.octets();
            !(a == 0
                || a >= 224
                || i.is_loopback()
                || i.is_private()
                || i.is_link_local()
                || i.is_documentation()
                || (a == 100 && b & 0xc0 == 64)
                || (a == 198 && b & 0xfe == 18)
                || (a, b, c) == (192, 0, 0)
                || (a, b, c) == (192, 88, 99))
        }
        IpAddr::V6(i) => {
            let [a, b, ..] = i.segments();
            // Only this range is public. NAT64 (64:ff9b::/96 and 64:ff9b:1::/48) and mapped IPv4 addresses are outside of it.
            a & 0xe000 == 0x2000
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

/// Services that cloud platforms offer to every machine at a fixed address outside of link-local: metadata, keys, agents.
fn is_platform(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(i) => matches!(
            i.octets(),
            [168, 63, 129, 16] | [100, 100, 100, 200] | [192, 0, 0, 192]
        ), // Azure, Alibaba, Oracle
        IpAddr::V6(i) => matches!(i.segments(), [0xfd00, 0xec2, ..] | [0xfd20, 0xce, ..]), // AWS, Google
    }
}

/// Addresses that no setting opens: those of this machine, container or pod itself (also a public one), loopback, link-local,
/// services of the platform, and everything that is neither public nor a private network.
fn is_closed(ip: IpAddr) -> bool {
    let special = match ip {
        IpAddr::V4(i) => {
            let a = i.octets()[0];
            a == 0 || a >= 224 || i.is_loopback() || i.is_link_local()
        }
        IpAddr::V6(i) => !(is_public(ip) || i.is_unique_local()),
    };
    special || is_platform(ip) || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

/// Looks up a name, or reads an address.
type Lookup = Box<dyn Fn(String) -> BoxFuture<'static, Vec<IpAddr>> + Send + Sync>;

async fn system_lookup(host: String) -> Vec<IpAddr> {
    let found = tokio::net::lookup_host((host, 0)).await;
    found.map_or_else(
        |_| Vec::new(),
        |a| a.map(|a| a.ip().to_canonical()).collect(),
    )
}

/// Where a browser may go.
pub struct Reach {
    /// Host and port of the item. Not used with `vault`.
    item: HashSet<Place>,
    /// Open until the first secret goes in.
    early: HashSet<Place>,
    /// For the agent's browser: every public address but those of this host, the vault.
    vault: Option<String>,
    internal: Vec<Internal>,
    lookup: Lookup,
    /// [`is_closed`]
    closed: fn(IpAddr) -> bool,
}

impl Reach {
    fn new(internal: Vec<Internal>) -> Self {
        Reach {
            item: HashSet::new(),
            early: HashSet::new(),
            vault: None,
            internal,
            lookup: Box::new(|h| Box::pin(system_lookup(h))),
            closed: is_closed,
        }
    }

    /// For the private browser: the origins of the item, and until the first secret goes in, those in `early`.
    #[must_use]
    pub fn sign_in(item: &[String], early: &[String], internal: Vec<Internal>) -> Self {
        Reach {
            item: places(item),
            early: places(early),
            ..Self::new(internal)
        }
    }

    /// For the agent's browser: everything public but the vault.
    #[must_use]
    pub fn agent(vault: &str, internal: Vec<Internal>) -> Self {
        Reach {
            vault: Some(vault.to_ascii_lowercase()),
            ..Self::new(internal)
        }
    }

    /// The addresses of a place that may be dialed. This looks each name up once, and the caller dials what comes back: a name
    /// server that gives another answer the next time gains nothing.
    async fn addresses(&self, place: &Place) -> Dial {
        let found = (self.lookup)(place.0.clone()).await;
        if found.is_empty() {
            return Dial::Unknown;
        }
        let vault = match &self.vault {
            Some(v) => {
                let a = (self.lookup)(v.clone()).await;
                if a.is_empty() {
                    return Dial::Refused; // cannot tell whether this leads to the vault
                }
                a
            }
            None => Vec::new(),
        };
        let listed = |ip| {
            self.internal
                .iter()
                .any(|i| i.place == *place && i.covers(ip))
        };
        let fine: Vec<_> = found
            .into_iter()
            .filter(|ip| is_public(*ip) || listed(*ip))
            .filter(|ip| !(self.closed)(*ip) && !vault.contains(ip))
            .collect();
        if fine.is_empty() {
            Dial::Refused
        } else {
            Dial::To(fine)
        }
    }
}

/// Those of the addresses that are loopback, and when `internal` lists the host and port of the site, only those it lists.
fn on_this_machine(found: Vec<IpAddr>, site: &url::Url, internal: &[Internal]) -> Vec<IpAddr> {
    let listed: Vec<_> = internal.iter().filter(|i| i.is_for(site)).collect();
    let fine = |ip: &IpAddr| listed.is_empty() || listed.iter().any(|i| i.covers(*ip));
    (found.into_iter())
        .filter(|ip| ip.is_loopback() && fine(ip))
        .collect()
}

/// The addresses of a site that this process itself signs in to, looked up once. A name that is loopback by itself (`localhost`) leads
/// there and nowhere else, and when `internal` lists its host and port, only to the addresses listed. Any other name leads to public addresses and to those that `internal` lists for it.
///
/// # Errors
/// [`AgentError::NavigationFailed`] for a name without an address, [`AgentError::AddressRefused`].
pub async fn site_addresses(site: &url::Url, internal: Vec<Internal>) -> Result<Vec<IpAddr>> {
    let origin = [site.origin().ascii_serialization()];
    let reach = Reach::sign_in(&origin, &[], internal);
    let place = reach.item.iter().next().ok_or(AgentError::BadArguments)?;
    if is_loopback(site) {
        let found = on_this_machine(system_lookup(place.0.clone()).await, site, &reach.internal);
        return if found.is_empty() {
            Err(AgentError::AddressRefused)
        } else {
            Ok(found)
        };
    }
    match reach.addresses(place).await {
        Dial::To(a) => Ok(a),
        Dial::Unknown => Err(AgentError::NavigationFailed),
        Dial::Refused => Err(AgentError::AddressRefused),
    }
}

enum Dial {
    To(Vec<IpAddr>),
    /// The name has no address.
    Unknown,
    /// It has, but none that is allowed.
    Refused,
}

struct Rules {
    reach: Reach,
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

    /// Keeps a refused place for the log of the operator.
    fn refuse(&self, s: &mut State, place: &Place, why: &str) {
        let line = format!("{}:{}{why}", place.0, place.1);
        if s.refused.len() >= REFUSED || !s.refused.insert(line.clone()) {
            return;
        }
        // The proxy of the agent's browser never ends, so nobody asks for them later.
        if self.reach.vault.is_some() {
            eprintln!(
                "{}",
                serde_json::json!({"event": "host_refused", "host": line})
            );
        }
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
    pub async fn start(from: std::os::unix::net::UnixStream, reach: Reach) -> Option<Self> {
        from.set_nonblocking(true).ok()?;
        let from = UnixStream::from_std(from).ok()?;
        let fd = tokio::time::timeout(START, receive(&from)).await.ok()??;
        let listener = std::net::TcpListener::from(fd);
        listener.set_nonblocking(true).ok()?;
        let listener = TcpListener::from_std(listener).ok()?;
        Some(Self::serve(listener, reach))
    }

    fn serve(listener: TcpListener, reach: Reach) -> Self {
        let rules = Arc::new(Rules {
            reach,
            state: Mutex::default(),
        });
        let r = Arc::clone(&rules);
        let task = tokio::spawn(async move {
            let mut open = JoinSet::new();
            let room = Arc::new(Semaphore::new(MAX_CONNECTIONS));
            let next = async || {
                let place = Arc::clone(&room).acquire_owned().await;
                (place, listener.accept().await)
            };
            loop {
                tokio::select! {
                    c = next() => match c {
                        (Ok(place), Ok((c, _))) => { open.spawn(client(c, Arc::clone(&r), place)); }
                        _ => tokio::time::sleep(Duration::from_millis(50)).await,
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
async fn client(mut c: TcpStream, rules: Arc<Rules>, room: OwnedSemaphorePermit) {
    let Ok(Some(place)) = tokio::time::timeout(START, request(&mut c)).await else {
        return;
    };
    let open = match &rules.reach.vault {
        Some(v) => place.0.trim_end_matches('.') != v,
        None => rules.reach.item.contains(&place),
    };
    if open {
        return tunnel(c, place, rules, room).await;
    }
    let refused = {
        let mut s = rules.state();
        if !s.narrow && rules.reach.early.contains(&place) {
            // Under the lock: `narrow` finds every one that was let through.
            s.early.retain(|t| !t.is_finished());
            let t = tunnel(c, place, Arc::clone(&rules), room);
            s.early.push(tokio::spawn(t));
            None
        } else {
            if !s.narrow {
                rules.refuse(&mut s, &place, "");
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

/// Connects to a place that the rules let through by name, if its address is allowed as well.
async fn tunnel(mut c: TcpStream, place: Place, rules: Arc<Rules>, _room: OwnedSemaphorePermit) {
    let dial = async {
        let ips = match rules.reach.addresses(&place).await {
            Dial::To(ips) => ips,
            Dial::Unknown => return Err(4),
            Dial::Refused => {
                rules.refuse(&mut rules.state(), &place, " (address not allowed)");
                return Err(2);
            }
        };
        for ip in ips {
            if let Ok(to) = TcpStream::connect(SocketAddr::new(ip, place.1)).await {
                return Ok(to);
            }
        }
        Err(4) // host unreachable
    };
    match tokio::time::timeout(DIAL, dial).await.unwrap_or(Err(4)) {
        Ok(mut to) => {
            if answer(&mut c, 0).await {
                let _ = tokio::io::copy_bidirectional(&mut c, &mut to).await;
            }
        }
        Err(code) => {
            answer(&mut c, code).await;
        }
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
pub(crate) fn isolate() -> std::io::Result<()> {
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

    #[test]
    fn on_this_machine_only_the_listed_addresses_count() {
        let site = "http://localhost:8069/".parse().unwrap();
        let all = ["127.0.0.1", "127.0.0.2", "::1", "10.0.0.1"].map(|a| a.parse().unwrap());
        for (internal, want) in [
            (&[][..], &["127.0.0.1", "127.0.0.2", "::1"][..]),
            (&["localhost:8069=127.0.0.1"], &["127.0.0.1"]),
            (&["localhost:8069=::1"], &["::1"]),
            (&["localhost:8069=127.0.0.0/8"], &["127.0.0.1", "127.0.0.2"]),
            (&["localhost:8069=10.0.0.0/8"], &[]),
            // for another port, so this one has none
            (&["localhost:80=::1"], &["127.0.0.1", "127.0.0.2", "::1"]),
        ] {
            let list: Vec<_> = internal
                .iter()
                .map(|i| Internal::parse(i).unwrap())
                .collect();
            let got = on_this_machine(all.to_vec(), &site, &list);
            let got: Vec<_> = got.iter().map(ToString::to_string).collect();
            assert_eq!(got, want, "{internal:?}");
        }
    }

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
        let home_only = [
            format!("localhost:{port}=127.0.0.0/8"),
            format!("127.0.0.1:{port}=127.0.0.1"),
        ]
        .map(|s| Internal::parse(&s).unwrap());
        let mut reach = Reach::sign_in(&item, &early, home_only.into());
        reach.closed = |_| false; // the only addresses a test can listen on
        let f = Filter::serve(listener, reach);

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

    #[test]
    fn tells_public_addresses_from_others() {
        for ip in [
            "1.1.1.1",
            "100.128.0.1",
            "198.20.0.1",
            "2606:4700::1",
            "2001:4860::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.1",
            "127.0.0.1",
            "127.9.9.9",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "168.63.129.16",
            "100.100.100.200",
            "::",
            "::1",
            "::7f00:1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::7f00:1",
            "64:ff9b::808:808",
            "64:ff9b:1::a00:1",
            "fd00:ec2::254",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "3fff::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn internal_addresses_are_written_out() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let one = Internal::parse("a.test=10.1.2.3").unwrap();
        assert!(one.covers(ip("10.1.2.3")) && !one.covers(ip("10.1.2.4")));
        let net = Internal::parse("a.test=10.1.2.3/16").unwrap();
        assert!(
            net.covers(ip("10.1.9.9")) && !net.covers(ip("10.2.0.1")) && !net.covers(ip("::1"))
        );
        let six = Internal::parse("a.test=fd00:1::/32").unwrap();
        assert!(six.covers(ip("fd00:1:2::3")) && !six.covers(ip("fd00:2::3")));
        for (s, host, port) in [
            ("a.test=10.0.0.1", "a.test", 443),
            ("a.test:80=10.0.0.1", "a.test", 80),
            ("[fd00::1]=fd00::1", "fd00::1", 443),
            ("[fd00::1]:8443=fd00::1", "fd00::1", 8443),
        ] {
            assert_eq!(Internal::parse(s).unwrap().place, (host.into(), port));
        }
        for bad in [
            "a.test",
            "a.test=",
            "=10.0.0.1",
            "A.test=10.0.0.1",
            "https://a.test=10.0.0.1",
            "a.test=b.test",
            "a.test=0.0.0.0/0",
            "a.test=10.0.0.0/7",
            "a.test=10.0.0.0/33",
            "a.test=::/0",
            "a.test=10.0.0.0/x",
            "a.test:=10.0.0.1",
            "a.test:0=10.0.0.1",
            "a.test:https=10.0.0.1",
            "a.test:70000=10.0.0.1",
            "a.test/x=10.0.0.1",
            "u@a.test=10.0.0.1",
            "fd00::1=fd00::1",
            "a.test=::ffff:10.0.0.1",
        ] {
            assert!(Internal::parse(bad).is_none(), "{bad}");
        }
    }

    fn fixed(answers: &'static [(&str, &[&str])]) -> Lookup {
        Box::new(move |h| {
            let a = answers.iter().find(|(n, _)| *n == h);
            let a = a.map_or(vec![], |(_, a)| {
                a.iter().map(|i| i.parse().unwrap()).collect()
            });
            Box::pin(async { a })
        })
    }

    #[tokio::test]
    async fn addresses_decide_and_not_names() {
        let names: &[(&str, &[&str])] = &[
            ("public.test", &["1.1.1.1"]),
            ("mixed.test", &["10.0.0.1", "1.1.1.1", "127.0.0.1"]),
            ("loop.test", &["127.0.0.1", "::1"]),
            ("cluster.test", &["10.96.0.1", "169.254.169.254"]),
            ("intranet.test", &["10.1.2.3", "127.0.0.1"]),
            ("vault.test", &["9.9.9.9"]),
            ("alias.test", &["9.9.9.9"]),
        ];
        let internal = || vec![Internal::parse("intranet.test=10.1.0.0/16").unwrap()];
        let mut sign_in = Reach::sign_in(&[], &[], internal());
        sign_in.lookup = fixed(names);
        let mut agent = Reach::agent("Vault.test", internal());
        agent.lookup = fixed(names);
        let mut blind = Reach::agent("gone.test", internal());
        blind.lookup = fixed(names);
        let to = async |r: &Reach, h: &str| match r.addresses(&(h.into(), 443)).await {
            Dial::To(a) => a
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(" "),
            Dial::Unknown => "unknown".into(),
            Dial::Refused => "refused".into(),
        };
        for (host, by_item, by_agent) in [
            ("public.test", "1.1.1.1", "1.1.1.1"),
            ("mixed.test", "1.1.1.1", "1.1.1.1"),
            ("loop.test", "refused", "refused"),
            ("cluster.test", "refused", "refused"),
            // only what was written out for this host, not everything that is internal
            ("intranet.test", "10.1.2.3", "10.1.2.3"),
            ("alias.test", "9.9.9.9", "refused"),
            ("none.test", "unknown", "unknown"),
        ] {
            assert_eq!(to(&sign_in, host).await, by_item, "{host}");
            assert_eq!(to(&agent, host).await, by_agent, "{host}");
        }
        assert_eq!(
            to(&blind, "public.test").await,
            "refused",
            "the vault has no address"
        );
    }

    /// What `--internal` opens is one host, one port and the listed addresses, and never the vault or an address of the pod.
    #[tokio::test]
    async fn internal_opens_no_more_than_it_says() {
        let names: &[(&str, &[&str])] = &[
            ("app.test", &["10.1.0.5"]),
            ("other.test", &["10.1.0.5"]),
            ("moved.test", &["10.2.0.5"]),
            ("vault.test", &["10.1.0.9", "fd12::9"]),
            ("alias.test", &["10.1.0.9"]),
            ("alias6.test", &["fd12::9"]),
            ("both.test", &["10.1.0.9", "10.1.0.6"]),
            ("pod.test", &["127.0.0.1"]),
            ("meta.test", &["169.254.169.254"]),
            ("azure.test", &["168.63.129.16"]),
            ("nat64.test", &["64:ff9b::a01:5"]),
        ];
        let list = [
            "app.test=10.1.0.0/16",
            "app.test:8443=10.1.0.5",
            "moved.test=10.1.0.0/16",
            "vault.test=10.1.0.9",
            "alias.test=10.1.0.0/16",
            "alias6.test=fd12::/16",
            "both.test=10.1.0.0/16",
            "pod.test=127.0.0.1",
            "meta.test=169.254.169.254",
            "azure.test=168.63.129.16",
            "nat64.test=64:ff9b::/96",
        ];
        let internal = list.map(|s| Internal::parse(s).unwrap());
        let mut agent = Reach::agent("vault.test", internal.to_vec());
        agent.lookup = fixed(names);
        let mut blind = Reach::agent("gone.test", internal.into());
        blind.lookup = fixed(names);
        for (host, port, want) in [
            ("app.test", 443, Some("10.1.0.5")),
            ("app.test", 8443, Some("10.1.0.5")),
            ("app.test", 80, None),
            ("app.test", 22, None),
            ("other.test", 443, None),
            ("moved.test", 443, None),
            ("vault.test", 443, None),
            ("alias.test", 443, None),
            ("alias6.test", 443, None),
            ("both.test", 443, Some("10.1.0.6")),
            ("pod.test", 443, None),
            ("meta.test", 443, None),
            ("azure.test", 443, None),
            ("nat64.test", 443, None),
        ] {
            let place = (host.to_owned(), port);
            let got = match agent.addresses(&place).await {
                Dial::To(a) => Some(a),
                _ => None,
            };
            let want = want.map(|w| vec![w.parse::<IpAddr>().unwrap()]);
            assert_eq!(got, want, "{place:?}");
            let blind = blind.addresses(&place).await;
            assert!(matches!(blind, Dial::Refused), "the vault has no address");
        }
    }

    /// A name server that changes its mind: allowed at first, the loopback of the pod afterwards.
    #[tokio::test]
    async fn dns_rebinding_gains_nothing() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = good.local_addr().unwrap().port();
        let bad = TcpListener::bind(("127.0.0.2", port)).await.unwrap();
        tokio::spawn(async move { while good.accept().await.is_ok() {} });
        let asked = Arc::new(AtomicUsize::new(0));
        let a = Arc::clone(&asked);
        let item = [format!("http://site.test:{port}")];
        let mut reach = Reach::sign_in(
            &item,
            &[],
            vec![Internal::parse(&format!("site.test:{port}=127.0.0.1")).unwrap()],
        );
        reach.closed = |_| false;
        reach.lookup = Box::new(move |_| {
            let odd = a.fetch_add(1, Ordering::SeqCst) % 2 == 1;
            let ip = if odd { "127.0.0.2" } else { "127.0.0.1" };
            Box::pin(async move { vec![ip.parse().unwrap()] })
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap().to_string();
        let f = Filter::serve(listener, reach);
        for i in 0..6 {
            let (code, _) = ask(&proxy, "site.test", port).await;
            assert_eq!(code, if i % 2 == 0 { 0 } else { 2 }, "{i}");
            assert_eq!(
                asked.load(Ordering::SeqCst),
                i + 1,
                "one lookup for one connection"
            );
        }
        let reached = tokio::time::timeout(Duration::from_millis(200), bad.accept()).await;
        assert!(reached.is_err());
        assert_eq!(
            f.refused(),
            [format!("site.test:{port} (address not allowed)")]
        );
    }

    #[tokio::test]
    async fn connections_are_limited() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap().to_string();
        let _f = Filter::serve(listener, Reach::sign_in(&[], &[], vec![]));
        let mut open = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let mut c = TcpStream::connect(&proxy).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap();
            c.read_exact(&mut [0; 2]).await.unwrap();
            open.push(c);
        }
        let mut more = TcpStream::connect(&proxy).await.unwrap();
        more.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0; 2];
        let wait = Duration::from_millis(200);
        assert!(
            tokio::time::timeout(wait, more.read_exact(&mut b))
                .await
                .is_err()
        );
        open.pop();
        more.read_exact(&mut b).await.unwrap();
    }
}
