//! The one place where this program leaves something for others: the socket of the SSH agent, and exported certificates.
//!
//! Every run has a directory of its own in the configured one. After it is made it is only used through an open handle, so
//! nobody can lead a write somewhere else by putting a link or another directory in its place.

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, mkdirat, openat, unlinkat};
use rustix::io::Errno;
use time::OffsetDateTime;

use crate::owndir::{Kind, LOCK};

const SOCKET: &str = "ssh.sock";
const EXPORT: &str = "tls-";
const PRIVATE_DIR: Mode = Mode::RWXU;
const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);
/// The longest path a socket can have.
const MAX_SOCKET_PATH: usize = 107;

const DIRS: Kind = Kind {
    prefix: "run-",
    mark: b"shared by vaultwarden-mcp\n",
    holds: |name| name == SOCKET || name.starts_with(EXPORT),
};

/// Whether clients could open the socket of a run in this directory.
#[must_use]
pub fn fits(base: &Path) -> bool {
    base.join("run-123456").join(SOCKET).as_os_str().len() <= MAX_SOCKET_PATH
}

/// Files that were written together.
struct Export {
    name: String,
    dir: OwnedFd,
    files: Vec<&'static str>,
    until: OffsetDateTime,
}

struct Run {
    path: PathBuf,
    dir: OwnedFd,
    exports: Vec<Export>,
    /// Held while this process lives, so that the next one leaves the directory alone.
    _lock: File,
}

/// The directory of this run. `None` once it is closed: nothing can be written after that.
pub struct Share(Mutex<Option<Run>>);

/// Opens a directory below another one and makes sure that it is private.
fn open_dir(at: impl std::os::fd::AsFd, name: impl rustix::path::Arg) -> std::io::Result<OwnedFd> {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = openat(at, name, flags, Mode::empty())?;
    let st = fstat(&dir)?;
    let private = Mode::from_raw_mode(st.st_mode) == PRIVATE_DIR;
    if st.st_uid != rustix::process::geteuid().as_raw() || !private {
        return Err(Errno::PERM.into());
    }
    Ok(dir)
}

impl Export {
    /// Removes the files, and the directory unless somebody put something else there.
    fn remove(&self, run: &OwnedFd) {
        for f in &self.files {
            let _ = unlinkat(&self.dir, *f, AtFlags::empty());
        }
        let _ = unlinkat(run, self.name.as_str(), AtFlags::REMOVEDIR);
    }

    fn write(&mut self, files: &[(&'static str, &[u8])]) -> std::io::Result<()> {
        // `EXCL`: made new, or not at all; a link counts as existing
        let flags =
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        for (name, content) in files {
            let f = openat(&self.dir, *name, flags, PRIVATE_FILE)?;
            self.files.push(name);
            File::from(f).write_all(content)?;
        }
        Ok(())
    }
}

impl Run {
    fn close(&self) {
        for e in &self.exports {
            e.remove(&self.dir);
        }
        let _ = unlinkat(&self.dir, SOCKET, AtFlags::empty());
        let _ = unlinkat(&self.dir, LOCK, AtFlags::empty());
        let _ = std::fs::remove_dir(&self.path); // only if it is empty
    }
}

impl Share {
    /// Makes the directory of this run, and `base` if only that is missing, and removes those of runs that were killed.
    ///
    /// # Errors
    /// The error of the operating system.
    pub fn open(base: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        // `/run/user/...` is empty after each login
        match std::fs::DirBuilder::new().mode(0o700).create(base) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        DIRS.sweep(base);
        let (dir, lock) = DIRS.make(base)?;
        let handle = open_dir(CWD, dir.path())?;
        Ok(Share(Mutex::new(Some(Run {
            path: dir.keep(),
            dir: handle,
            exports: Vec::new(),
            _lock: lock,
        }))))
    }

    fn run(&self) -> std::sync::MutexGuard<'_, Option<Run>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The socket of the SSH agent, with mode 0600 before anybody can connect.
    ///
    /// # Errors
    /// The error of the operating system.
    pub fn socket(&self) -> std::io::Result<UnixListener> {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let run = self.run();
        let run = run.as_ref().ok_or(Errno::NOENT)?;
        let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
        let s = rustix::net::socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
        // the open directory, whatever its path leads to by now
        let at = format!("/proc/self/fd/{}/{SOCKET}", run.dir.as_raw_fd());
        rustix::net::bind(&s, &SocketAddrUnix::new(at)?)?;
        rustix::fs::chmodat(&run.dir, SOCKET, PRIVATE_FILE, AtFlags::empty())?;
        rustix::net::listen(&s, 16)?;
        Ok(s.into())
    }

    /// Where agents find the socket.
    #[must_use]
    pub fn socket_path(&self) -> Option<PathBuf> {
        self.run().as_ref().map(|r| r.path.join(SOCKET))
    }

    /// Writes files into a new directory and returns its path. They are removed at the given time, or by [`Share::close`].
    ///
    /// # Errors
    /// The error of the operating system. Nothing is left then.
    pub fn write(
        &self,
        files: &[(&'static str, &[u8])],
        until: OffsetDateTime,
    ) -> std::io::Result<PathBuf> {
        let mut run = self.run();
        let run = run.as_mut().ok_or(Errno::NOENT)?;
        let mut n = 0;
        let name = loop {
            n += 1;
            let name = format!("{EXPORT}{n}");
            match mkdirat(&run.dir, name.as_str(), PRIVATE_DIR) {
                Ok(()) => break name,
                Err(Errno::EXIST) if n < 10_000 => {}
                Err(e) => return Err(e.into()),
            }
        };
        let mut export = Export {
            dir: open_dir(&run.dir, name.as_str())?,
            name,
            files: Vec::new(),
            until,
        };
        if let Err(e) = export.write(files) {
            export.remove(&run.dir);
            return Err(e);
        }
        let path = run.path.join(&export.name);
        run.exports.push(export);
        Ok(path)
    }

    /// Removes files whose time is over, and returns how many exports that were.
    pub fn expire(&self, now: OffsetDateTime) -> usize {
        let mut run = self.run();
        let Some(Run { dir, exports, .. }) = run.as_mut() else {
            return 0;
        };
        let before = exports.len();
        exports.retain(|e| {
            let stays = e.until > now;
            if !stays {
                e.remove(dir);
            }
            stays
        });
        before - exports.len()
    }

    /// Removes everything.
    pub fn close(&self) {
        if let Some(run) = self.run().take() {
            run.close();
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, symlink};
    use time::Duration;

    fn names(p: &Path) -> Vec<String> {
        let mut v: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    #[test]
    fn files_are_private_and_go_away() {
        let base = tempfile::tempdir().unwrap();
        let s = Share::open(base.path()).unwrap();
        let now = OffsetDateTime::now_utc();
        let hour = now + Duration::HOUR;
        let a = s
            .write(&[("cert.pem", b"c"), ("key.pem", b"k")], now)
            .unwrap();
        let b = s.write(&[("key.pem", b"k2")], hour).unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(a.join("key.pem")).unwrap(), b"k");
        assert_eq!((mode(&a), mode(&a.join("key.pem"))), (0o700, 0o600));
        assert_eq!(mode(a.parent().unwrap()), 0o700);
        let _listener = s.socket().unwrap();
        let socket = s.socket_path().unwrap();
        assert_eq!(mode(&socket), 0o600);
        std::os::unix::net::UnixStream::connect(&socket).unwrap();
        assert_eq!((s.expire(now), s.expire(now)), (1, 0));
        assert!(!a.exists() && b.join("key.pem").exists());
        s.close();
        assert_eq!(names(base.path()), Vec::<String>::new());
        assert!(s.write(&[("key.pem", b"k")], hour).is_err(), "closed");
        assert!(s.socket().is_err() && s.socket_path().is_none());
    }

    #[test]
    fn nothing_is_followed_or_overwritten() {
        let base = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let s = Share::open(base.path()).unwrap();
        let run = s.socket_path().unwrap().parent().unwrap().to_owned();
        let hour = OffsetDateTime::now_utc() + Duration::HOUR;
        // names that are taken: by a link to somewhere else, and by a file
        symlink(outside.path(), run.join("tls-1")).unwrap();
        std::fs::write(run.join("tls-2"), "mine").unwrap();
        let p = s.write(&[("key.pem", b"k")], hour).unwrap();
        assert!(p.ends_with("tls-3"), "{p:?}");
        // the same file twice: the second one is refused, and nothing of the export is left
        assert!(s.write(&[("a", b"1"), ("a", b"2")], hour).is_err());
        assert!(!run.join("tls-4").exists());
        // another directory in the place of ours: writes go to ours all the same
        let moved = base.path().join("moved");
        std::fs::rename(&run, &moved).unwrap();
        symlink(outside.path(), &run).unwrap();
        s.write(&[("key.pem", b"k")], hour).unwrap();
        let _listener = s.socket().unwrap();
        assert!(moved.join("tls-4/key.pem").exists() && moved.join(SOCKET).exists());
        assert_eq!(names(outside.path()), Vec::<String>::new());
        s.close();
        assert_eq!(
            names(&moved),
            ["tls-1", "tls-2"],
            "only what others put there"
        );
        assert_eq!(std::fs::read(moved.join("tls-2")).unwrap(), b"mine");
    }

    #[test]
    fn a_killed_run_is_removed_by_the_next() {
        let base = tempfile::tempdir().unwrap();
        let hour = OffsetDateTime::now_utc() + Duration::HOUR;
        let live = Share::open(base.path()).unwrap();
        let live_path = live.write(&[("key.pem", b"k")], hour).unwrap();
        let dead = Share::open(base.path()).unwrap();
        let dead_path = dead.write(&[("key.pem", b"k")], hour).unwrap();
        let _ = dead.socket().unwrap();
        // as after `kill -9`: the lock is gone, the files are not
        drop(dead.run().take());
        assert!(dead_path.join("key.pem").exists());
        let next = Share::open(base.path()).unwrap();
        assert!(!dead_path.parent().unwrap().exists());
        assert!(live_path.join("key.pem").exists());
        drop((live, next));
        assert_eq!(names(base.path()), Vec::<String>::new());
        // the configured directory is made if it is missing, but not its parents
        let new = base.path().join("new");
        drop(Share::open(&new).unwrap());
        assert_eq!(mode(&new), 0o700);
        assert!(Share::open(&base.path().join("a/b")).is_err());
    }

    #[test]
    fn long_paths_are_refused() {
        assert!(fits(Path::new("/run/user/1000/vaultwarden-mcp")));
        assert!(!fits(Path::new(&format!("/{}", "x".repeat(100)))));
    }
}
