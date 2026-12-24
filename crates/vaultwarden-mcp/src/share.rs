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

use rustix::fs::{AtFlags, CWD, Dir, Mode, OFlags, fchmod, fstat, mkdirat, openat, unlinkat};
use rustix::io::Errno;
use serde_json::json;
use time::OffsetDateTime;

use crate::owndir::{Kind, LOCK, NEW_LOCK};

const SOCKET: &str = "ssh.sock";
const EXPORT: &str = "tls-";
/// The files of an export.
pub const CERTIFICATE: &str = "cert.pem";
pub const KEY: &str = "key.pem";
const PRIVATE_DIR: Mode = Mode::RWXU;
const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);
/// The longest path a socket can have.
const MAX_SOCKET_PATH: usize = 107;

const DIRS: Kind = Kind {
    prefix: "run-",
    mark: b"shared by vaultwarden-mcp\n",
    holds: |_| false, // exports are removed file by file, see `sweep`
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
    /// A removal failed, and the log says so.
    stuck: bool,
}

struct Run {
    path: PathBuf,
    dir: OwnedFd,
    /// Counts up for each export and never goes back: a path that was given out must not lead to another key later.
    last: u64,
    exports: Vec<Export>,
    /// Held while this process lives, so that the next one leaves the directory alone.
    _lock: File,
}

/// The directory of this run. `None` once it is closed: nothing can be written after that.
pub struct Share(Mutex<Option<Run>>);

/// Opens a directory of this user below another one. No link is followed.
fn open_own_dir(
    at: impl std::os::fd::AsFd,
    name: impl rustix::path::Arg,
) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = openat(at, name, flags, Mode::empty())?;
    if fstat(&dir)?.st_uid != rustix::process::geteuid().as_raw() {
        return Err(Errno::PERM);
    }
    Ok(dir)
}

/// The same, and makes sure that it is private.
fn open_dir(at: impl std::os::fd::AsFd, name: impl rustix::path::Arg) -> std::io::Result<OwnedFd> {
    let dir = open_own_dir(at, name)?;
    let st = fstat(&dir)?;
    let private = Mode::from_raw_mode(st.st_mode) == PRIVATE_DIR;
    if !private {
        return Err(Errno::PERM.into());
    }
    Ok(dir)
}

/// Writes a line about a directory of a run.
fn log(event: &str, path: &Path) {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    eprintln!("{}", json!({"event": event, "directory": name}));
}

/// Removes these files and nothing else. False when one of them is still there.
fn unlink(dir: &OwnedFd, files: &[&str]) -> bool {
    let _ = fchmod(dir, PRIVATE_DIR); // somebody may have taken away our right to write
    files.iter().fold(true, |gone, f| {
        let r = unlinkat(dir, *f, AtFlags::empty());
        matches!(r, Ok(()) | Err(Errno::NOENT)) && gone
    })
}

/// Removes the exports of a run that was killed. False when a file may still be there.
fn unlink_exports(run: &OwnedFd) -> bool {
    let _ = fchmod(run, PRIVATE_DIR);
    let Ok(entries) = Dir::read_from(run) else {
        return false;
    };
    let mut gone = true;
    for e in entries {
        let Ok(e) = e else {
            return false;
        };
        let name = e.file_name();
        let number = name.to_str().ok().and_then(|n| n.strip_prefix(EXPORT));
        if !number.is_some_and(|n| n.parse::<u64>().is_ok()) {
            continue;
        }
        match open_own_dir(run, name) {
            Ok(dir) => {
                gone &= unlink(&dir, &[CERTIFICATE, KEY]);
                let _ = unlinkat(run, name, AtFlags::REMOVEDIR);
            }
            // a link or a file: not made here
            Err(e) if [Errno::LOOP, Errno::NOTDIR].contains(&e) => {}
            Err(_) => gone = false,
        }
    }
    gone
}

/// The last step for the directory of a run: the socket, the lock and the directory. What others put there stays.
fn finish(dir: &OwnedFd, path: &Path, files_gone: bool) {
    if !(unlink(dir, &[SOCKET]) && files_gone) {
        // the lock file stays, so the next start tries again
        log("exported_files_not_removed", path);
        return;
    }
    unlink(dir, &[LOCK, NEW_LOCK]);
    if std::fs::remove_dir(path).is_err() {
        log("foreign_files_left", path);
    }
}

/// Removes what runs that were killed have left behind.
pub fn sweep(base: &Path) {
    match is_safe(base) {
        Ok(true) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        // somebody else could swap the directories in it while they are removed
        _ => return log("shared_directory_not_safe", base),
    }
    for (path, _lock) in DIRS.dead(base) {
        match open_own_dir(CWD, &path) {
            Ok(dir) => finish(&dir, &path, unlink_exports(&dir)),
            Err(_) => log("exported_files_not_removed", &path),
        }
    }
    DIRS.sweep(base); // those that were not finished
}

/// Whether nobody else can put something into this directory.
fn is_safe(base: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(base)?;
    let me = rustix::process::geteuid().as_raw();
    Ok(m.is_dir() && [me, 0].contains(&m.uid()) && m.mode() & 0o022 == 0)
}

impl Export {
    /// Removes the files, and the directory unless somebody put something else there. False when a file is still there.
    fn remove(&self, run: &OwnedFd) -> bool {
        let gone = unlink(&self.dir, &self.files);
        let _ = unlinkat(run, self.name.as_str(), AtFlags::REMOVEDIR);
        gone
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
        let mut gone = true;
        for e in &self.exports {
            gone &= e.remove(&self.dir);
        }
        finish(&self.dir, &self.path, gone);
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
        if !is_safe(base)? {
            return Err(std::io::Error::other(
                "it must be a directory of this user or root that no one else can write to (chmod go-w)",
            ));
        }
        sweep(base);
        let (dir, lock) = DIRS.make(base)?;
        let handle = open_dir(CWD, dir.path())?;
        Ok(Share(Mutex::new(Some(Run {
            path: dir.keep(),
            dir: handle,
            last: 0,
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
        let name = loop {
            run.last += 1;
            let name = format!("{EXPORT}{}", run.last);
            match mkdirat(&run.dir, name.as_str(), PRIVATE_DIR) {
                Ok(()) => break name,
                Err(Errno::EXIST) => {} // somebody else took it
                Err(e) => return Err(e.into()),
            }
        };
        let mut export = Export {
            dir: open_dir(&run.dir, name.as_str())?,
            name,
            files: Vec::new(),
            until,
            stuck: false,
        };
        if let Err(e) = export.write(files) {
            if !export.remove(&run.dir) {
                export.until = OffsetDateTime::UNIX_EPOCH; // tried again with those whose time is over
                run.exports.push(export);
            }
            return Err(e);
        }
        let path = run.path.join(&export.name);
        run.exports.push(export);
        Ok(path)
    }

    /// Removes files whose time is over, and returns how many exports that were.
    pub fn expire(&self, now: OffsetDateTime) -> usize {
        let mut run = self.run();
        let Some(Run {
            dir, exports, path, ..
        }) = run.as_mut()
        else {
            return 0;
        };
        let before = exports.len();
        exports.retain_mut(|e| {
            if e.until > now {
                return true;
            }
            let gone = e.remove(dir);
            if !gone && !e.stuck {
                e.stuck = true; // tried again each time, but said once
                log("exported_files_not_removed", path);
            }
            !gone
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
    use crate::owndir::wait_released;
    use std::os::unix::fs::{MetadataExt as _, symlink};
    use time::Duration;

    /// A directory that nobody else can write to, whatever the umask is.
    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::Permissions::from_mode(0o700);
        tempfile::Builder::new()
            .permissions(mode)
            .tempdir()
            .unwrap()
    }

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
        let base = private_dir();
        let s = Share::open(base.path()).unwrap();
        let now = OffsetDateTime::now_utc();
        let hour = now + Duration::HOUR;
        let a = s.write(&[(CERTIFICATE, b"c"), (KEY, b"k")], now).unwrap();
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
        let base = private_dir();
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
        assert!(moved.join("tls-5/key.pem").exists() && moved.join(SOCKET).exists());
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
    fn a_path_is_never_used_again() {
        let base = private_dir();
        let s = Share::open(base.path()).unwrap();
        let now = OffsetDateTime::now_utc();
        let mut given = std::collections::HashSet::new();
        for _ in 0..5 {
            let p = s.write(&[(KEY, b"k")], now).unwrap();
            assert_eq!(s.expire(now), 1);
            assert!(!p.exists());
            assert!(given.insert(p));
        }
    }

    /// Keys go, and what others put next to them stays, both at the end and after `kill -9`.
    #[test]
    fn foreign_files_stay_and_keys_do_not() {
        use std::os::unix::fs::PermissionsExt as _;
        let hour = OffsetDateTime::now_utc() + Duration::HOUR;
        for killed in [false, true] {
            let base = private_dir();
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join(KEY), "not ours").unwrap();
            let s = Share::open(base.path()).unwrap();
            let files: [(&'static str, &[u8]); 2] = [(CERTIFICATE, b"c"), (KEY, b"k")];
            let a = s.write(&files, hour).unwrap();
            let b = s.write(&files, hour).unwrap();
            let _listener = s.socket().unwrap();
            let run = a.parent().unwrap();
            std::fs::write(run.join("note"), "x").unwrap();
            std::fs::write(a.join("note"), "x").unwrap();
            std::fs::create_dir(run.join("tls-mine")).unwrap();
            std::fs::write(run.join("tls-mine").join(KEY), "x").unwrap();
            symlink(outside.path(), run.join("tls-77")).unwrap();
            let set = |p: &Path, m| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
            };
            set(&b, 0o500);
            set(run, 0o755);
            if killed {
                drop(s.run().take());
                wait_released(run);
                assert!(a.join(KEY).exists() && b.join(KEY).exists());
                sweep(base.path());
            } else {
                s.close();
            }
            assert_eq!(names(run), ["note", "tls-1", "tls-77", "tls-mine"]);
            assert_eq!(names(&a), ["note"]);
            assert_eq!(names(&run.join("tls-mine")), [KEY]);
            assert_eq!(names(outside.path()), [KEY]);
        }
    }

    /// A key that cannot be removed now is removed by a later start.
    #[test]
    fn a_failed_removal_is_tried_again() {
        let base = private_dir();
        let s = Share::open(base.path()).unwrap();
        let now = OffsetDateTime::now_utc();
        let p = s.write(&[(KEY, b"k")], now).unwrap();
        // a directory in the place of the file: `unlink` fails also for root
        std::fs::remove_file(p.join(KEY)).unwrap();
        std::fs::create_dir(p.join(KEY)).unwrap();
        assert_eq!(s.expire(now), 0);
        s.close();
        assert!(p.exists());
        std::fs::remove_dir(p.join(KEY)).unwrap();
        std::fs::write(p.join(KEY), "k").unwrap();
        wait_released(p.parent().unwrap());
        sweep(base.path());
        assert_eq!(names(base.path()), Vec::<String>::new());
    }

    #[test]
    fn a_directory_that_others_can_write_to_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = private_dir();
        for (mode, good) in [
            (0o700, true),
            (0o755, true),
            (0o770, false),
            (0o702, false),
            (0o1777, false),
        ] {
            std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(Share::open(base.path()).is_ok(), good, "{mode:o}");
        }
    }

    #[test]
    fn nothing_is_removed_where_others_can_write() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = private_dir();
        let s = Share::open(base.path()).unwrap();
        let hour = OffsetDateTime::now_utc() + Duration::HOUR;
        let p = s.write(&[(KEY, b"k")], hour).unwrap();
        drop(s.run().take());
        wait_released(p.parent().unwrap());
        for (mode, stays) in [(0o777, true), (0o770, true), (0o700, false)] {
            std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            sweep(base.path());
            assert_eq!(p.join(KEY).exists(), stays, "{mode:o}");
        }
    }

    #[test]
    fn a_killed_run_is_removed_by_the_next() {
        let base = private_dir();
        let hour = OffsetDateTime::now_utc() + Duration::HOUR;
        let live = Share::open(base.path()).unwrap();
        let live_path = live.write(&[("key.pem", b"k")], hour).unwrap();
        let dead = Share::open(base.path()).unwrap();
        let dead_path = dead.write(&[("key.pem", b"k")], hour).unwrap();
        let _ = dead.socket().unwrap();
        // as after `kill -9`: the lock is gone, the files are not
        drop(dead.run().take());
        wait_released(dead_path.parent().unwrap());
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
