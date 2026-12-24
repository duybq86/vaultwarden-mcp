//! Private directories that a killed process may leave behind, and that the next one then removes.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{FlockOperation, OFlags, flock};

/// The name of the lock file.
pub const LOCK: &str = "lock";
/// Its name until it is locked and complete.
pub const NEW_LOCK: &str = "lock.new";
/// Making a directory takes milliseconds. One that is unfinished for this long was given up.
const UNFINISHED: Duration = Duration::from_secs(600);

/// What the directories of one purpose look like.
pub struct Kind {
    pub prefix: &'static str,
    /// The content of the lock file. It tells our directories from others that happen to have the same name.
    pub mark: &'static [u8],
    /// Whether an entry with this name can be ours. [`Kind::sweep`] leaves a directory with anything else in it alone.
    pub holds: fn(&str) -> bool,
}

/// The metadata of a directory of this user.
fn ours(dir: &Path) -> Option<std::fs::Metadata> {
    use std::os::unix::fs::MetadataExt as _;
    let me = rustix::process::geteuid().as_raw();
    std::fs::symlink_metadata(dir)
        .ok()
        .filter(|m| m.is_dir() && m.uid() == me)
}

/// Whether nobody else may use it.
fn private(m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    m.mode() & 0o077 == 0
}

impl Kind {
    /// Makes a directory. The lock file gets its name when it is locked and complete, so that [`Kind::sweep`]
    /// never sees one that nobody holds yet.
    pub fn make(&self, base: &Path) -> std::io::Result<(tempfile::TempDir, File)> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::Builder::new()
            .prefix(self.prefix)
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(base)?;
        let new = dir.path().join(NEW_LOCK);
        let mut lock = File::create_new(&new)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        lock.write_all(self.mark)?;
        std::fs::rename(new, dir.path().join(LOCK))?;
        Ok((dir, lock))
    }

    /// Removes an empty directory that [`Kind::make`] could not fill because the process was killed. Emptiness cannot prove whose
    /// it is, but nothing is lost with it. The age keeps this away from one that is being made right now.
    fn sweep_empty(&self, dir: &Path) {
        let old = |m: &std::fs::Metadata| {
            m.modified()
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|t| t > UNFINISHED)
        };
        let random = dir
            .file_name()
            .and_then(|n| n.to_str()?.strip_prefix(self.prefix))
            .is_some_and(|r| r.len() == 6 && r.bytes().all(|b| b.is_ascii_alphanumeric()));
        if random && ours(dir).is_some_and(|m| private(&m) && old(&m)) {
            let _ = std::fs::remove_dir(dir); // fails if there is anything in it
        }
    }

    /// Whether a directory was made by [`Kind::make`] and nobody uses it any more. `name` is the name of the lock file. The returned
    /// file holds its lock.
    fn abandoned(&self, dir: &Path, name: &str) -> Option<File> {
        use std::os::unix::fs::OpenOptionsExt as _;
        ours(dir)?;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed())
            .open(dir.join(name))
            .ok()?;
        if !lock.metadata().ok()?.is_file() {
            return None;
        }
        let mut mark = Vec::new();
        (&lock)
            .take(self.mark.len() as u64 + 1)
            .read_to_end(&mut mark)
            .ok()?;
        if mark != self.mark {
            return None;
        }
        // Only now: a file without the mark may be one that its maker is about to lock.
        flock(&lock, FlockOperation::NonBlockingLockExclusive).ok()?;
        Some(lock)
    }

    /// The directories that were made by [`Kind::make`] and that nobody uses any more, whatever is in them by now. The file holds
    /// the lock of its directory.
    pub fn dead(&self, base: &Path) -> Vec<(PathBuf, File)> {
        self.all(base)
            .filter_map(|dir| {
                let lock = [LOCK, NEW_LOCK]
                    .iter()
                    .find_map(|n| self.abandoned(&dir, n))?;
                Some((dir, lock))
            })
            .collect()
    }

    fn all(&self, base: &Path) -> impl Iterator<Item = PathBuf> {
        std::fs::read_dir(base)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(self.prefix))
            .map(|e| e.path())
    }

    /// Whether nothing is in a directory but what belongs there.
    fn only_ours(&self, dir: &Path) -> bool {
        let known = |n: &str| [LOCK, NEW_LOCK].contains(&n) || (self.holds)(n);
        ours(dir).as_ref().is_some_and(private)
            && std::fs::read_dir(dir).is_ok_and(|mut d| {
                d.all(|e| e.is_ok_and(|e| e.file_name().to_str().is_some_and(known)))
            })
    }

    /// Removes directories whose Vaultwarden MCP was killed before it could do so.
    pub fn sweep(&self, base: &Path) {
        // The mark is written under the lock. So a file that has it and is not locked belongs to a dead process, also under
        // its first name.
        for (dir, _lock) in self.dead(base) {
            if self.only_ours(&dir) {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
        for dir in self.all(base) {
            self.sweep_empty(&dir);
        }
    }
}

/// Waits until nobody holds the lock of a directory. A test that starts a program at the same moment shares our open files with it
/// until that program runs.
#[cfg(test)]
pub fn wait_released(dir: &Path) {
    let lock = File::open(dir.join(LOCK)).unwrap();
    for _ in 0..500 {
        if flock(&lock, FlockOperation::NonBlockingLockExclusive).is_ok() {
            return flock(&lock, FlockOperation::Unlock).unwrap();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the lock is still held");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::DIRS;

    #[test]
    fn sweeps_only_what_nobody_holds() {
        let base = tempfile::tempdir().unwrap();
        // in use
        let (held, _lock) = DIRS.make(base.path()).unwrap();
        // left behind
        let (dead, lock) = DIRS.make(base.path()).unwrap();
        drop(lock);
        wait_released(dead.path());
        std::fs::create_dir_all(dead.path().join("profile").join("Default")).unwrap();
        // the same name, but not ours, or not surely ours
        let make = |n: &str, mark: &[u8], extra: Option<&str>, mode: u32| {
            use std::os::unix::fs::PermissionsExt as _;
            let d = base.path().join(n);
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join(LOCK), mark).unwrap();
            if let Some(x) = extra {
                std::fs::write(d.join(x), "").unwrap();
            }
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        make("other", DIRS.mark, None, 0o700);
        make("vaultwarden-mcp-extra", DIRS.mark, Some("notes"), 0o700);
        make("vaultwarden-mcp-foreign", b"", None, 0o700);
        make(
            "vaultwarden-mcp-longer",
            &[DIRS.mark, b"x"].concat(),
            None,
            0o700,
        );
        make("vaultwarden-mcp-open", DIRS.mark, None, 0o755);
        std::fs::create_dir(base.path().join("vaultwarden-mcp-nolock")).unwrap();
        let mut want: Vec<_> = [
            "other",
            "vaultwarden-mcp-extra",
            "vaultwarden-mcp-foreign",
            "vaultwarden-mcp-longer",
            "vaultwarden-mcp-nolock",
            "vaultwarden-mcp-open",
        ]
        .map(str::to_owned)
        .into();
        want.push(
            held.path()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned(),
        );
        want.sort();
        DIRS.sweep(base.path());
        let mut left: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, want);
    }

    #[test]
    fn sweeps_unfinished_directories_only_when_sure() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tempfile::tempdir().unwrap();
        for (name, content, old, stays) in [
            ("vaultwarden-mcp-empty1", None, true, false),
            ("vaultwarden-mcp-fresh1", None, false, true),
            ("vaultwarden-mcp-my-own-name", None, true, true),
            ("vaultwarden-mcp-marked", Some(DIRS.mark), false, false),
            ("vaultwarden-mcp-blank1", Some(&b""[..]), true, true),
            ("vaultwarden-mcp-other1", Some(&b"mine"[..]), true, true),
        ] {
            let d = base.path().join(name);
            std::fs::create_dir(&d).unwrap();
            if let Some(c) = content {
                std::fs::write(d.join(NEW_LOCK), c).unwrap();
            }
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            if old {
                let t = std::time::SystemTime::now() - UNFINISHED * 2;
                File::open(&d).unwrap().set_modified(t).unwrap();
            }
            DIRS.sweep(base.path());
            assert_eq!(d.exists(), stays, "{name}");
        }
        // one that is being made: marked, but locked
        let d = base.path().join("vaultwarden-mcp-making");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(d.join(NEW_LOCK), DIRS.mark).unwrap();
        let f = File::open(d.join(NEW_LOCK)).unwrap();
        flock(&f, FlockOperation::NonBlockingLockExclusive).unwrap();
        DIRS.sweep(base.path());
        assert!(d.exists());
    }

    /// Many at once make and sweep: nobody loses a directory in use, and nobody fails to lock its own.
    #[test]
    fn making_and_sweeping_do_not_race() {
        let base = tempfile::tempdir().unwrap();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..200 {
                        let (dir, _lock) = DIRS.make(base.path()).unwrap();
                        DIRS.sweep(base.path());
                        assert!(dir.path().join(LOCK).exists());
                    }
                });
            }
        });
    }
}
