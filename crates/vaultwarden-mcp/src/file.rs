//! Files that hold secrets: who else can read them.

use std::path::Path;

use zeroize::Zeroizing;

/// Why a file was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Missing,
    Unsafe,
}

const MAX_FILE: u64 = 1 << 20;

/// Shorter tokens are refused, since somebody may have made them up.
const MIN_TOKEN: usize = 32;

/// The token in the content of a file. `None` when it is too short or has spaces.
#[must_use]
pub fn token(raw: &[u8]) -> Option<&[u8]> {
    let t = raw.trim_ascii();
    (t.len() >= MIN_TOKEN && t.iter().all(u8::is_ascii_graphic)).then_some(t)
}

/// Opens a file once, checks that open file, and reads it. Checking the path and opening it later would let someone put
/// another file there in between. The file must be a regular file of this user or root, without any of the permission
/// bits in `forbidden`. Symbolic links are followed (Kubernetes mounts secrets that way); the owner check covers the target.
///
/// # Errors
/// [`Refused`].
#[cfg(unix)]
pub fn read_checked(path: &Path, forbidden: u32) -> Result<Zeroizing<Vec<u8>>, Refused> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let f = std::fs::OpenOptions::new()
        .read(true)
        // do not wait for the writer of a named pipe
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
        .map_err(|_| Refused::Missing)?;
    let m = f.metadata().map_err(|_| Refused::Missing)?;
    let me = rustix::process::geteuid().as_raw();
    if !m.is_file()
        || (m.uid() != me && m.uid() != 0)
        || m.mode() & forbidden != 0
        || m.len() > MAX_FILE
    {
        return Err(Refused::Unsafe);
    }
    let mut out = Zeroizing::new(Vec::new());
    f.take(MAX_FILE)
        .read_to_end(&mut out)
        .map_err(|_| Refused::Missing)?;
    Ok(out)
}

/// Reads a file that nobody but this user and the administrator of the machine may read or change.
///
/// # Errors
/// [`Refused`].
#[cfg(unix)]
pub fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>, Refused> {
    read_checked(path, 0o077)
}

/// The same on Windows, which has no permission bits but a list of who may do what. The list is that of the open file, and nobody
/// can change or replace the file while it is open.
///
/// # Errors
/// [`Refused`].
#[cfg(windows)]
pub fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>, Refused> {
    use std::io::Read as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_SHARE_READ: u32 = 1;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|_| Refused::Missing)?;
    let m = f.metadata().map_err(|_| Refused::Missing)?;
    let list = winacl::descriptor(&f).map_err(|_| Refused::Unsafe)?;
    let me = winacl::user().map_err(|_| Refused::Unsafe)?;
    if !m.is_file() || m.len() > MAX_FILE || !only_for(&list, &me) {
        return Err(Refused::Unsafe);
    }
    let mut out = Zeroizing::new(Vec::new());
    f.take(MAX_FILE)
        .read_to_end(&mut out)
        .map_err(|_| Refused::Missing)?;
    Ok(out)
}

/// Whether a security descriptor gives access to nobody but `me`, the system and the administrators, who can read everything anyway.
/// Its form is `O:<owner>D:<flags>(<type>;<flags>;<rights>;<object>;<inherited object>;<who>)...`. Whatever is not known here counts
/// as access for others: also a file without a list, which everybody may read.
#[cfg(any(windows, test))]
fn only_for(descriptor: &str, me: &str) -> bool {
    // SY: the system, BA: the group of administrators, LA: the first one of them, OW: the owner, who is checked as well
    let fine = |who: &str| who == me || ["SY", "BA", "LA"].contains(&who);
    let Some((owner, list)) = descriptor
        .strip_prefix("O:")
        .and_then(|d| d.split_once("D:"))
    else {
        return false;
    };
    // no list at all is written as a flag
    let Some((flags, entries)) = list.split_once('(') else {
        return false;
    };
    let Some(entries) = entries.strip_suffix(')') else {
        return false;
    };
    fine(owner)
        && flags.bytes().all(|b| b.is_ascii_uppercase())
        && !flags.contains("NO_ACCESS_CONTROL")
        && entries.split(")(").all(|e| {
            let e: Vec<&str> = e.split(';').collect();
            match e[..] {
                ["D", ..] => true,
                ["A", _, _, "", "", who] => fine(who) || who == "OW",
                _ => false,
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_read_a_windows_file() {
        const ME: &str = "S-1-5-21-1-2-3-1001";
        for (d, ok) in [
            (
                "O:S-1-5-21-1-2-3-1001D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)",
                true,
            ),
            (
                "O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-21-1-2-3-1001)",
                true,
            ),
            ("O:S-1-5-21-1-2-3-1001D:(D;;FA;;;WD)(A;;FR;;;OW)", true),
            ("O:LAD:PAI(A;;FA;;;LA)", true),
            // others: everybody, all users, another user, a user with a longer number
            ("O:BAD:AI(A;ID;FA;;;SY)(A;ID;0x1200a9;;;WD)", false),
            (
                "O:BAD:AI(A;;FA;;;S-1-5-21-1-2-3-1001)(A;ID;0x1200a9;;;BU)",
                false,
            ),
            ("O:BAD:(A;;FR;;;S-1-5-21-1-2-3-1002)", false),
            ("O:BAD:(A;;FR;;;S-1-5-21-1-2-3-10011)", false),
            // the owner can give access to himself at any time
            (
                "O:S-1-5-21-1-2-3-1002D:(A;;FA;;;S-1-5-21-1-2-3-1001)",
                false,
            ),
            // no list, no owner, kinds of entries that are not known
            ("O:BAD:NO_ACCESS_CONTROL", false),
            ("O:BAD:NO_ACCESS_CONTROL(A;;FA;;;SY)", false),
            ("O:BA", false),
            ("O:BAD:", false),
            ("D:(A;;FA;;;SY)", false),
            ("O:BAD:(XA;;FA;;;SY;(1))", false),
            ("O:BAD:(OA;;FA;x;;SY)", false),
            ("O:BAD:(A;;FA;;;SY)S:(A;;FA;;;SY)", false),
            ("", false),
        ] {
            assert_eq!(only_for(d, ME), ok, "{d}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_private_file_is_only_for_its_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("t");
        assert_eq!(read_private(&f).unwrap_err(), Refused::Missing);
        std::fs::write(&f, "x").unwrap();
        for (mode, ok) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o604, false),
            (0o620, false),
        ] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(read_private(&f).is_ok(), ok, "{mode:o}");
        }
    }

    /// The commands of the README, and what they have to mend.
    #[cfg(windows)]
    #[test]
    fn a_private_file_is_only_for_its_owner() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("t");
        assert_eq!(read_private(&f).unwrap_err(), Refused::Missing);
        std::fs::write(&f, "x").unwrap();
        let icacls = |args: &[&str]| {
            let r = std::process::Command::new("icacls")
                .arg(&f)
                .args(args)
                .output()
                .unwrap();
            assert!(
                r.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&r.stdout)
            );
        };
        // S-1-1-0: everybody
        icacls(&["/grant", "*S-1-1-0:R"]);
        assert_eq!(read_private(&f).unwrap_err(), Refused::Unsafe);
        let me = format!("*{}:F", winacl::user().unwrap());
        icacls(&["/reset"]);
        icacls(&["/inheritance:r", "/grant:r", &me]);
        assert_eq!(read_private(&f).unwrap().as_slice(), b"x");
    }
}
