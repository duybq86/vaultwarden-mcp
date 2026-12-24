//! The questions that the standard library cannot answer on Windows: who may use an open file, where it is, and who is running this
//! program. The answers are text, so that everything that judges them is safe code elsewhere. This crate exists because the main
//! one forbids `unsafe`. It is empty on other systems.
#![cfg(windows)]

use std::fs::File;
use std::io::{Error, Result};
use std::os::windows::io::AsRawHandle as _;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, OWNER_SECURITY_INFORMATION, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Memory that Windows allocated and that `LocalFree` gives back.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a function that documents `LocalFree` for it, and is freed only here. Null is allowed.
        unsafe { LocalFree(self.0) };
    }
}

/// Copies text that ends with a zero.
///
/// # Safety
/// `text` points to such text.
unsafe fn copy(text: *const u16) -> String {
    let mut n = 0;
    // SAFETY: no read goes past the zero that the caller promises.
    let all = unsafe {
        while *text.add(n) != 0 {
            n += 1;
        }
        std::slice::from_raw_parts(text, n)
    };
    String::from_utf16_lossy(all)
}

/// The owner and the access list of an open file, in the security descriptor definition language.
///
/// # Errors
/// Those of the system.
pub fn descriptor(file: &File) -> Result<String> {
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut found = null_mut();
    // SAFETY: the handle is open as long as `file` is borrowed. The parts that are not wanted may be null.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            what,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut found,
        )
    };
    if code != 0 {
        return Err(Error::from_raw_os_error(code.cast_signed()));
    }
    let found = Local(found);
    let mut text = null_mut();
    // SAFETY: `found` holds the descriptor from above. The length is not wanted and may be null.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            found.0,
            SDDL_REVISION_1,
            what,
            &raw mut text,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(Error::last_os_error());
    }
    let text = Local(text.cast());
    // SAFETY: the call above made this text, and `text` keeps it until the end.
    Ok(unsafe { copy(text.0.cast()) })
}

/// The full path of an open file, without links: `\\?\C:\...` on a drive, `\\?\UNC\...` on another machine.
///
/// # Errors
/// Those of the system, also when the file is on no drive and no other machine.
pub fn path(file: &File) -> Result<String> {
    // longer than any path
    let mut room = vec![0u16; 1 << 16];
    // SAFETY: the handle is open as long as `file` is borrowed, and the size is that of `room`.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            room.as_mut_ptr(),
            room.len() as u32,
            0, // the normal name, with a drive letter
        )
    };
    match room.get(..n as usize) {
        Some(text @ [_, ..]) => Ok(String::from_utf16_lossy(text)),
        _ => Err(Error::last_os_error()),
    }
}

/// The security identifier (`S-1-...`) of the user that runs this program.
///
/// # Errors
/// Those of the system.
pub fn user() -> Result<String> {
    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle was opened below and is closed only here.
            unsafe { CloseHandle(self.0) };
        }
    }
    let mut token = null_mut();
    // SAFETY: the handle of the own process is always valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(Error::last_os_error());
    }
    let token = Token(token);
    // Larger than the structure with the longest identifier (68 bytes). Of a type that aligns it for the pointer in it.
    let mut room = [0u64; 32];
    let mut used = 0;
    // SAFETY: the size is that of `room`.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            room.as_mut_ptr().cast(),
            size_of_val(&room) as u32,
            &raw mut used,
        )
    };
    if ok == 0 {
        return Err(Error::last_os_error());
    }
    let mut text = null_mut();
    // SAFETY: the call above filled `room` with a TOKEN_USER, whose identifier lies in `room` too.
    if unsafe {
        ConvertSidToStringSidW(
            (*room.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            &raw mut text,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    let text = Local(text.cast());
    // SAFETY: as in `descriptor`.
    Ok(unsafe { copy(text.0.cast()) })
}
