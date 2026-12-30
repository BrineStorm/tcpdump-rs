//! The calls of unistd.h, grp.h and pwd.h that tcpdump.c makes to give up
//! the rights of root or of a set-user-ID program. tcpdump for Windows
//! makes none of them.

use std::ffi::{CStr, CString, c_char, c_int};
use std::sync::{Mutex, PoisonError};

/// getpwnam and initgroups read the user databases through buffers of the C
/// library, so the calls go one at a time.
static LOOKUP: Mutex<()> = Mutex::new(());

/// The start of `struct passwd`, the same in glibc, musl, macOS and the BSDs.
/// `uid_t` and `gid_t` are 32 bits on all of them.
#[repr(C)]
struct Passwd {
    pw_name: *const c_char,
    pw_passwd: *const c_char,
    pw_uid: u32,
    pw_gid: u32,
}

unsafe extern "C" {
    safe fn getuid() -> u32;
    safe fn geteuid() -> u32;
    safe fn getgid() -> u32;
    safe fn setuid(uid: u32) -> c_int;
    safe fn setgid(gid: u32) -> c_int;
    /// pwd.h of NetBSD renames it to the function of its 64-bit `time_t`.
    #[cfg_attr(target_os = "netbsd", link_name = "__getpwnam50")]
    fn getpwnam(name: *const c_char) -> *const Passwd;
    /// The group is `int` on macOS and `gid_t` elsewhere, 32 bits either way.
    fn initgroups(user: *const c_char, group: u32) -> c_int;
}

/// A user of the system as `getpwnam` gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: CString,
    pub uid: u32,
    pub gid: u32,
}

/// `getpwnam`, or `None` when the system has no such user.
pub fn find_user(name: &[u8]) -> Option<User> {
    let name = CString::new(name).ok()?;
    let _guard = LOOKUP.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: the name is a C string. The C library keeps the entry until the
    // next call into the password database, and the fields are copied out
    // before the lock lets another call in.
    unsafe {
        let pw = getpwnam(name.as_ptr());
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        Some(User {
            name: CStr::from_ptr((*pw).pw_name).to_owned(),
            uid: (*pw).pw_uid,
            gid: (*pw).pw_gid,
        })
    }
}

/// Whether the program runs as root by its real or its effective user.
pub fn is_root() -> bool {
    getuid() == 0 || geteuid() == 0
}

/// Gives the process back to the user who started it, so that a
/// set-user-ID or set-group-ID program keeps no more rights than it needs
/// to open the device. Returns whether both calls succeed.
pub fn drop_set_ids() -> bool {
    setgid(getgid()) == 0 && setuid(getuid()) == 0
}

/// `initgroups`, `setgid` and `setuid` to the user, in the order of
/// tcpdump.c, droproot. The error is the text of `strerror`.
pub fn become_user(user: &User) -> Result<(), String> {
    let _guard = LOOKUP.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: the name is a C string that lives through the call.
    let ok = unsafe { initgroups(user.name.as_ptr(), user.gid) } == 0
        && setgid(user.gid) == 0
        && setuid(user.uid) == 0;
    if ok { Ok(()) } else { Err(last_error_text()) }
}

/// `strerror(errno)`, the text that `pcap_strerror` gives on a Unix.
fn last_error_text() -> String {
    let error = std::io::Error::last_os_error();
    let errno = error.raw_os_error().unwrap_or(0);
    // std adds the number after the text of the C library.
    let text = error.to_string();
    text.strip_suffix(&format!(" (os error {errno})"))
        .unwrap_or(&text)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users_are_found_by_name() {
        let root = find_user(b"root").expect("root");
        assert_eq!((root.uid, root.name.as_bytes()), (0, &b"root"[..]));
        assert_eq!(find_user(b"no such user of tcpdump"), None);
        assert_eq!(find_user(b"nul\0inside"), None);
    }

    #[test]
    fn errors_have_the_text_of_the_c_library() {
        assert_eq!(setgid(getgid()), 0);
        // errno.h, ENOENT. The text is the same on every Unix.
        assert!(std::fs::File::open("/no such file").is_err());
        assert_eq!(last_error_text(), "No such file or directory");
    }
}
