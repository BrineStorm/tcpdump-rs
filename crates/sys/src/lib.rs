//! Calls into the C library of the system for what std does not have. The
//! original makes the same calls, so the program follows the settings of
//! the machine like the original does. This crate and the capture crate are
//! the only crates of the project with unsafe code, and each call here has a
//! safe wrapper.

#[cfg(not(any(windows, unix)))]
compile_error!("the program calls the C library of Windows or of a Unix");

use std::ffi::c_int;
use std::sync::{Once, OnceLock};

mod netdb;

#[cfg(unix)]
pub use netdb::services;
pub use netdb::{HAS_ETHER_NTOHOST, Service, ether_name, host_name, host_name6, sockets_init};

/// The fields of `struct tm` that every C library has, with the values that
/// the C library gives, and the name of the time zone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tm {
    pub sec: i32,
    pub min: i32,
    pub hour: i32,
    /// The day of the month, from 1.
    pub mday: i32,
    /// The month, from 0.
    pub mon: i32,
    /// The year minus 1900.
    pub year: i32,
    /// The day of the week, 0 for Sunday.
    pub wday: i32,
    /// The day of the year, from 0.
    pub yday: i32,
    pub isdst: i32,
    /// What `%Z` of `strftime` prints. The C library of Windows gives it in
    /// the ANSI code page, which file names of that code page keep.
    pub zone: String,
}

/// `struct tm`. Every C library starts it with these fields in this order.
#[repr(C)]
struct CTm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    /// glibc, musl, macOS and the BSDs.
    #[cfg(unix)]
    tm_gmtoff: std::ffi::c_long,
    /// The name of the zone, which the C library keeps for as long as the
    /// program runs.
    #[cfg(unix)]
    tm_zone: *const std::ffi::c_char,
}

impl CTm {
    fn new() -> CTm {
        CTm {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            #[cfg(unix)]
            tm_gmtoff: 0,
            #[cfg(unix)]
            tm_zone: std::ptr::null(),
        }
    }
}

// The C runtime exports `_tzname` as data, so it is reached through the
// import table.
#[cfg(windows)]
#[link(name = "msvcrt", kind = "dylib")]
unsafe extern "C" {
    /// The names of standard and daylight time.
    static _tzname: [*const std::ffi::c_char; 2];
}

#[cfg(windows)]
unsafe extern "C" {
    safe fn _tzset();
    fn _localtime64_s(tm: *mut CTm, time: *const i64) -> c_int;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn MultiByteToWideChar(
        code_page: u32,
        flags: u32,
        text: *const std::ffi::c_char,
        text_len: c_int,
        wide: *mut u16,
        wide_len: c_int,
    ) -> c_int;
}

/// Text in the ANSI code page, which the C runtime of Windows gives, as
/// fopen of the original would read it in a file name.
#[cfg(windows)]
fn from_ansi(text: &[u8]) -> String {
    /// winnls.h, CP_ACP.
    const CP_ACP: u32 = 0;
    let Ok(len) = c_int::try_from(text.len()) else {
        return String::new();
    };
    if len == 0 {
        return String::new();
    }
    // SAFETY: The call reads `len` bytes of `text` and, without a buffer,
    // only counts the characters.
    let wide_len = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            text.as_ptr().cast(),
            len,
            std::ptr::null_mut(),
            0,
        )
    };
    let mut wide = vec![0u16; usize::try_from(wide_len).unwrap_or(0)];
    // SAFETY: `wide` has room for the `wide_len` characters that the call
    // writes.
    let written = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            text.as_ptr().cast(),
            len,
            wide.as_mut_ptr(),
            wide_len,
        )
    };
    wide.truncate(usize::try_from(written).unwrap_or(0));
    String::from_utf16_lossy(&wide)
}

#[cfg(unix)]
unsafe extern "C" {
    safe fn tzset();
    fn localtime_r(time: *const std::ffi::c_long, tm: *mut CTm) -> *mut CTm;
}

#[cfg(unix)]
unsafe extern "C" {
    fn if_indextoname(
        index: std::ffi::c_uint,
        name: *mut std::ffi::c_char,
    ) -> *mut std::ffi::c_char;
}

/// The name of the network interface with this index on this machine,
/// `if_indextoname` of net/if.h. tcpdump for Windows is built without
/// net/if.h, so there it is always `None`. print-sll.c, sll2_if_print.
pub fn interface_name(index: u32) -> Option<Vec<u8>> {
    #[cfg(unix)]
    {
        /// IF_NAMESIZE of net/if.h on Linux, the BSDs and macOS.
        const IF_NAMESIZE: usize = 16;
        let mut name = [0u8; IF_NAMESIZE];
        // SAFETY: `name` has the IF_NAMESIZE bytes that the call may write,
        // the NUL included.
        let found = unsafe { if_indextoname(index, name.as_mut_ptr().cast()) };
        if found.is_null() {
            return None;
        }
        let name = std::ffi::CStr::from_bytes_until_nul(&name).ok()?;
        Some(name.to_bytes().to_vec())
    }
    #[cfg(windows)]
    {
        let _ = index;
        None
    }
}

/// `tzset`. Reads the time zone of the machine, or the `TZ` variable when it
/// is set, for the next calls of [`localtime`]. tcpdump.c, main. The zone
/// is read once, since `_tzset` rewrites the names in place while another
/// thread may read them.
pub fn tz_set() {
    static READ: Once = Once::new();
    READ.call_once(|| {
        #[cfg(windows)]
        _tzset();
        #[cfg(unix)]
        tzset();
    });
}

/// `localtime`. `None` when the C library cannot convert the time. The C
/// library of Windows refuses times before 1970 and after the year 3000.
pub fn localtime(time: i64) -> Option<Tm> {
    let mut tm = CTm::new();
    #[cfg(windows)]
    let zone = {
        // SAFETY: Both pointers come from references to live values of the
        // types that the function takes.
        if unsafe { _localtime64_s(&mut tm, &time) } != 0 {
            return None;
        }
        let index = usize::from(tm.tm_isdst > 0);
        // SAFETY: `_tzname` is an array of two pointers that the C runtime
        // keeps for as long as the program runs, and _tzset fills it with
        // strings that end with a NUL.
        let name = unsafe {
            let name = _tzname.get(index).copied().unwrap_or(std::ptr::null());
            if name.is_null() {
                &[]
            } else {
                std::ffi::CStr::from_ptr(name).to_bytes()
            }
        };
        from_ansi(name)
    };
    #[cfg(unix)]
    let zone = {
        let time = std::ffi::c_long::try_from(time).ok()?;
        // SAFETY: Both pointers come from references to live values. `tm`
        // has room for the whole `struct tm` of the C library.
        if unsafe { localtime_r(&time, &mut tm) }.is_null() {
            return None;
        }
        if tm.tm_zone.is_null() {
            String::new()
        } else {
            // SAFETY: The C library points `tm_zone` at a string that ends
            // with a NUL and stays for as long as the program runs.
            unsafe { std::ffi::CStr::from_ptr(tm.tm_zone) }
                .to_string_lossy()
                .into_owned()
        }
    };
    Some(Tm {
        sec: tm.tm_sec,
        min: tm.tm_min,
        hour: tm.tm_hour,
        mday: tm.tm_mday,
        mon: tm.tm_mon,
        year: tm.tm_year,
        wday: tm.tm_wday,
        yday: tm.tm_yday,
        isdst: tm.tm_isdst,
        zone,
    })
}

/// The function of [`catch_interrupt`].
static ON_INTERRUPT: OnceLock<fn()> = OnceLock::new();

/// Runs `on_interrupt` on Ctrl+C, as tcpdump.c, main sets cleanup for
/// SIGINT. On Unix it also runs on SIGPIPE and SIGTERM, and on SIGHUP unless
/// the program started with SIGHUP ignored, as under nohup. A later call
/// keeps the first function. `on_interrupt` may run on another thread or in
/// a signal handler, so it only sets flags.
///
/// On Windows the C runtime sets the default action back before it calls
/// the handler, so the second Ctrl+C ends the program. On Unix the handler
/// stays, like setsignal of the original leaves it.
pub fn catch_interrupt(on_interrupt: fn()) {
    if ON_INTERRUPT.set(on_interrupt).is_ok() {
        interrupt::install();
    }
}

#[cfg(windows)]
mod interrupt {
    use std::sync::atomic::{AtomicBool, Ordering};

    /// wincon.h, CTRL_C_EVENT.
    const CTRL_C_EVENT: u32 = 0;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    /// Whether Ctrl+C came once already.
    static CAUGHT: AtomicBool = AtomicBool::new(false);

    /// Runs on a thread of its own that Windows starts for the event. A
    /// return of 0 leaves the event to the default handler, which ends the
    /// program.
    unsafe extern "system" fn handler(event: u32) -> i32 {
        if event != CTRL_C_EVENT || CAUGHT.swap(true, Ordering::SeqCst) {
            return 0;
        }
        match super::ON_INTERRUPT.get() {
            Some(on_interrupt) => {
                on_interrupt();
                1
            }
            None => 0,
        }
    }

    pub(super) fn install() {
        // SAFETY: the handler is a function that lives as long as the
        // program.
        unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    }
}

#[cfg(unix)]
mod interrupt {
    use std::ffi::c_int;

    /// signal.h. The numbers are the same on every Unix.
    const SIGHUP: c_int = 1;
    const SIGINT: c_int = 2;
    const SIGPIPE: c_int = 13;
    const SIGTERM: c_int = 15;
    /// signal.h, SIG_DFL.
    const SIG_DFL: usize = 0;

    unsafe extern "C" {
        /// The handler is a function pointer or SIG_DFL or SIG_IGN.
        fn signal(signum: c_int, handler: usize) -> usize;
    }

    extern "C" fn handler(_signum: c_int) {
        if let Some(on_interrupt) = super::ON_INTERRUPT.get() {
            on_interrupt();
        }
    }

    pub(super) fn install() {
        let handler = handler as extern "C" fn(c_int) as usize;
        // SAFETY: the handler is a function that lives as long as the
        // program, and it only reads a value that is set before. A handler
        // put back is one that `signal` gave.
        unsafe {
            signal(SIGPIPE, handler);
            signal(SIGTERM, handler);
            signal(SIGINT, handler);
            // tcpdump.c, main cooperates with nohup.
            let old = signal(SIGHUP, handler);
            if old != SIG_DFL {
                signal(SIGHUP, old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test runs get `TZ=GMT0` from the cargo configuration, like the
    /// test script of the original.
    #[test]
    fn interface_names_come_from_the_system() {
        // No machine has an interface with the index 0.
        assert_eq!(interface_name(0), None);
        #[cfg(target_os = "linux")]
        assert_eq!(interface_name(1).as_deref(), Some(&b"lo"[..]));
    }

    #[test]
    fn local_time_follows_the_tz_variable() {
        tz_set();
        assert_eq!(std::env::var("TZ").as_deref(), Ok("GMT0"));
        let tm = localtime(1_234_567_890);
        let expected = Tm {
            sec: 30,
            min: 31,
            hour: 23,
            mday: 13,
            mon: 1,
            year: 109,
            wday: 5,
            yday: 43,
            isdst: 0,
            zone: "GMT".to_string(),
        };
        assert_eq!(tm, Some(expected));
    }
}
