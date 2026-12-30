//! Calls into the C library of the system for what std does not have. The
//! original makes the same calls, so the program follows the settings of
//! the machine like the original does. This crate and the capture crate are
//! the only crates of the project with unsafe code, and each call here has a
//! safe wrapper.
//!
//! The crate serves the program tcpdump-rs and has no stable interface of
//! its own.

#[cfg(not(any(windows, unix)))]
compile_error!("the program calls the C library of Windows or of a Unix");

// The bindings take `time_t` as `long` on 64-bit Unix systems. On 32-bit
// Linux they call the functions with a 64-bit `time_t` of glibc 2.34 and
// musl 1.2, so times after 2038 print like in the expected outputs. Those
// functions exist only on the architectures whose first `time_t` had 32
// bits. x32 and riscv32 have a 64-bit `time_t` under the usual names, and
// other 32-bit systems may have a `time_t` of either size.
#[cfg(all(
    unix,
    any(
        all(not(target_pointer_width = "64"), not(target_os = "linux")),
        all(
            not(target_pointer_width = "64"),
            not(any(
                target_arch = "x86",
                target_arch = "arm",
                target_arch = "mips",
                target_arch = "powerpc",
                target_arch = "sparc",
                target_arch = "m68k"
            ))
        )
    )
))]
compile_error!(
    "the C bindings are checked only on 64-bit Unix systems and 32-bit Linux with the 64-bit time functions"
);

use std::ffi::c_int;
use std::sync::{Once, OnceLock};

mod netdb;
#[cfg(unix)]
mod privileges;

#[cfg(unix)]
pub use privileges::{User, become_user, drop_set_ids, find_user, is_root};

#[cfg(unix)]
pub use netdb::services;
pub use netdb::{
    HAS_ETHER_NTOHOST, Service, ether_name, host_name, host_name6, rpc_name, sockets_init,
};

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
    fn _mktime64(tm: *mut CTm) -> i64;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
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
    // NetBSD renamed tzset with the change to a 64-bit time_t, like the
    // functions below.
    #[cfg_attr(target_os = "netbsd", link_name = "__tzset50")]
    safe fn tzset();
    // `time_t` has 64 bits here, as `long` of a 64-bit system or as the
    // `time_t` of the functions for 32-bit Linux. NetBSD keeps the functions
    // of its old 32-bit `time_t` under the usual names, and its time.h
    // renames them to the functions with the 64-bit one.
    #[cfg_attr(not(target_pointer_width = "64"), link_name = "__localtime64_r")]
    #[cfg_attr(target_os = "netbsd", link_name = "__localtime_r50")]
    fn localtime_r(time: *const i64, tm: *mut CTm) -> *mut CTm;
    #[cfg_attr(
        all(target_pointer_width = "64", not(target_os = "netbsd")),
        link_name = "mktime"
    )]
    #[cfg_attr(not(target_pointer_width = "64"), link_name = "__mktime64")]
    #[cfg_attr(target_os = "netbsd", link_name = "__mktime50")]
    fn c_mktime(tm: *mut CTm) -> i64;
}

#[cfg(unix)]
unsafe extern "C" {
    // `which` is an enum of int size in glibc, `who` is `id_t` or `int`.
    safe fn setpriority(which: c_int, who: std::ffi::c_uint, prio: c_int) -> c_int;
}

/// sys/resource.h, PRIO_PROCESS, the same on every Unix.
#[cfg(unix)]
const PRIO_PROCESS: c_int = 0;

/// `NZERO - 1` of sys/param.h, the lowest priority. FreeBSD and DragonFly
/// define NZERO as 0, so their value raises the priority, which fails
/// without root, as in the original.
#[cfg(all(unix, any(target_os = "freebsd", target_os = "dragonfly")))]
const LOWEST_PRIORITY: c_int = -1;
#[cfg(all(unix, not(any(target_os = "freebsd", target_os = "dragonfly"))))]
const LOWEST_PRIORITY: c_int = 19;

/// Makes the command start at the lowest priority, so that it does not
/// disturb the capture. tcpdump.c, compress_savefile, which ignores a
/// failure of setpriority.
#[cfg(unix)]
pub fn lowest_priority(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs in the child between fork and exec, and it
    // makes one system call that touches no memory and takes no lock.
    unsafe {
        command.pre_exec(|| {
            setpriority(PRIO_PROCESS, 0, LOWEST_PRIORITY);
            Ok(())
        });
    }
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
        /// More than IF_NAMESIZE of net/if.h on every Unix. It is 16 on
        /// Linux, the BSDs and macOS and 32 on illumos and Solaris.
        const NAME_BUF: usize = 64;
        let mut name = [0u8; NAME_BUF];
        // SAFETY: `name` has more than the IF_NAMESIZE bytes that the call
        // may write, the NUL included.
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

/// The system folder of Windows, `GetSystemDirectoryW`. Only an
/// administrator writes there, and the environment cannot move it. Other
/// systems have none.
pub fn system_directory() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let mut buffer: Vec<u16> = Vec::new();
        loop {
            let size = u32::try_from(buffer.len()).ok()?;
            // SAFETY: the buffer has `size` units.
            let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), size) };
            if len == 0 {
                return None;
            }
            // The length counts the NUL only when the buffer is too small.
            let len = len as usize;
            if len < buffer.len() {
                buffer.truncate(len);
                return Some(std::ffi::OsString::from_wide(&buffer).into());
            }
            buffer.resize(len + 1, 0);
        }
    }
    #[cfg(unix)]
    None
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

/// `localtime_s` of Windows for any year. The C library of Windows refuses
/// times before 1970 and after the year 3000, where glibc converts them. 400
/// years of the Gregorian calendar have the same leap years and weekdays
/// every time, and the C library of Windows takes the same rules of
/// daylight time for every year. So such a time moves by whole cycles of
/// 400 years into the years 2000 to 2399, and its year moves back after.
#[cfg(windows)]
fn localtime_s(time: i64, tm: &mut CTm) -> Option<()> {
    /// 400 years in seconds.
    const CYCLE: i64 = 146_097 * 86_400;
    /// 2000-01-01 00:00:00 UTC.
    const Y2000: i64 = 946_684_800;
    // SAFETY: Both pointers come from references to live values of the
    // types that the function takes.
    if unsafe { _localtime64_s(tm, &time) } == 0 {
        return Some(());
    }
    let cycles = time.checked_sub(Y2000)?.div_euclid(CYCLE);
    let moved = time - cycles * CYCLE;
    // SAFETY: As above.
    if unsafe { _localtime64_s(tm, &moved) } != 0 {
        return None;
    }
    let years = c_int::try_from(cycles.checked_mul(400)?).ok()?;
    tm.tm_year = tm.tm_year.checked_add(years)?;
    Some(())
}

/// `localtime`. `None` when the year does not fit the C library.
pub fn localtime(time: i64) -> Option<Tm> {
    let mut tm = CTm::new();
    #[cfg(windows)]
    let zone = {
        localtime_s(time, &mut tm)?;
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

/// `mktime` of the date and time in `tm` in the local time zone. Only the
/// fields from `sec` to `year` and `isdst` count, and the C library moves
/// fields out of their range into the next ones. -1 when the C library
/// cannot convert the time. smbutil.c, int_unix_date.
pub fn mktime(tm: &Tm) -> i64 {
    let mut c = CTm::new();
    c.tm_sec = tm.sec;
    c.tm_min = tm.min;
    c.tm_hour = tm.hour;
    c.tm_mday = tm.mday;
    c.tm_mon = tm.mon;
    c.tm_year = tm.year;
    c.tm_isdst = tm.isdst;
    // SAFETY: The pointer comes from a reference to a live `struct tm`.
    #[cfg(windows)]
    let time = unsafe { _mktime64(&mut c) };
    #[cfg(unix)]
    // SAFETY: As above.
    let time = unsafe { c_mktime(&mut c) };
    time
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
/// stays, like setsignal of the original leaves it, and the signals
/// interrupt a read of the thread that calls this function, as they do in
/// the one thread of the original.
#[doc(hidden)]
pub fn catch_interrupt(on_interrupt: fn()) {
    if ON_INTERRUPT.set(on_interrupt).is_ok() {
        interrupt::install();
    }
}

/// Says that the thread that called [`catch_interrupt`] ends, so that the
/// signals no longer go to it. That thread calls this last, also when it
/// panics.
#[doc(hidden)]
pub fn reader_ending() {
    #[cfg(unix)]
    interrupt::READER_ENDING.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Runs `on_info` on the signal of tcpdump.c, SIGNAL_REQ_INFO, which is
/// SIGINFO where the system has it and SIGUSR1 elsewhere, and `on_flush` on
/// SIGNAL_FLUSH_PCAP, SIGUSR2. Without `on_info` that signal keeps its
/// default action, as for a file in the original. The functions may run in
/// a signal handler, so they only set flags. A read goes on after these
/// signals, as setsignal of the original sets SA_RESTART for them, and the
/// functions wake a capture that waits by themselves.
#[cfg(unix)]
#[doc(hidden)]
pub fn catch_requests(on_info: Option<fn()>, on_flush: fn()) {
    interrupt::install_requests(on_info, on_flush);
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

    /// signal.h, SIGINFO of macOS and the BSDs, and SIGUSR1 elsewhere, then
    /// SIGUSR2. The numbers differ between the systems.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    const SIGNALS: (c_int, c_int) = (29, 31);
    #[cfg(any(
        target_os = "illumos",
        target_os = "solaris",
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "mips", target_arch = "mips64")
        )
    ))]
    const SIGNALS: (c_int, c_int) = (16, 17);
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    const SIGNALS: (c_int, c_int) = (30, 31);
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    )))]
    const SIGNALS: (c_int, c_int) = (10, 12);

    /// The functions of [`super::catch_requests`].
    static ON_INFO: OnceLock<fn()> = OnceLock::new();
    static ON_FLUSH: OnceLock<fn()> = OnceLock::new();

    extern "C" fn request_handler(signum: c_int) {
        let on_signal = if signum == SIGNALS.0 {
            ON_INFO.get()
        } else {
            ON_FLUSH.get()
        };
        if let Some(on_signal) = on_signal {
            on_signal();
        }
    }

    pub(super) fn install_requests(on_info: Option<fn()>, on_flush: fn()) {
        let handler = request_handler as extern "C" fn(c_int) as usize;
        let info = on_info.is_some_and(|on_info| ON_INFO.set(on_info).is_ok());
        let flush = ON_FLUSH.set(on_flush).is_ok();
        for (signum, install) in [(SIGNALS.0, info), (SIGNALS.1, flush)] {
            if install {
                // SAFETY: the handler is a function that lives as long as
                // the program, and it only reads values that are set before.
                unsafe {
                    signal(signum, handler);
                    siginterrupt(signum, 0);
                }
            }
        }
    }

    /// pthread.h, pthread_t.
    #[cfg(any(target_os = "illumos", target_os = "solaris"))]
    type PthreadT = std::ffi::c_uint;
    #[cfg(not(any(target_os = "illumos", target_os = "solaris")))]
    type PthreadT = usize;

    unsafe extern "C" {
        /// The handler is a function pointer or SIG_DFL or SIG_IGN.
        fn signal(signum: c_int, handler: usize) -> usize;
        /// setsignal.c of the original installs with sigaction and without
        /// SA_RESTART, so a signal ends a read that waits.
        fn siginterrupt(signum: c_int, flag: c_int) -> c_int;
        safe fn pthread_self() -> PthreadT;
        fn pthread_kill(thread: PthreadT, signum: c_int) -> c_int;
    }

    /// The thread that installs the handler and reads the packets.
    static READER: OnceLock<PthreadT> = OnceLock::new();

    /// Set by [`super::reader_ending`].
    pub(super) static READER_ENDING: AtomicBool = AtomicBool::new(false);

    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};

    extern "C" fn handler(signum: c_int) {
        if let Some(on_interrupt) = super::ON_INTERRUPT.get() {
            on_interrupt();
        }
        // Another thread caught the signal, so the reader gets it too, and
        // its read ends.
        if let Some(&reader) = READER.get()
            && reader != pthread_self()
            && !READER_ENDING.load(Ordering::SeqCst)
        {
            // SAFETY: the id of the reader is valid until it is joined, and
            // the reader sets READER_ENDING before it ends. The threads that
            // it starts end before it does, so a handler that saw the flag
            // clear runs before the join. pthread_kill may run in a signal
            // handler.
            unsafe { pthread_kill(reader, signum) };
        }
    }

    pub(super) fn install() {
        let _ = READER.set(pthread_self());
        let handler = handler as extern "C" fn(c_int) as usize;
        // SAFETY: the handler is a function that lives as long as the
        // program, and it only reads values that are set before. A handler
        // put back is one that `signal` gave.
        unsafe {
            for signum in [SIGPIPE, SIGTERM, SIGINT] {
                signal(signum, handler);
                siginterrupt(signum, 1);
            }
            // tcpdump.c, main cooperates with nohup.
            let old = signal(SIGHUP, handler);
            if old == SIG_DFL {
                siginterrupt(SIGHUP, 1);
            } else {
                signal(SIGHUP, old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The nice value is field 19 of /proc/self/stat, the 17th after the
    /// name in parentheses.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_command_of_z_runs_at_the_lowest_priority() {
        let mut command = std::process::Command::new("cat");
        command.arg("/proc/self/stat");
        lowest_priority(&mut command);
        let out = command.output().expect("cat runs");
        let text = String::from_utf8_lossy(&out.stdout);
        let fields = text.rsplit_once(") ").expect("the name of the process").1;
        assert_eq!(fields.split(' ').nth(16), Some("19"));
    }

    /// The test runs get `TZ=GMT0` from the cargo configuration, like the
    /// test script of the original.
    #[test]
    fn the_system_folder_is_system32_on_windows() {
        let folder = system_directory();
        #[cfg(windows)]
        {
            let folder = folder.expect("the system folder");
            let text = folder.to_string_lossy().to_ascii_lowercase();
            assert!(text.ends_with("\\system32"), "{text}");
        }
        #[cfg(unix)]
        assert_eq!(folder, None);
    }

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

    /// glibc converts every year, and the C library of Windows needs the
    /// times outside 1970 to 3000 moved for it.
    #[test]
    fn local_time_has_every_year() {
        tz_set();
        let date = |t| {
            localtime(t).map(|tm| {
                let Tm {
                    year,
                    mon,
                    mday,
                    hour,
                    min,
                    sec,
                    wday,
                    yday,
                    ..
                } = tm;
                [year + 1900, mon + 1, mday, hour, min, sec, wday, yday]
            })
        };
        assert_eq!(date(-1), Some([1969, 12, 31, 23, 59, 59, 3, 364]));
        assert_eq!(date(-11_628_572_277), Some([1601, 7, 4, 1, 2, 3, 3, 184]));
        assert_eq!(date(32_540_356_800), Some([3001, 3, 1, 12, 0, 0, 0, 59]));
        assert_eq!(date(i64::MIN), None);
    }
}
