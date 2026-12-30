//! The calls into libpcap, wpcap.dll of Npcap on Windows and the shared
//! libpcap of the system elsewhere.

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::ptr::{self, NonNull};
use std::sync::OnceLock;

use crate::{Device, Header, Next, Stats, dlt};

/// pcap/pcap.h, PCAP_ERRBUF_SIZE.
const PCAP_ERRBUF_SIZE: usize = 256;

/// pcap/pcap.h, PCAP_ERROR_BREAK, which pcap_next_ex gives after
/// pcap_breakloop.
const PCAP_ERROR_BREAK: c_int = -2;

/// `pcap_t`, which only libpcap looks into.
#[repr(C)]
pub(crate) struct PcapT {
    _private: [u8; 0],
}

/// pcap/pcap.h, struct pcap_if.
#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: u32,
}

/// The time of the packet header. It is the `struct timeval` of the system,
/// whose fields are a `long`, except on macOS and NetBSD, where the
/// microseconds are an `int`. OpenBSD has its own `struct bpf_timeval` of
/// two 32-bit fields there. The crate refuses to build for the Unix systems
/// where this layout is unchecked, and does not load libpcap on 32-bit Linux.
#[repr(C)]
struct Timeval {
    #[cfg(not(target_os = "openbsd"))]
    tv_sec: std::ffi::c_long,
    #[cfg(target_os = "openbsd")]
    tv_sec: u32,
    #[cfg(not(any(target_os = "macos", target_os = "netbsd", target_os = "openbsd")))]
    tv_usec: std::ffi::c_long,
    #[cfg(any(target_os = "macos", target_os = "netbsd"))]
    tv_usec: c_int,
    #[cfg(target_os = "openbsd")]
    tv_usec: u32,
}

/// pcap/pcap.h, struct pcap_pkthdr.
#[repr(C)]
struct PcapPkthdr {
    ts: Timeval,
    caplen: u32,
    len: u32,
}

/// pcap/pcap.h, struct pcap_stat of Windows, which has three more fields.
/// libpcap of other systems fills only the first three.
#[repr(C)]
#[derive(Default)]
struct PcapStat {
    ps_recv: c_uint,
    ps_drop: c_uint,
    ps_ifdrop: c_uint,
    ps_capt: c_uint,
    ps_sent: c_uint,
    ps_netdrop: c_uint,
}

/// pcap/bpf.h, struct bpf_insn.
#[repr(C)]
#[derive(Clone, Copy)]
struct BpfInsn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// pcap/bpf.h, struct bpf_program.
#[repr(C)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut BpfInsn,
}

/// Declares the functions of libpcap that the crate calls, with the
/// signatures of pcap/pcap.h, and loads them by their names.
macro_rules! functions {
    (
        required { $($name:ident: fn($($arg:ty),*) $(-> $ret:ty)?;)* }
        optional { $($opt:ident: fn($($opt_arg:ty),*) $(-> $opt_ret:ty)?;)* }
    ) => {
        /// The functions of libpcap. The library stays loaded until the
        /// program ends.
        #[allow(clippy::struct_field_names)]
        pub(crate) struct Pcap {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)*
            $($opt: Option<unsafe extern "C" fn($($opt_arg),*) $(-> $opt_ret)?>,)*
        }

        impl Pcap {
            /// Takes the functions from the loaded library.
            fn from_module(module: *mut c_void) -> Result<Pcap, String> {
                Ok(Pcap {
                    $($name: {
                        let address = symbol(module, stringify!($name))?;
                        // SAFETY: the library is libpcap, whose function
                        // of this name has this signature, and it is never
                        // unloaded.
                        unsafe {
                            std::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn($($arg),*) $(-> $ret)?,
                            >(address)
                        }
                    },)*
                    $($opt: symbol(module, stringify!($opt)).ok().map(|address| {
                        // SAFETY: as above.
                        unsafe {
                            std::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn($($opt_arg),*) $(-> $opt_ret)?,
                            >(address)
                        }
                    }),)*
                })
            }
        }
    };
}

functions! {
    required {
        pcap_findalldevs: fn(*mut *mut PcapIf, *mut c_char) -> c_int;
        pcap_freealldevs: fn(*mut PcapIf);
        pcap_create: fn(*const c_char, *mut c_char) -> *mut PcapT;
        pcap_set_immediate_mode: fn(*mut PcapT, c_int) -> c_int;
        pcap_set_snaplen: fn(*mut PcapT, c_int) -> c_int;
        pcap_set_promisc: fn(*mut PcapT, c_int) -> c_int;
        pcap_set_rfmon: fn(*mut PcapT, c_int) -> c_int;
        pcap_set_timeout: fn(*mut PcapT, c_int) -> c_int;
        pcap_set_buffer_size: fn(*mut PcapT, c_int) -> c_int;
        pcap_activate: fn(*mut PcapT) -> c_int;
        pcap_geterr: fn(*mut PcapT) -> *const c_char;
        pcap_statustostr: fn(c_int) -> *const c_char;
        pcap_close: fn(*mut PcapT);
        pcap_datalink: fn(*mut PcapT) -> c_int;
        pcap_fileno: fn(*mut PcapT) -> c_int;
        pcap_set_datalink: fn(*mut PcapT, c_int) -> c_int;
        pcap_snapshot: fn(*mut PcapT) -> c_int;
        pcap_datalink_val_to_name: fn(c_int) -> *const c_char;
        pcap_datalink_val_to_description: fn(c_int) -> *const c_char;
        pcap_lookupnet: fn(*const c_char, *mut u32, *mut u32, *mut c_char) -> c_int;
        pcap_setfilter: fn(*mut PcapT, *mut BpfProgram) -> c_int;
        pcap_next_ex: fn(*mut PcapT, *mut *mut PcapPkthdr, *mut *const u8) -> c_int;
        pcap_stats: fn(*mut PcapT, *mut PcapStat) -> c_int;
        pcap_breakloop: fn(*mut PcapT);
        pcap_can_set_rfmon: fn(*mut PcapT) -> c_int;
        pcap_list_datalinks: fn(*mut PcapT, *mut *mut c_int) -> c_int;
        pcap_free_datalinks: fn(*mut c_int);
        pcap_setdirection: fn(*mut PcapT, c_int) -> c_int;
        pcap_lib_version: fn() -> *const c_char;
    }
    // The libpcap of OpenBSD has none of these. tcpdump.c leaves out the
    // options that need them when it is built with such a libpcap.
    optional {
        pcap_set_tstamp_precision: fn(*mut PcapT, c_int) -> c_int;
        pcap_set_tstamp_type: fn(*mut PcapT, c_int) -> c_int;
        pcap_list_tstamp_types: fn(*mut PcapT, *mut *mut c_int) -> c_int;
        pcap_free_tstamp_types: fn(*mut c_int);
    }
}

/// libpcap, loaded at the first call.
static PCAP: OnceLock<Result<Pcap, String>> = OnceLock::new();

impl Pcap {
    /// libpcap, loaded at the first call.
    pub(crate) fn get() -> Result<&'static Pcap, String> {
        PCAP.get_or_init(|| Pcap::from_module(sys::load()?))
            .as_ref()
            .map_err(String::clone)
    }

    /// libpcap if it is loaded already. It takes no lock, so a signal
    /// handler may call it.
    #[cfg(unix)]
    fn loaded() -> Option<&'static Pcap> {
        PCAP.get()?.as_ref().ok()
    }

    /// pcap_findalldevs, with the list copied before it is freed.
    pub(crate) fn find_all_devices(&self) -> Result<Vec<Device>, String> {
        let mut list: *mut PcapIf = ptr::null_mut();
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: the error buffer has the size that libpcap expects.
        if unsafe { (self.pcap_findalldevs)(&mut list, errbuf.as_mut_ptr()) } < 0 {
            return Err(error_text(&errbuf));
        }
        let mut devices = Vec::new();
        let mut dev = list;
        while !dev.is_null() {
            // SAFETY: libpcap gives a list of valid entries that ends with a
            // null pointer, with NUL-terminated strings or null pointers.
            let entry = unsafe { &*dev };
            devices.push(Device {
                // SAFETY: as above.
                name: unsafe { bytes(entry.name) }.unwrap_or_default(),
                // SAFETY: as above.
                description: unsafe { bytes(entry.description) },
                flags: entry.flags,
            });
            dev = entry.next;
        }
        if !list.is_null() {
            // SAFETY: the list came from pcap_findalldevs and is freed once.
            unsafe { (self.pcap_freealldevs)(list) };
        }
        Ok(devices)
    }

    /// pcap_lib_version. The own capture names its libpcap without it.
    #[cfg_attr(own_capture, allow(dead_code))]
    pub(crate) fn lib_version(&self) -> String {
        // SAFETY: the function takes no arguments.
        self.text(unsafe { (self.pcap_lib_version)() })
            .unwrap_or_default()
    }

    /// A text from libpcap that has no error buffer, such as the name of a
    /// link-layer type.
    fn text(&self, text: *const c_char) -> Option<String> {
        // SAFETY: libpcap gives a NUL-terminated string that lives as long
        // as the library, or a null pointer.
        unsafe { bytes(text) }.map(|b| String::from_utf8_lossy(&b).into_owned())
    }
}

/// A capture handle of libpcap, `pcap_t`, closed when it is dropped.
pub(crate) struct Handle {
    api: &'static Pcap,
    handle: NonNull<PcapT>,
}

impl Handle {
    /// pcap_create. The error is the text of libpcap.
    pub fn create(device: &[u8]) -> Result<Handle, String> {
        let api = Pcap::get()?;
        let device = c_string(device);
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: the name ends with a NUL and the error buffer has the
        // size that libpcap expects.
        let handle = unsafe { (api.pcap_create)(device.as_ptr(), errbuf.as_mut_ptr()) };
        match NonNull::new(handle) {
            Some(handle) => Ok(Handle { api, handle }),
            None => Err(error_text(&errbuf)),
        }
    }

    /// Calls a setting of libpcap that takes an int and gives a status.
    fn set(&self, f: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int, value: c_int) -> i32 {
        // SAFETY: the handle is open.
        unsafe { f(self.handle.as_ptr(), value) }
    }

    /// pcap_set_tstamp_precision, or the error when libpcap lacks it.
    pub fn set_tstamp_precision(&self, nano: bool) -> Result<i32, String> {
        let f = self.api.pcap_set_tstamp_precision;
        Ok(self.set(
            f.ok_or_else(|| missing("pcap_set_tstamp_precision"))?,
            c_int::from(nano),
        ))
    }

    /// pcap_set_immediate_mode.
    pub fn set_immediate_mode(&self, on: bool) -> i32 {
        self.set(self.api.pcap_set_immediate_mode, c_int::from(on))
    }

    /// pcap_set_snaplen.
    pub fn set_snaplen(&self, snaplen: i32) -> i32 {
        self.set(self.api.pcap_set_snaplen, snaplen)
    }

    /// pcap_set_promisc.
    pub fn set_promisc(&self, on: bool) -> i32 {
        self.set(self.api.pcap_set_promisc, c_int::from(on))
    }

    /// pcap_set_rfmon.
    pub fn set_rfmon(&self, on: bool) -> i32 {
        self.set(self.api.pcap_set_rfmon, c_int::from(on))
    }

    /// pcap_set_timeout, in milliseconds.
    pub fn set_timeout(&self, ms: i32) -> i32 {
        self.set(self.api.pcap_set_timeout, ms)
    }

    /// pcap_set_buffer_size, in bytes.
    pub fn set_buffer_size(&self, size: i32) -> i32 {
        self.set(self.api.pcap_set_buffer_size, size)
    }

    /// pcap_set_datalink. The number is the one of Linux on every system.
    pub fn set_datalink(&self, dlt: i32) -> i32 {
        self.set(self.api.pcap_set_datalink, dlt::to_system(dlt))
    }

    /// pcap_can_set_rfmon, 1 when the interface has a monitor mode.
    pub fn can_set_rfmon(&self) -> i32 {
        // SAFETY: the handle is open.
        unsafe { (self.api.pcap_can_set_rfmon)(self.handle.as_ptr()) }
    }

    /// pcap_list_datalinks, with the numbers of Linux on every system. The
    /// error is the text of pcap_geterr.
    pub fn list_datalinks(&self) -> Result<Vec<i32>, String> {
        let list = self.list(self.api.pcap_list_datalinks, self.api.pcap_free_datalinks)?;
        Ok(list.into_iter().map(dlt::from_system).collect())
    }

    /// pcap_setdirection, with a `pcap_direction_t`.
    pub fn setdirection(&self, direction: i32) -> i32 {
        self.set(self.api.pcap_setdirection, direction)
    }

    /// pcap_set_tstamp_type, or the error when libpcap lacks it.
    pub fn set_tstamp_type(&self, tstamp_type: i32) -> Result<i32, String> {
        let f = self.api.pcap_set_tstamp_type;
        Ok(self.set(
            f.ok_or_else(|| missing("pcap_set_tstamp_type"))?,
            tstamp_type,
        ))
    }

    /// pcap_list_tstamp_types. The error is the text of pcap_geterr, or
    /// the error when libpcap lacks the function.
    pub fn list_tstamp_types(&self) -> Result<Vec<i32>, String> {
        let list_fn = self.api.pcap_list_tstamp_types;
        let free_fn = self.api.pcap_free_tstamp_types;
        self.list(
            list_fn.ok_or_else(|| missing("pcap_list_tstamp_types"))?,
            free_fn.ok_or_else(|| missing("pcap_free_tstamp_types"))?,
        )
    }

    /// Calls a function of libpcap that gives an array of values and frees
    /// the array with the matching function.
    fn list(
        &self,
        list_fn: unsafe extern "C" fn(*mut PcapT, *mut *mut c_int) -> c_int,
        free_fn: unsafe extern "C" fn(*mut c_int),
    ) -> Result<Vec<i32>, String> {
        let mut list: *mut c_int = ptr::null_mut();
        // SAFETY: the handle is open and libpcap writes the array pointer.
        let n = unsafe { list_fn(self.handle.as_ptr(), &mut list) };
        let Ok(len) = usize::try_from(n) else {
            return Err(self.geterr());
        };
        if list.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: libpcap gives an array of n values.
        let values = unsafe { std::slice::from_raw_parts(list, len) }.to_vec();
        // SAFETY: the array came from the list function and is freed once.
        unsafe { free_fn(list) };
        Ok(values)
    }

    /// pcap_activate.
    pub fn activate(&self) -> i32 {
        // SAFETY: the handle is open.
        unsafe { (self.api.pcap_activate)(self.handle.as_ptr()) }
    }

    /// pcap_geterr, the text of the last error.
    pub fn geterr(&self) -> String {
        // SAFETY: the handle is open.
        let text = unsafe { (self.api.pcap_geterr)(self.handle.as_ptr()) };
        // SAFETY: the text is the NUL-terminated error buffer of the handle,
        // copied before the handle is used again.
        unsafe { bytes(text) }
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

    /// pcap_statustostr.
    pub fn statustostr(&self, status: i32) -> String {
        // SAFETY: the function takes any status.
        let text = unsafe { (self.api.pcap_statustostr)(status) };
        // libpcap formats an unknown status into a static buffer, which the
        // text is copied from before another call.
        self.api.text(text).unwrap_or_default()
    }

    /// pcap_datalink, with the number of Linux on every system.
    pub fn datalink(&self) -> i32 {
        // SAFETY: the handle is open.
        dlt::from_system(unsafe { (self.api.pcap_datalink)(self.handle.as_ptr()) })
    }

    /// pcap_fileno, the descriptor of the capture or -1.
    pub fn fileno(&self) -> i32 {
        // SAFETY: the handle is open.
        unsafe { (self.api.pcap_fileno)(self.handle.as_ptr()) }
    }

    /// pcap_snapshot.
    pub fn snapshot(&self) -> i32 {
        // SAFETY: the handle is open.
        unsafe { (self.api.pcap_snapshot)(self.handle.as_ptr()) }
    }

    /// pcap_datalink_val_to_name.
    pub fn datalink_val_to_name(&self, dlt: i32) -> Option<String> {
        // SAFETY: the function takes any value.
        self.api
            .text(unsafe { (self.api.pcap_datalink_val_to_name)(dlt::to_system(dlt)) })
    }

    /// pcap_datalink_val_to_description.
    pub fn datalink_val_to_description(&self, dlt: i32) -> Option<String> {
        // SAFETY: the function takes any value.
        self.api
            .text(unsafe { (self.api.pcap_datalink_val_to_description)(dlt::to_system(dlt)) })
    }

    /// pcap_lookupnet, the network and the netmask of a device.
    pub fn lookupnet(&self, device: &[u8]) -> Result<(u32, u32), String> {
        let device = c_string(device);
        let (mut net, mut mask) = (0, 0);
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: the name ends with a NUL and the error buffer has the
        // size that libpcap expects.
        let status = unsafe {
            (self.api.pcap_lookupnet)(device.as_ptr(), &mut net, &mut mask, errbuf.as_mut_ptr())
        };
        if status < 0 {
            Err(error_text(&errbuf))
        } else {
            Ok((net, mask))
        }
    }

    /// pcap_setfilter with the instructions `(code, jt, jf, k)` of a
    /// compiled filter. The error is the text of pcap_geterr.
    pub fn setfilter(&self, program: &[(u16, u8, u8, u32)]) -> Result<(), String> {
        let mut insns: Vec<BpfInsn> = program
            .iter()
            .map(|&(code, jt, jf, k)| BpfInsn { code, jt, jf, k })
            .collect();
        let mut fcode = BpfProgram {
            bf_len: c_uint::try_from(insns.len()).map_err(|_| "filter is too long")?,
            bf_insns: insns.as_mut_ptr(),
        };
        // SAFETY: the handle is open and the program points to bf_len
        // instructions, which libpcap copies.
        if unsafe { (self.api.pcap_setfilter)(self.handle.as_ptr(), &mut fcode) } < 0 {
            Err(self.geterr())
        } else {
            Ok(())
        }
    }

    /// The next packet that the filter accepts, pcap_next_ex called again
    /// while the read times out. The data is valid until the next call.
    pub fn next_packet(&mut self) -> Next<'_> {
        loop {
            let mut header: *mut PcapPkthdr = ptr::null_mut();
            let mut data: *const u8 = ptr::null();
            // SAFETY: the handle is open.
            let status =
                unsafe { (self.api.pcap_next_ex)(self.handle.as_ptr(), &mut header, &mut data) };
            match status {
                0 if crate::take_wake() => return Next::Wake,
                0 => {}
                1 if !header.is_null() => {
                    // SAFETY: libpcap gives a valid header for a packet.
                    let h = unsafe { &*header };
                    let packet = if data.is_null() || h.caplen == 0 {
                        &[][..]
                    } else {
                        // SAFETY: the data has caplen bytes and stays valid
                        // until the next read, which needs `&mut self`.
                        unsafe { std::slice::from_raw_parts(data, h.caplen as usize) }
                    };
                    // `long` has 32 bits on Windows and 64 bits on Linux.
                    #[allow(clippy::useless_conversion)]
                    let header = Header {
                        sec: i64::from(h.ts.tv_sec),
                        frac: i64::from(h.ts.tv_usec),
                        caplen: h.caplen,
                        len: h.len,
                    };
                    return Next::Packet(header, packet);
                }
                PCAP_ERROR_BREAK => return Next::Break,
                _ => return Next::Error(self.geterr()),
            }
        }
    }

    /// pcap_stats. The error is the text of pcap_geterr.
    pub fn stats(&self) -> Result<Stats, String> {
        let mut stats = PcapStat::default();
        // SAFETY: the handle is open and the structure is the one of
        // Windows, the larger one.
        if unsafe { (self.api.pcap_stats)(self.handle.as_ptr(), &mut stats) } < 0 {
            return Err(self.geterr());
        }
        Ok(Stats {
            recv: stats.ps_recv,
            drop: stats.ps_drop,
            ifdrop: stats.ps_ifdrop,
        })
    }

    /// Makes [`break_loop`] stop the reading of this capture with
    /// [`Next::Break`].
    pub fn break_on_interrupt(&self) {
        interrupt::set(self.handle);
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        interrupt::clear(self.handle);
        // SAFETY: the handle came from pcap_create, is closed once, and Ctrl+C
        // no longer reaches it.
        unsafe { (self.api.pcap_close)(self.handle.as_ptr()) };
    }
}

/// pcap_breakloop for the capture of [`Handle::break_on_interrupt`], if it
/// is open. It may be called from another thread, such as the one that
/// Windows starts for Ctrl+C, or from a signal handler on other systems.
pub(crate) fn break_loop() {
    interrupt::break_loop();
}

/// Windows runs the handler of Ctrl+C on a thread of its own, so a lock
/// keeps the handle open while pcap_breakloop runs.
#[cfg(windows)]
mod interrupt {
    use std::ptr::NonNull;
    use std::sync::Mutex;

    use super::{Pcap, PcapT};

    /// The handle that [`break_loop`] stops.
    struct Target(NonNull<PcapT>);

    // SAFETY: pcap_breakloop is meant to be called from another thread, and
    // the lock keeps the handle open while it runs.
    unsafe impl Send for Target {}

    static TARGET: Mutex<Option<Target>> = Mutex::new(None);

    pub(super) fn set(handle: NonNull<PcapT>) {
        let mut target = TARGET.lock().unwrap_or_else(|e| e.into_inner());
        *target = Some(Target(handle));
    }

    pub(super) fn clear(handle: NonNull<PcapT>) {
        let mut target = TARGET.lock().unwrap_or_else(|e| e.into_inner());
        if target.as_ref().is_some_and(|t| t.0 == handle) {
            *target = None;
        }
    }

    pub(super) fn break_loop() {
        let target = TARGET.lock().unwrap_or_else(|e| e.into_inner());
        let Some(Target(handle)) = target.as_ref() else {
            return;
        };
        let Ok(api) = Pcap::get() else {
            return;
        };
        // SAFETY: the lock keeps the handle open, and pcap_breakloop may be
        // called from another thread.
        unsafe { (api.pcap_breakloop)(handle.as_ptr()) };
    }
}

/// On other systems a signal handler calls pcap_breakloop, as cleanup of
/// tcpdump.c does, so it takes no lock. The program reads the capture on a
/// thread of its own, and the signal may run on another one. The handler
/// counts itself as busy before it takes the handle, and the capture is
/// closed only after the handle has left the slot and no handler is busy.
/// A handler that interrupts the closing thread itself ends before the
/// closing goes on, so the wait never blocks it.
#[cfg(unix)]
mod interrupt {
    use std::ptr::{self, NonNull};
    use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

    use super::{Pcap, PcapT};

    static TARGET: AtomicPtr<PcapT> = AtomicPtr::new(ptr::null_mut());

    /// The handlers that may be using the handle of the slot.
    static BUSY: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn set(handle: NonNull<PcapT>) {
        TARGET.store(handle.as_ptr(), Ordering::SeqCst);
    }

    pub(super) fn clear(handle: NonNull<PcapT>) {
        let _ = TARGET.compare_exchange(
            handle.as_ptr(),
            ptr::null_mut(),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        while BUSY.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
    }

    pub(super) fn break_loop() {
        BUSY.fetch_add(1, Ordering::SeqCst);
        let handle = TARGET.load(Ordering::SeqCst);
        if let Some(api) = Pcap::loaded()
            && !handle.is_null()
        {
            // SAFETY: the handle stays open while this handler is counted
            // as busy, and pcap_breakloop only sets a flag and wakes the
            // poll of the capture, which a signal handler may do.
            unsafe { (api.pcap_breakloop)(handle) };
        }
        BUSY.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The name as a C string. A NUL ends it, as it ends a string of C.
pub(crate) fn c_string(name: &[u8]) -> CString {
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    CString::new(name.get(..end).unwrap_or_default()).unwrap_or_default()
}

/// The address of a function of the library.
fn symbol(module: *mut c_void, name: &str) -> Result<*mut c_void, String> {
    let c_name = c_string(name.as_bytes());
    let address = sys::symbol(module, &c_name);
    if address.is_null() {
        Err(missing(name))
    } else {
        Ok(address)
    }
}

/// The error for a function that the library lacks.
fn missing(name: &str) -> String {
    format!("{} has no {name}", sys::LIBRARY)
}

/// The bytes of a C string, None for a null pointer.
///
/// # Safety
/// A pointer that is not null must point to a NUL-terminated string.
unsafe fn bytes(text: *const c_char) -> Option<Vec<u8>> {
    if text.is_null() {
        return None;
    }
    // SAFETY: the caller passes a NUL-terminated string.
    Some(unsafe { CStr::from_ptr(text) }.to_bytes().to_vec())
}

/// The message in an error buffer of libpcap.
fn error_text(errbuf: &[c_char]) -> String {
    // c_char is signed on some systems and unsigned on others.
    let bytes: Vec<u8> = errbuf
        .iter()
        .flat_map(|c| c.to_ne_bytes())
        .take_while(|&byte| byte != 0)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Loading the DLL and catching Ctrl+C on Windows.
#[cfg(windows)]
mod sys {
    use std::ffi::{CStr, c_char, c_void};
    use std::{io, ptr};

    /// The library that has libpcap.
    pub(super) const LIBRARY: &str = "wpcap.dll";

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetDllDirectoryW(path: *const u16) -> i32;
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    /// libloaderapi.h. The folder of the DLL comes first in the search for
    /// the DLLs that it loads.
    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x8;
    /// libloaderapi.h. Only the system folder is searched.
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;

    /// A path as UTF-16 with a NUL at the end.
    fn wide(path: &std::path::Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    /// tcpdump.c, main adds the folder of Npcap in the system folder to the
    /// DLL search path before wpcap.dll loads. Npcap keeps wpcap.dll and
    /// packet.dll there, and System32 has them only in the mode compatible
    /// with WinPcap. The port takes only the two folders under the system
    /// folder.
    pub(super) fn load() -> Result<*mut c_void, String> {
        let folder = tcpdump_sys::system_directory()
            .ok_or("GetSystemDirectoryW() failed")?
            .join("Npcap");
        // SAFETY: the path ends with a NUL.
        if unsafe { SetDllDirectoryW(wide(&folder).as_ptr()) } == 0 {
            return Err("SetDllDirectory failed".to_string());
        }
        let path = wide(&folder.join("wpcap.dll"));
        // SAFETY: the path ends with a NUL, and the file argument must be
        // null.
        let mut module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        };
        if module.is_null() {
            let name = wide(std::path::Path::new("wpcap.dll"));
            // SAFETY: as above.
            module = unsafe {
                LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
        }
        if module.is_null() {
            let e = io::Error::last_os_error();
            return Err(format!(
                "can't load wpcap.dll, Npcap is needed to capture: {e}"
            ));
        }
        Ok(module)
    }

    /// GetProcAddress.
    pub(super) fn symbol(module: *mut c_void, name: &CStr) -> *mut c_void {
        // SAFETY: the module is loaded and the name ends with a NUL.
        unsafe { GetProcAddress(module, name.as_ptr()) }
    }
}

/// Loading the shared libpcap on other systems.
#[cfg(unix)]
mod sys {
    use std::ffi::{CStr, c_char, c_int, c_void};

    /// The library in the messages.
    pub(super) const LIBRARY: &str = "libpcap";

    /// The names of the shared libpcap by its ABI, which the runtime
    /// package of libpcap installs without the development files. Debian
    /// and Ubuntu keep the old name libpcap.so.0.8. The BSDs have libpcap in
    /// the base system with the name without a version. macOS has it in
    /// /usr/lib, and the full path keeps dyld from taking a file of the
    /// same name from another folder, such as the current one.
    #[cfg(target_os = "macos")]
    const NAMES: &[&str] = &["/usr/lib/libpcap.A.dylib"];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const NAMES: &[&str] = &["libpcap.so.1", "libpcap.so.0.8"];
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    const NAMES: &[&str] = &["libpcap.so", "libpcap.so.1"];

    /// dlfcn.h, RTLD_NOW, the same on Linux, macOS and the BSDs.
    const RTLD_NOW: c_int = 2;

    unsafe extern "C" {
        fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(module: *mut c_void, name: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    /// tcpdump links libpcap when it is built. The port loads it at the
    /// first call, so it reads and writes files on a machine without it.
    ///
    /// A libpcap of 32-bit Linux has a `struct timeval` of 32 or 64 bits,
    /// as the distribution built it, and the library does not tell which.
    /// The port reads the packet header only where its layout is known.
    pub(super) fn load() -> Result<*mut c_void, String> {
        if cfg!(not(target_pointer_width = "64")) {
            return Err("capture needs a 64-bit build of the port".to_string());
        }
        let mut reason = Vec::new();
        for name in NAMES {
            let c_name = super::c_string(name.as_bytes());
            // SAFETY: the name ends with a NUL.
            let module = unsafe { dlopen(c_name.as_ptr(), RTLD_NOW) };
            if !module.is_null() {
                return Ok(module);
            }
            // SAFETY: dlerror gives the NUL-terminated text of the failed
            // dlopen or a null pointer, and the text is copied at once.
            reason = unsafe { super::bytes(dlerror()) }.unwrap_or_default();
        }
        Err(format!(
            "can't load {}, libpcap is needed to capture: {}",
            NAMES.join(" or "),
            String::from_utf8_lossy(&reason)
        ))
    }

    /// dlsym.
    pub(super) fn symbol(module: *mut c_void, name: &CStr) -> *mut c_void {
        // SAFETY: the module is loaded and the name ends with a NUL.
        unsafe { dlsym(module, name.as_ptr()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_buffer_ends_at_the_nul() {
        let mut errbuf = [0 as c_char; 8];
        for (b, c) in errbuf.iter_mut().zip(b"no\0x") {
            *b = *c as c_char;
        }
        assert_eq!(error_text(&errbuf), "no");
    }

    #[test]
    fn a_name_ends_at_the_nul() {
        assert_eq!(c_string(b"eth0\0x").as_bytes(), b"eth0");
        assert_eq!(c_string(b"eth0").as_bytes(), b"eth0");
    }

    /// pcap/pcap.h and pcap/bpf.h of Windows, where a long has 32 bits.
    #[cfg(windows)]
    #[test]
    fn the_structures_have_the_layout_of_libpcap() {
        assert_eq!(size_of::<PcapPkthdr>(), 16);
        assert_eq!(size_of::<PcapStat>(), 24);
        assert_eq!(size_of::<BpfInsn>(), 8);
        assert_eq!(size_of::<PcapIf>(), 40);
    }

    /// The same on a 64-bit Unix, where a long has 64 bits. The time of
    /// OpenBSD has two 32-bit fields.
    #[cfg(all(unix, target_pointer_width = "64"))]
    #[test]
    fn the_structures_have_the_layout_of_libpcap() {
        let time = if cfg!(target_os = "openbsd") { 8 } else { 16 };
        assert_eq!(size_of::<PcapPkthdr>(), time + 8);
        assert_eq!(std::mem::offset_of!(PcapPkthdr, caplen), time);
        assert_eq!(size_of::<BpfInsn>(), 8);
        assert_eq!(size_of::<BpfProgram>(), 16);
        assert_eq!(size_of::<PcapIf>(), 40);
    }

    /// Without a capture nothing is stopped.
    #[test]
    fn breaking_without_a_capture_does_nothing() {
        break_loop();
    }
}
