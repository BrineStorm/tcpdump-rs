//! The calls into wpcap.dll and kernel32.dll.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uint, c_void};
use std::ptr::{self, NonNull};
use std::sync::{Mutex, OnceLock};

use crate::{Device, Header, Next, Stats};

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

/// The `struct timeval` of the system. Both fields are a `long`.
#[repr(C)]
struct Timeval {
    tv_sec: c_long,
    tv_usec: c_long,
}

/// pcap/pcap.h, struct pcap_pkthdr.
#[repr(C)]
struct PcapPkthdr {
    ts: Timeval,
    caplen: u32,
    len: u32,
}

/// pcap/pcap.h, struct pcap_stat of Windows, which has three more fields.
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

/// Declares the functions of wpcap.dll that the crate calls, with the
/// signatures of pcap/pcap.h, and loads them by their names.
macro_rules! functions {
    ($($name:ident: fn($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        /// The functions of wpcap.dll. The DLL stays loaded until the
        /// program ends.
        #[allow(clippy::struct_field_names)]
        pub(crate) struct Npcap {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)*
        }

        impl Npcap {
            /// Takes the functions from the loaded DLL.
            fn from_module(module: *mut c_void) -> Result<Npcap, String> {
                Ok(Npcap {
                    $($name: {
                        let address = symbol(module, stringify!($name))?;
                        // SAFETY: the DLL is wpcap.dll, whose function of
                        // this name has this signature, and it is never
                        // unloaded.
                        unsafe {
                            std::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn($($arg),*) $(-> $ret)?,
                            >(address)
                        }
                    },)*
                })
            }
        }
    };
}

functions! {
    pcap_findalldevs: fn(*mut *mut PcapIf, *mut c_char) -> c_int;
    pcap_freealldevs: fn(*mut PcapIf);
    pcap_create: fn(*const c_char, *mut c_char) -> *mut PcapT;
    pcap_set_tstamp_precision: fn(*mut PcapT, c_int) -> c_int;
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
    pcap_set_tstamp_type: fn(*mut PcapT, c_int) -> c_int;
    pcap_list_tstamp_types: fn(*mut PcapT, *mut *mut c_int) -> c_int;
    pcap_free_tstamp_types: fn(*mut c_int);
    pcap_setdirection: fn(*mut PcapT, c_int) -> c_int;
}

impl Npcap {
    /// The DLL, loaded at the first call.
    pub(crate) fn get() -> Result<&'static Npcap, String> {
        static NPCAP: OnceLock<Result<Npcap, String>> = OnceLock::new();
        NPCAP
            .get_or_init(|| Npcap::from_module(sys::load()?))
            .as_ref()
            .map_err(String::clone)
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

    /// A text from libpcap that has no error buffer, such as the name of a
    /// link-layer type.
    fn text(&self, text: *const c_char) -> Option<String> {
        // SAFETY: libpcap gives a NUL-terminated string that lives as long
        // as the DLL, or a null pointer.
        unsafe { bytes(text) }.map(|b| String::from_utf8_lossy(&b).into_owned())
    }
}

/// A capture handle of libpcap, `pcap_t`, closed when it is dropped.
pub struct Capture {
    api: &'static Npcap,
    handle: NonNull<PcapT>,
}

impl Capture {
    /// pcap_create. The error is the text of libpcap.
    pub fn create(device: &[u8]) -> Result<Capture, String> {
        let api = Npcap::get()?;
        let device = c_string(device);
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: the name ends with a NUL and the error buffer has the
        // size that libpcap expects.
        let handle = unsafe { (api.pcap_create)(device.as_ptr(), errbuf.as_mut_ptr()) };
        match NonNull::new(handle) {
            Some(handle) => Ok(Capture { api, handle }),
            None => Err(error_text(&errbuf)),
        }
    }

    /// Calls a setting of libpcap that takes an int and gives a status.
    fn set(&self, f: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int, value: c_int) -> i32 {
        // SAFETY: the handle is open.
        unsafe { f(self.handle.as_ptr(), value) }
    }

    /// pcap_set_tstamp_precision.
    pub fn set_tstamp_precision(&self, nano: bool) -> i32 {
        self.set(self.api.pcap_set_tstamp_precision, c_int::from(nano))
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

    /// pcap_set_datalink.
    pub fn set_datalink(&self, dlt: i32) -> i32 {
        self.set(self.api.pcap_set_datalink, dlt)
    }

    /// pcap_can_set_rfmon, 1 when the interface has a monitor mode.
    pub fn can_set_rfmon(&self) -> i32 {
        // SAFETY: the handle is open.
        unsafe { (self.api.pcap_can_set_rfmon)(self.handle.as_ptr()) }
    }

    /// pcap_list_datalinks. The error is the text of pcap_geterr.
    pub fn list_datalinks(&self) -> Result<Vec<i32>, String> {
        self.list(self.api.pcap_list_datalinks, self.api.pcap_free_datalinks)
    }

    /// pcap_setdirection, with a `pcap_direction_t`.
    pub fn setdirection(&self, direction: i32) -> i32 {
        self.set(self.api.pcap_setdirection, direction)
    }

    /// pcap_set_tstamp_type.
    pub fn set_tstamp_type(&self, tstamp_type: i32) -> i32 {
        self.set(self.api.pcap_set_tstamp_type, tstamp_type)
    }

    /// pcap_list_tstamp_types. The error is the text of pcap_geterr.
    pub fn list_tstamp_types(&self) -> Result<Vec<i32>, String> {
        self.list(
            self.api.pcap_list_tstamp_types,
            self.api.pcap_free_tstamp_types,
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

    /// pcap_datalink.
    pub fn datalink(&self) -> i32 {
        // SAFETY: the handle is open.
        unsafe { (self.api.pcap_datalink)(self.handle.as_ptr()) }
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
            .text(unsafe { (self.api.pcap_datalink_val_to_name)(dlt) })
    }

    /// pcap_datalink_val_to_description.
    pub fn datalink_val_to_description(&self, dlt: i32) -> Option<String> {
        // SAFETY: the function takes any value.
        self.api
            .text(unsafe { (self.api.pcap_datalink_val_to_description)(dlt) })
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

    /// The first Ctrl+C from now on makes the reading stop with
    /// [`Next::Break`], and the next one ends the program.
    ///
    /// tcpdump.c, main sets cleanup with signal() for SIGINT, and cleanup
    /// calls pcap_breakloop. The C runtime of Windows sets the default
    /// action back before it calls the handler.
    pub fn break_on_ctrl_c(&self) {
        let mut target = BREAK_TARGET.lock().unwrap_or_else(|e| e.into_inner());
        *target = Some(Target(self.handle));
        sys::catch_ctrl_c();
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let mut target = BREAK_TARGET.lock().unwrap_or_else(|e| e.into_inner());
        if target.as_ref().is_some_and(|t| t.0 == self.handle) {
            *target = None;
        }
        drop(target);
        // SAFETY: the handle came from pcap_create, is closed once, and Ctrl+C
        // no longer reaches it.
        unsafe { (self.api.pcap_close)(self.handle.as_ptr()) };
    }
}

/// The handle that Ctrl+C stops.
struct Target(NonNull<PcapT>);

// SAFETY: pcap_breakloop is meant to be called from another thread, and the
// lock keeps the handle open while it runs.
unsafe impl Send for Target {}

static BREAK_TARGET: Mutex<Option<Target>> = Mutex::new(None);

/// Called on Ctrl+C. Gives whether the program goes on.
fn on_ctrl_c() -> bool {
    let target = BREAK_TARGET.lock().unwrap_or_else(|e| e.into_inner());
    let Some(Target(handle)) = target.as_ref() else {
        return false;
    };
    let Ok(api) = Npcap::get() else {
        return false;
    };
    // SAFETY: the lock keeps the handle open, and pcap_breakloop may be
    // called from another thread.
    unsafe { (api.pcap_breakloop)(handle.as_ptr()) };
    true
}

/// The name as a C string. A NUL ends it, as it ends a string of C.
fn c_string(name: &[u8]) -> CString {
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    CString::new(name.get(..end).unwrap_or_default()).unwrap_or_default()
}

/// The address of a function of the DLL.
fn symbol(module: *mut c_void, name: &str) -> Result<*mut c_void, String> {
    let c_name = c_string(name.as_bytes());
    let address = sys::symbol(module, &c_name);
    if address.is_null() {
        Err(format!("wpcap.dll has no {name}"))
    } else {
        Ok(address)
    }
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
    let bytes: Vec<u8> = errbuf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Loading the DLL and catching Ctrl+C on Windows.
#[cfg(windows)]
mod sys {
    use std::ffi::{CStr, c_char, c_void};
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// wincon.h, CTRL_C_EVENT.
    const CTRL_C_EVENT: u32 = 0;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        fn SetDllDirectoryW(path: *const u16) -> i32;
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    /// tcpdump.c, main adds the folder of Npcap in the system folder to the
    /// DLL search path before wpcap.dll loads. Npcap keeps wpcap.dll and
    /// packet.dll there, and System32 has them only in the mode compatible
    /// with WinPcap.
    pub(super) fn load() -> Result<*mut c_void, String> {
        let mut folder = system_directory()?;
        folder.extend("\\Npcap".encode_utf16());
        folder.push(0);
        // SAFETY: the path ends with a NUL.
        if unsafe { SetDllDirectoryW(folder.as_ptr()) } == 0 {
            return Err("SetDllDirectory failed".to_string());
        }
        let name: Vec<u16> = "wpcap.dll\0".encode_utf16().collect();
        // SAFETY: the name ends with a NUL.
        let module = unsafe { LoadLibraryW(name.as_ptr()) };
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

    /// The system folder, GetSystemDirectoryW.
    pub(super) fn system_directory() -> Result<Vec<u16>, String> {
        let mut buffer: Vec<u16> = Vec::new();
        loop {
            let size = u32::try_from(buffer.len()).map_err(|_| "GetSystemDirectoryW() failed")?;
            // SAFETY: the buffer has `size` units.
            let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), size) };
            if len == 0 {
                return Err("GetSystemDirectoryW() failed".to_string());
            }
            // The length counts the NUL only when the buffer is too small.
            let len = len as usize;
            if len < buffer.len() {
                buffer.truncate(len);
                return Ok(buffer);
            }
            buffer.resize(len + 1, 0);
        }
    }

    /// Whether Ctrl+C came once already.
    static CAUGHT: AtomicBool = AtomicBool::new(false);

    /// Runs on a thread of its own that Windows starts for the event.
    unsafe extern "system" fn handler(event: u32) -> i32 {
        if event != CTRL_C_EVENT || CAUGHT.swap(true, Ordering::SeqCst) {
            return 0;
        }
        i32::from(super::on_ctrl_c())
    }

    /// SetConsoleCtrlHandler, once.
    pub(super) fn catch_ctrl_c() {
        static ADDED: AtomicBool = AtomicBool::new(false);
        if !ADDED.swap(true, Ordering::SeqCst) {
            // SAFETY: the handler is a function that lives as long as the
            // program.
            unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
        }
    }
}

/// Other systems have no Npcap.
#[cfg(not(windows))]
mod sys {
    use std::ffi::{CStr, c_void};

    pub(super) fn load() -> Result<*mut c_void, String> {
        Err("capture from an interface is supported only on Windows".to_string())
    }

    pub(super) fn symbol(_module: *mut c_void, _name: &CStr) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub(super) fn catch_ctrl_c() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn the_system_folder_is_found() {
        let folder = String::from_utf16(&sys::system_directory().expect("the system folder"))
            .expect("a UTF-16 path");
        assert!(
            folder.to_ascii_lowercase().ends_with("\\system32"),
            "{folder}"
        );
    }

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
}
