//! The calls into wpcap.dll and kernel32.dll.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io;
use std::ptr;
use std::sync::OnceLock;

use crate::Device;

/// pcap/pcap.h, PCAP_ERRBUF_SIZE.
const PCAP_ERRBUF_SIZE: usize = 256;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn SetDllDirectoryW(path: *const u16) -> i32;
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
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

type FindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FreeAllDevs = unsafe extern "C" fn(*mut PcapIf);

/// The functions of wpcap.dll. The DLL stays loaded until the program ends.
pub(crate) struct Npcap {
    findalldevs: FindAllDevs,
    freealldevs: FreeAllDevs,
}

impl Npcap {
    /// The DLL, loaded at the first call.
    pub(crate) fn get() -> Result<&'static Npcap, String> {
        static NPCAP: OnceLock<Result<Npcap, String>> = OnceLock::new();
        NPCAP
            .get_or_init(Npcap::load)
            .as_ref()
            .map_err(String::clone)
    }

    /// tcpdump.c, main adds the folder of Npcap in the system folder to the
    /// DLL search path before wpcap.dll loads. Npcap keeps wpcap.dll and
    /// packet.dll there, and System32 has them only in the mode compatible
    /// with WinPcap.
    fn load() -> Result<Npcap, String> {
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
        let symbol = |name: &CStr| {
            // SAFETY: the module is loaded and the name ends with a NUL.
            let address = unsafe { GetProcAddress(module, name.as_ptr()) };
            if address.is_null() {
                Err(format!("wpcap.dll has no {}", name.to_string_lossy()))
            } else {
                Ok(address)
            }
        };
        // SAFETY: the addresses are those of the functions of pcap/pcap.h
        // with these signatures, and the DLL is never unloaded.
        unsafe {
            Ok(Npcap {
                findalldevs: std::mem::transmute::<*mut c_void, FindAllDevs>(symbol(
                    c"pcap_findalldevs",
                )?),
                freealldevs: std::mem::transmute::<*mut c_void, FreeAllDevs>(symbol(
                    c"pcap_freealldevs",
                )?),
            })
        }
    }

    /// pcap_findalldevs, with the list copied before it is freed.
    pub(crate) fn find_all_devices(&self) -> Result<Vec<Device>, String> {
        let mut list: *mut PcapIf = ptr::null_mut();
        let mut errbuf = [0 as c_char; PCAP_ERRBUF_SIZE];
        // SAFETY: the error buffer has the size that libpcap expects.
        if unsafe { (self.findalldevs)(&mut list, errbuf.as_mut_ptr()) } < 0 {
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
            unsafe { (self.freealldevs)(list) };
        }
        Ok(devices)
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

/// The system folder, GetSystemDirectoryW.
fn system_directory() -> Result<Vec<u16>, String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_folder_is_found() {
        let folder = String::from_utf16(&system_directory().expect("the system folder"))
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
}
