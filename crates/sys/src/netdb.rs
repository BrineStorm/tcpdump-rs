//! Names of hosts and services from the system, the calls of netdb.h that
//! addrtoname.c makes.

use std::ffi::{CStr, c_char, c_int};
use std::sync::{Mutex, PoisonError};

/// gethostbyaddr and getservent return a buffer of the C library that the
/// next call overwrites, so the calls go one at a time.
static LOOKUP: Mutex<()> = Mutex::new(());

/// The start of `struct hostent`, the same in every C library.
#[repr(C)]
struct HostEnt {
    h_name: *const c_char,
}

/// The official name in a `hostent`, or `None` for a null pointer.
///
/// # Safety
///
/// `host` is null or points at the `hostent` that gethostbyaddr returned,
/// and no other lookup has run since.
unsafe fn official_name(host: *const HostEnt) -> Option<Vec<u8>> {
    if host.is_null() {
        return None;
    }
    // SAFETY: By the contract, `host` points at a live `hostent`.
    let name = unsafe { (*host).h_name };
    if name.is_null() {
        return None;
    }
    // SAFETY: The C library ends `h_name` with a NUL.
    Some(unsafe { CStr::from_ptr(name) }.to_bytes().to_vec())
}

/// An entry of the services file, `struct servent` without the aliases.
/// The bytes are in the encoding of the C library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub name: Vec<u8>,
    pub port: u16,
    pub proto: Vec<u8>,
}

/// Every entry that getservent gives, in its order. addrtoname.c,
/// init_servarray.
#[cfg(unix)]
pub fn services() -> Vec<Service> {
    let _guard = LOOKUP.lock().unwrap_or_else(PoisonError::into_inner);
    os::services()
}

/// Starts Winsock, which the lookups need on Windows. tcpdump.c, main
/// calls pcap_wsockinit, which asks for version 2.2. Other systems need
/// nothing and give `true`.
pub fn sockets_init() -> bool {
    os::sockets_init()
}

/// The name of an IPv4 address, gethostbyaddr. The bytes are in the
/// encoding of the C library.
pub fn host_name(addr: &[u8; 4]) -> Option<Vec<u8>> {
    let _guard = LOOKUP.lock().unwrap_or_else(PoisonError::into_inner);
    os::host_name(addr)
}

/// Whether the C library has `ether_ntohost`. tcpdump uses it when it has,
/// and else reads the ethers file itself. addrtoname.c,
/// USE_ETHER_NTOHOST.
pub const HAS_ETHER_NTOHOST: bool = cfg!(all(unix, not(target_os = "android")));

/// The name of a MAC address from `ether_ntohost`, or nothing on systems
/// without it. addrtoname.c, etheraddr_string.
pub fn ether_name(addr: &[u8; 6]) -> Option<Vec<u8>> {
    let _guard = LOOKUP.lock().unwrap_or_else(PoisonError::into_inner);
    os::ether_name(addr)
}

/// The name of an IPv6 address. tcpdump for Windows asks getnameinfo,
/// which gives the address in numbers when no name is found. Other systems
/// ask gethostbyaddr.
pub fn host_name6(addr: &[u8; 16]) -> Option<Vec<u8>> {
    let _guard = LOOKUP.lock().unwrap_or_else(PoisonError::into_inner);
    os::host_name6(addr)
}

/// The name of an RPC program from `getrpcbynumber`. macOS, FreeBSD,
/// NetBSD and OpenBSD have it with `rpc/rpc.h`, which tcpdump asks for. Other systems give
/// nothing. print-sunrpc.c, progstr.
pub fn rpc_name(program: u32) -> Option<Vec<u8>> {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        /// `struct rpcent`, the same in these C libraries.
        #[repr(C)]
        struct RpcEnt {
            r_name: *const c_char,
            r_aliases: *const *const c_char,
            r_number: c_int,
        }

        unsafe extern "C" {
            fn getrpcbynumber(number: c_int) -> *const RpcEnt;
        }

        let _guard = LOOKUP.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: The call takes any number, and the lock keeps the entry
        // until its name is copied.
        let entry = unsafe { getrpcbynumber(program.cast_signed()) };
        if entry.is_null() {
            return None;
        }
        // SAFETY: A pointer that getrpcbynumber returns points at a live
        // rpcent.
        let name = unsafe { (*entry).r_name };
        if name.is_null() {
            return None;
        }
        // SAFETY: The C library ends `r_name` with a NUL.
        Some(unsafe { CStr::from_ptr(name) }.to_bytes().to_vec())
    }
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        let _ = program;
        None
    }
}

#[cfg(windows)]
mod os {
    use super::{CStr, HostEnt, c_char, c_int, official_name};

    const AF_INET: c_int = 2;
    const AF_INET6: u16 = 23;
    /// ws2def.h.
    const NI_MAXHOST: usize = 1025;

    /// `WSADATA`, 408 bytes on 64-bit Windows, which the port never reads.
    #[repr(C)]
    struct WsaData([u64; 52]);

    /// `sockaddr_in6` of ws2ipdef.h.
    #[repr(C)]
    struct SockaddrIn6 {
        family: u16,
        port: u16,
        flowinfo: u32,
        addr: [u8; 16],
        scope_id: u32,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(version: u16, data: *mut WsaData) -> c_int;
        fn gethostbyaddr(addr: *const c_char, len: c_int, kind: c_int) -> *const HostEnt;
        fn getnameinfo(
            sa: *const SockaddrIn6,
            salen: c_int,
            host: *mut c_char,
            hostlen: u32,
            serv: *mut c_char,
            servlen: u32,
            flags: c_int,
        ) -> c_int;
    }

    pub(super) fn sockets_init() -> bool {
        let mut data = WsaData([0; 52]);
        // SAFETY: `data` is a live value with room for the whole WSADATA.
        unsafe { WSAStartup(0x0202, &mut data) == 0 }
    }

    pub(super) fn ether_name(_: &[u8; 6]) -> Option<Vec<u8>> {
        None
    }

    pub(super) fn host_name(addr: &[u8; 4]) -> Option<Vec<u8>> {
        // SAFETY: The address has the 4 bytes that the call is told of, and
        // the caller holds the lock, so the result stays until it is read.
        unsafe { official_name(gethostbyaddr(addr.as_ptr().cast(), 4, AF_INET)) }
    }

    /// addrtoname.c, win32_gethostbyaddr.
    pub(super) fn host_name6(addr: &[u8; 16]) -> Option<Vec<u8>> {
        let sa = SockaddrIn6 {
            family: AF_INET6,
            port: 0,
            flowinfo: 0,
            addr: *addr,
            scope_id: 0,
        };
        let mut host = [0u8; NI_MAXHOST];
        let salen = c_int::try_from(size_of::<SockaddrIn6>()).ok()?;
        let hostlen = u32::try_from(host.len()).ok()?;
        // SAFETY: `sa` is a whole sockaddr_in6 of the given length, and
        // `host` has the given size. There is no service buffer.
        let status = unsafe {
            getnameinfo(
                &sa,
                salen,
                host.as_mut_ptr().cast(),
                hostlen,
                std::ptr::null_mut(),
                0,
                0,
            )
        };
        if status != 0 {
            return None;
        }
        let name = CStr::from_bytes_until_nul(&host).ok()?;
        Some(name.to_bytes().to_vec())
    }
}

#[cfg(unix)]
mod os {
    use super::{CStr, HostEnt, Service, c_char, c_int, official_name};
    use std::ffi::c_void;

    const AF_INET: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const AF_INET6: Option<c_int> = Some(10);
    #[cfg(target_vendor = "apple")]
    const AF_INET6: Option<c_int> = Some(30);
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    const AF_INET6: Option<c_int> = Some(28);
    #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
    const AF_INET6: Option<c_int> = Some(24);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    const AF_INET6: Option<c_int> = None;

    /// `struct servent`, the same in every C library.
    #[repr(C)]
    struct ServEnt {
        s_name: *const c_char,
        s_aliases: *const *const c_char,
        s_port: c_int,
        s_proto: *const c_char,
    }

    unsafe extern "C" {
        fn gethostbyaddr(addr: *const c_void, len: u32, kind: c_int) -> *const HostEnt;
        fn getservent() -> *const ServEnt;
        fn endservent();
    }

    /// The bytes of a C string, or nothing for a null pointer.
    ///
    /// # Safety
    ///
    /// `text` is null or points at a string that ends with a NUL.
    unsafe fn bytes(text: *const c_char) -> Vec<u8> {
        if text.is_null() {
            return Vec::new();
        }
        // SAFETY: By the contract.
        unsafe { CStr::from_ptr(text) }.to_bytes().to_vec()
    }

    pub(super) fn services() -> Vec<Service> {
        let mut services = Vec::new();
        loop {
            // SAFETY: The caller holds the lock, so no other call
            // overwrites the entry before it is read.
            let entry = unsafe { getservent() };
            if entry.is_null() {
                break;
            }
            // SAFETY: A pointer that getservent returns points at a live
            // servent whose strings end with a NUL.
            let service = unsafe {
                Service {
                    name: bytes((*entry).s_name),
                    // `ntohs(sv->s_port)`.
                    port: u16::from_be((*entry).s_port as u16),
                    proto: bytes((*entry).s_proto),
                }
            };
            services.push(service);
        }
        // SAFETY: The call only closes the file of getservent.
        unsafe { endservent() };
        services
    }

    pub(super) fn sockets_init() -> bool {
        true
    }

    #[cfg(not(target_os = "android"))]
    pub(super) fn ether_name(addr: &[u8; 6]) -> Option<Vec<u8>> {
        unsafe extern "C" {
            fn ether_ntohost(hostname: *mut c_char, addr: *const [u8; 6]) -> c_int;
        }
        // The call copies the name without a limit. tcpdump gives 128
        // bytes, a name from a line of the ethers file fits in far more.
        let mut name = vec![0u8; 1 << 16];
        // SAFETY: The buffer is larger than any name of the ethers file,
        // and the address has the 6 bytes of `struct ether_addr`.
        let found = unsafe { ether_ntohost(name.as_mut_ptr().cast(), addr) } == 0;
        found.then(|| {
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            name.truncate(end);
            name
        })
    }

    #[cfg(target_os = "android")]
    pub(super) fn ether_name(_: &[u8; 6]) -> Option<Vec<u8>> {
        None
    }

    pub(super) fn host_name(addr: &[u8; 4]) -> Option<Vec<u8>> {
        // SAFETY: The address has the 4 bytes that the call is told of, and
        // the caller holds the lock, so the result stays until it is read.
        unsafe { official_name(gethostbyaddr(addr.as_ptr().cast(), 4, AF_INET)) }
    }

    pub(super) fn host_name6(addr: &[u8; 16]) -> Option<Vec<u8>> {
        let kind = AF_INET6?;
        // SAFETY: The address has the 16 bytes that the call is told of,
        // and the caller holds the lock, so the result stays until it is
        // read.
        unsafe { official_name(gethostbyaddr(addr.as_ptr().cast(), 16, kind)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loopback_address_has_a_name() {
        assert!(sockets_init());
        // The hosts file or the resolver of every system names it.
        let name = host_name(&[127, 0, 0, 1]).unwrap();
        assert!(!name.is_empty());
        assert!(!name.contains(&0));
    }

    #[test]
    fn rpc_programs_have_the_names_of_the_system_file() {
        // The first line of /etc/rpc with the number of the portmapper.
        let file = std::fs::read_to_string("/etc/rpc").unwrap_or_default();
        let name = file.lines().find_map(|line| {
            let mut words = line.split('#').next()?.split_whitespace();
            let name = words.next()?;
            (words.next()? == "100000").then(|| name.as_bytes().to_vec())
        });
        if cfg!(any(
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        )) {
            assert!(name.is_some());
            assert_eq!(rpc_name(100_000), name);
        } else {
            assert_eq!(rpc_name(100_000), None);
        }
        assert_eq!(rpc_name(0x7fff_fff0), None);
    }
}
