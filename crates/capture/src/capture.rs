//! The capture handle of the program. On Linux it captures through a packet
//! socket or from netfilter with code of its own and goes through libpcap
//! only for the devices that libpcap handles in a way of its own. Elsewhere
//! it goes through libpcap.

use crate::pcap::Handle;
use crate::{Next, Stats, Userland};

#[cfg(own_capture)]
use crate::pcap_linux::{self, Linux, Settings};
#[cfg(own_capture)]
use crate::pcap_netfilter_linux::{self, Netfilter};
#[cfg(own_capture)]
use crate::pcap_usb_linux::{self, Usb};

/// A capture of the port's own, with the calls of libpcap that differ
/// between the kinds of devices. The settings that only the activation
/// reads go into [`Settings`].
#[cfg(own_capture)]
pub(crate) trait Own {
    fn device(&self) -> &[u8];
    fn settings(&mut self) -> &mut Settings;
    fn geterr(&self) -> String;
    /// Whether monitor mode goes through libpcap.
    fn rfmon_needs_libpcap(&self) -> bool {
        false
    }
    fn set_tstamp_precision(&mut self, nano: bool) -> i32;
    fn set_tstamp_type(&mut self, tstamp_type: i32) -> i32;
    fn list_tstamp_types(&self) -> Vec<i32>;
    fn can_set_rfmon(&self) -> i32;
    fn setdirection(&mut self, direction: i32) -> i32;
    fn activate(&mut self) -> i32;
    fn datalink(&self) -> i32;
    fn bpf_codegen_flags(&self) -> u32;
    fn snapshot(&self) -> i32;
    fn list_datalinks(&self) -> Result<Vec<i32>, String>;
    fn set_datalink(&mut self, dlt: i32, name: Option<&str>) -> i32;
    fn setfilter(
        &mut self,
        program: &[(u16, u8, u8, u32)],
        userland: Userland,
    ) -> Result<(), String>;
    fn stats(&self) -> Result<Stats, String>;
    fn break_on_interrupt(&self);
    fn next_packet(&mut self) -> Next<'_>;
}

/// A capture from an interface, `pcap_t`. The calls are those of libpcap
/// with the same statuses and texts.
pub struct Capture {
    backend: Backend,
}

enum Backend {
    Pcap(Handle),
    #[cfg(own_capture)]
    Own(Box<dyn Own>),
}

/// pcap.c, capture_source_types: whether a module of libpcap other than
/// pcap-linux.c takes the name, as the Bluetooth, D-Bus, RDMA, netmap and
/// DAG modules do.
#[cfg(own_capture)]
fn other_source_of_libpcap(device: &[u8]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    [
        &b"bluetooth"[..],
        b"dbus-system",
        b"dbus-session",
        b"dbus://",
        b"netmap:",
        b"vale",
        b"dag",
    ]
    .iter()
    .any(|prefix| device.starts_with(prefix))
        || (!device.is_empty()
            && std::path::Path::new("/sys/class/infiniband")
                .join(std::ffi::OsStr::from_bytes(device))
                .exists())
}

impl Capture {
    /// pcap_create. The error is the text of libpcap.
    pub fn create(device: &[u8]) -> Result<Capture, String> {
        #[cfg(own_capture)]
        {
            // The USB buses, and the log groups and queues of netfilter,
            // which libpcap tries before the interfaces.
            if let Some(bus) = pcap_usb_linux::bus_of(device) {
                return Ok(Capture {
                    backend: Backend::Own(Box::new(Usb::new(device, bus))),
                });
            }
            if pcap_netfilter_linux::is_netfilter(device) {
                return Ok(Capture {
                    backend: Backend::Own(Box::new(Netfilter::new(device))),
                });
            }
            // An interface of the kernel, or any of them. The names that
            // other modules of libpcap take, such as dbus, need libpcap.
            // For any other name the activation tells there is no such
            // device, as libpcap 1.11.1 does, where an older libpcap of
            // the system might take a name of USB or netfilter, or tell
            // that a missing interface has no monitor mode.
            if device == b"any"
                || pcap_linux::interface_exists(device)
                || !other_source_of_libpcap(device)
                || crate::pcap::Pcap::get().is_err()
            {
                return Ok(Capture {
                    backend: Backend::Own(Box::new(Linux::new(device)?)),
                });
            }
        }
        Ok(Capture {
            backend: Backend::Pcap(Handle::create(device)?),
        })
    }

    /// Whether the capture goes through libpcap.
    pub fn uses_libpcap(&self) -> bool {
        matches!(self.backend, Backend::Pcap(_))
    }

    /// Moves a capture that is not activated to libpcap with the settings
    /// made so far, for a setting that only libpcap has. The error is that
    /// of loading libpcap or of pcap_create.
    #[cfg(own_capture)]
    fn switch_to_libpcap(&mut self) -> Result<(), String> {
        let Backend::Own(own) = &mut self.backend else {
            return Ok(());
        };
        let handle = Handle::create(own.device())?;
        let s = own.settings();
        // The settings were accepted once, so their statuses are those of
        // the first calls.
        if s.nano {
            let _ = handle.set_tstamp_precision(true);
        }
        let _ = handle.set_immediate_mode(s.immediate);
        if s.snaplen != 0 {
            let _ = handle.set_snaplen(s.snaplen);
        }
        let _ = handle.set_promisc(s.promisc);
        let _ = handle.set_rfmon(s.rfmon);
        if let Some(ms) = s.timeout {
            let _ = handle.set_timeout(ms);
        }
        if let Some(size) = s.buffer_size {
            let _ = handle.set_buffer_size(size);
        }
        if let Some(tstamp_type) = s.tstamp_type {
            let _ = handle.set_tstamp_type(tstamp_type);
        }
        self.backend = Backend::Pcap(handle);
        Ok(())
    }

    /// pcap_set_tstamp_precision, or the error when libpcap lacks it.
    pub fn set_tstamp_precision(&mut self, nano: bool) -> Result<i32, String> {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_tstamp_precision(nano),
            #[cfg(own_capture)]
            Backend::Own(own) => Ok(own.set_tstamp_precision(nano)),
        }
    }

    /// pcap_set_immediate_mode.
    pub fn set_immediate_mode(&mut self, on: bool) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_immediate_mode(on),
            #[cfg(own_capture)]
            Backend::Own(own) => {
                own.settings().immediate = on;
                0
            }
        }
    }

    /// pcap_set_snaplen.
    pub fn set_snaplen(&mut self, snaplen: i32) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_snaplen(snaplen),
            #[cfg(own_capture)]
            Backend::Own(own) => {
                own.settings().snaplen = snaplen;
                0
            }
        }
    }

    /// pcap_set_promisc.
    pub fn set_promisc(&mut self, on: bool) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_promisc(on),
            #[cfg(own_capture)]
            Backend::Own(own) => {
                own.settings().promisc = on;
                0
            }
        }
    }

    /// pcap_set_rfmon. libpcap puts a wireless interface into monitor mode.
    pub fn set_rfmon(&mut self, on: bool) -> i32 {
        #[cfg(own_capture)]
        if let Backend::Own(own) = &mut self.backend
            && on
            && own.rfmon_needs_libpcap()
            && self.switch_to_libpcap().is_err()
        {
            if let Backend::Own(own) = &mut self.backend {
                own.settings().rfmon = true;
            }
            return 0;
        }
        match &mut self.backend {
            Backend::Pcap(h) => h.set_rfmon(on),
            #[cfg(own_capture)]
            Backend::Own(own) => {
                own.settings().rfmon = on;
                0
            }
        }
    }

    /// pcap_set_timeout, in milliseconds.
    pub fn set_timeout(&mut self, ms: i32) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_timeout(ms),
            #[cfg(own_capture)]
            Backend::Own(own) => {
                own.settings().timeout = Some(ms);
                0
            }
        }
    }

    /// pcap_set_buffer_size, in bytes.
    pub fn set_buffer_size(&mut self, size: i32) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_buffer_size(size),
            #[cfg(own_capture)]
            Backend::Own(own) => {
                own.settings().buffer_size = Some(size);
                0
            }
        }
    }

    /// pcap_set_datalink. `name` is the name of the type, which the error
    /// of the port's own capture names.
    pub fn set_datalink(&mut self, dlt: i32, name: Option<&str>) -> i32 {
        let _ = name;
        match &mut self.backend {
            Backend::Pcap(h) => h.set_datalink(dlt),
            #[cfg(own_capture)]
            Backend::Own(own) => own.set_datalink(dlt, name),
        }
    }

    /// pcap_can_set_rfmon, 1 when the interface has a monitor mode.
    pub fn can_set_rfmon(&self) -> i32 {
        match &self.backend {
            Backend::Pcap(h) => h.can_set_rfmon(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.can_set_rfmon(),
        }
    }

    /// pcap_list_datalinks. The error is the text of pcap_geterr.
    pub fn list_datalinks(&self) -> Result<Vec<i32>, String> {
        match &self.backend {
            Backend::Pcap(h) => h.list_datalinks(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.list_datalinks(),
        }
    }

    /// pcap_setdirection, with a `pcap_direction_t`.
    pub fn setdirection(&mut self, direction: i32) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.setdirection(direction),
            #[cfg(own_capture)]
            Backend::Own(own) => own.setdirection(direction),
        }
    }

    /// pcap_set_tstamp_type, or the error when libpcap lacks it.
    pub fn set_tstamp_type(&mut self, tstamp_type: i32) -> Result<i32, String> {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_tstamp_type(tstamp_type),
            #[cfg(own_capture)]
            Backend::Own(own) => Ok(own.set_tstamp_type(tstamp_type)),
        }
    }

    /// pcap_list_tstamp_types. The error is the text of pcap_geterr, or
    /// the error when libpcap lacks the function.
    pub fn list_tstamp_types(&mut self) -> Result<Vec<i32>, String> {
        match &mut self.backend {
            Backend::Pcap(h) => h.list_tstamp_types(),
            #[cfg(own_capture)]
            Backend::Own(own) => Ok(own.list_tstamp_types()),
        }
    }

    /// pcap_activate.
    pub fn activate(&mut self) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.activate(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.activate(),
        }
    }

    /// pcap_geterr, the text of the last error.
    pub fn geterr(&self) -> String {
        match &self.backend {
            Backend::Pcap(h) => h.geterr(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.geterr(),
        }
    }

    /// pcap_statustostr.
    pub fn statustostr(&self, status: i32) -> String {
        match &self.backend {
            Backend::Pcap(h) => h.statustostr(status),
            #[cfg(own_capture)]
            Backend::Own(_) => pcap_linux::statustostr(status),
        }
    }

    /// pcap_datalink.
    pub fn datalink(&self) -> i32 {
        match &self.backend {
            Backend::Pcap(h) => h.datalink(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.datalink(),
        }
    }

    /// The Linux extensions of BPF that the compiler may use for this
    /// capture, `bpf_codegen_flags` of pcap-int.h. None on other systems.
    pub fn bpf_codegen_flags(&self) -> u32 {
        match &self.backend {
            Backend::Pcap(h) => {
                let fd = h.fileno();
                #[cfg(own_capture)]
                let flags = crate::pcap_linux::bpf_codegen_flags(fd);
                // Only a packet socket of Linux has the extensions.
                #[cfg(not(own_capture))]
                let flags = {
                    let _ = fd;
                    0
                };
                flags
            }
            #[cfg(own_capture)]
            Backend::Own(own) => own.bpf_codegen_flags(),
        }
    }

    /// pcap_snapshot.
    pub fn snapshot(&self) -> i32 {
        match &self.backend {
            Backend::Pcap(h) => h.snapshot(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.snapshot(),
        }
    }

    /// pcap_datalink_val_to_name of libpcap, None for the port's own
    /// capture, whose names the program has.
    pub fn datalink_val_to_name(&self, dlt: i32) -> Option<String> {
        match &self.backend {
            Backend::Pcap(h) => h.datalink_val_to_name(dlt),
            #[cfg(own_capture)]
            Backend::Own(_) => None,
        }
    }

    /// pcap_datalink_val_to_description of libpcap, None for the port's own
    /// capture.
    pub fn datalink_val_to_description(&self, dlt: i32) -> Option<String> {
        match &self.backend {
            Backend::Pcap(h) => h.datalink_val_to_description(dlt),
            #[cfg(own_capture)]
            Backend::Own(_) => None,
        }
    }

    /// pcap_lookupnet, the network and the netmask of a device.
    pub fn lookupnet(&self, device: &[u8]) -> Result<(u32, u32), String> {
        match &self.backend {
            Backend::Pcap(h) => h.lookupnet(device),
            #[cfg(own_capture)]
            Backend::Own(_) => pcap_linux::lookupnet(device),
        }
    }

    /// pcap_setfilter with the instructions `(code, jt, jf, k)` of a
    /// compiled filter. The port's own capture runs `userland` on the data
    /// and the length of a packet when the kernel can't run the program.
    /// The error is the text of pcap_geterr.
    pub fn setfilter(
        &mut self,
        program: &[(u16, u8, u8, u32)],
        userland: Userland,
    ) -> Result<(), String> {
        match &mut self.backend {
            Backend::Pcap(h) => {
                drop(userland);
                h.setfilter(program)
            }
            #[cfg(own_capture)]
            Backend::Own(own) => own.setfilter(program, userland),
        }
    }

    /// The next packet that the filter accepts. The data is valid until the
    /// next call.
    pub fn next_packet(&mut self) -> Next<'_> {
        match &mut self.backend {
            Backend::Pcap(h) => h.next_packet(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.next_packet(),
        }
    }

    /// pcap_stats. The error is the text of pcap_geterr.
    pub fn stats(&self) -> Result<Stats, String> {
        match &self.backend {
            Backend::Pcap(h) => h.stats(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.stats(),
        }
    }

    /// Makes [`break_loop`] stop the reading of this capture with
    /// [`Next::Break`].
    pub fn break_on_interrupt(&self) {
        match &self.backend {
            Backend::Pcap(h) => h.break_on_interrupt(),
            #[cfg(own_capture)]
            Backend::Own(own) => own.break_on_interrupt(),
        }
    }
}

/// pcap_breakloop for the capture of [`Capture::break_on_interrupt`], if it
/// is open. It may be called from another thread, such as the one that
/// Windows starts for Ctrl+C, or from a signal handler on other systems.
pub fn break_loop() {
    crate::pcap::break_loop();
    #[cfg(own_capture)]
    pcap_linux::break_loop();
}
