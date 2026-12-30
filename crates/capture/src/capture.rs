//! The capture handle of the program. On x86-64 and ARM64 Linux it captures
//! through a packet socket, from netfilter or from usbmon with code of its
//! own and goes through libpcap only for the devices that libpcap handles in
//! a way of its own. Elsewhere it goes through libpcap.

use crate::pcap::Handle;
use crate::{Next, Stats, Userland};

#[cfg(own_capture)]
use crate::pcap_linux::{self, Linux, PCAP_ERROR_ACTIVATED, Settings};
#[cfg(own_capture)]
use crate::pcap_netfilter_linux::{self, Netfilter};
#[cfg(own_capture)]
use crate::pcap_usb_linux::{self, Usb};

/// A capture of the port's own, with the calls of libpcap that differ
/// between the kinds of devices. The settings that only the activation
/// reads go into [`Settings`].
#[cfg(own_capture)]
pub(crate) trait Own {
    fn settings(&mut self) -> &mut Settings;
    fn activated(&self) -> bool;
    fn geterr(&self) -> String;
    /// Puts a text into the error buffer.
    fn seterr(&mut self, text: &str);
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

/// pcap.c, pcapint_check_activated: the call, or an error when the capture is
/// active already.
#[cfg(own_capture)]
fn before_activation(own: &mut dyn Own, call: impl FnOnce(&mut dyn Own) -> i32) -> i32 {
    if own.activated() {
        own.seterr("can't perform  operation on activated capture");
        return PCAP_ERROR_ACTIVATED;
    }
    call(own)
}

/// pcap.c, the pcap_set functions that change one setting of a capture that
/// is not active yet.
#[cfg(own_capture)]
fn set(own: &mut dyn Own, change: impl FnOnce(&mut Settings)) -> i32 {
    before_activation(own, |own| {
        change(own.settings());
        0
    })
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
/// pcap-linux.c takes the name, as the Bluetooth, D-Bus, RDMA, netmap, DAG
/// and Myricom modules do.
#[cfg(own_capture)]
pub(crate) fn other_source_of_libpcap(device: &[u8]) -> bool {
    // pcap-rdmasniff.c, rdma_find_device_in_list: "device[:port]".
    let rdma = device.split(|&b| b == b':').next().unwrap_or_default();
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
        || is_myricom_board(device)
        || (!rdma.is_empty() && pcap_linux::sys_class("infiniband", rdma, "").exists())
}

/// pcap-snf.c, snf_create, which takes the names "snf%d" and "snf10g%d" of
/// sscanf. The first one takes in the second one.
#[cfg(own_capture)]
pub(crate) fn is_myricom_board(device: &[u8]) -> bool {
    let Some(number) = device.strip_prefix(b"snf") else {
        return false;
    };
    let number = number.trim_ascii_start();
    let digits = number
        .strip_prefix(b"-")
        .or_else(|| number.strip_prefix(b"+"))
        .unwrap_or(number);
    digits.first().is_some_and(u8::is_ascii_digit)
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
                    backend: Backend::Own(Box::new(Usb::new(bus))),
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

    /// pcap_set_tstamp_precision, or the error when libpcap lacks it.
    pub fn set_tstamp_precision(&mut self, nano: bool) -> Result<i32, String> {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_tstamp_precision(nano),
            #[cfg(own_capture)]
            Backend::Own(own) => Ok(before_activation(own.as_mut(), |own| {
                own.set_tstamp_precision(nano)
            })),
        }
    }

    /// pcap_set_immediate_mode.
    pub fn set_immediate_mode(&mut self, on: bool) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_immediate_mode(on),
            #[cfg(own_capture)]
            Backend::Own(own) => set(own.as_mut(), |s| s.immediate = on),
        }
    }

    /// pcap_set_snaplen.
    pub fn set_snaplen(&mut self, snaplen: i32) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_snaplen(snaplen),
            #[cfg(own_capture)]
            Backend::Own(own) => set(own.as_mut(), |s| s.snaplen = snaplen),
        }
    }

    /// pcap_set_promisc.
    pub fn set_promisc(&mut self, on: bool) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_promisc(on),
            #[cfg(own_capture)]
            Backend::Own(own) => set(own.as_mut(), |s| s.promisc = on),
        }
    }

    /// pcap_set_rfmon.
    pub fn set_rfmon(&mut self, on: bool) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_rfmon(on),
            #[cfg(own_capture)]
            Backend::Own(own) => set(own.as_mut(), |s| s.rfmon = on),
        }
    }

    /// pcap_set_timeout, in milliseconds.
    pub fn set_timeout(&mut self, ms: i32) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_timeout(ms),
            #[cfg(own_capture)]
            Backend::Own(own) => set(own.as_mut(), |s| s.timeout = Some(ms)),
        }
    }

    /// pcap_set_buffer_size, in bytes. Sizes below 1 change nothing.
    pub fn set_buffer_size(&mut self, size: i32) -> i32 {
        match &mut self.backend {
            Backend::Pcap(h) => h.set_buffer_size(size),
            #[cfg(own_capture)]
            Backend::Own(own) => set(own.as_mut(), |s| {
                if size > 0 {
                    s.buffer_size = Some(size);
                }
            }),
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
            Backend::Own(own) => Ok(before_activation(own.as_mut(), |own| {
                own.set_tstamp_type(tstamp_type)
            })),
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
            Backend::Own(own) => before_activation(own.as_mut(), |own| own.activate()),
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
                #[cfg(target_os = "linux")]
                let flags = crate::bpf_extensions::bpf_codegen_flags(fd);
                // Only a packet socket of Linux has the extensions.
                #[cfg(not(target_os = "linux"))]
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

/// Makes the reading of the capture return [`Next::Wake`] soon, for what a
/// signal asks for between packets. It may be called from a signal handler.
/// The own capture of x86-64 and ARM64 Linux returns at once. Through libpcap the reading
/// returns at the end of the timeout of the capture.
pub fn wake() {
    crate::WAKE.store(true, std::sync::atomic::Ordering::SeqCst);
    #[cfg(own_capture)]
    pcap_linux::wake();
}

#[cfg(all(test, own_capture))]
mod tests {
    use super::*;

    #[test]
    fn libpcap_takes_the_names_of_its_other_modules() {
        for name in [
            "bluetooth0",
            "dbus-system",
            "snf0",
            "snf10g1",
            "snf 2",
            "snf-1",
        ] {
            assert!(other_source_of_libpcap(name.as_bytes()), "{name}");
        }
        // "/tmp" and ":1" are no devices of /sys/class/infiniband.
        for name in ["eth0", "snf", "snfx", "snf10x", "/tmp", ":1", ""] {
            // sscanf reads "snf10x" as board 10.
            assert_eq!(
                other_source_of_libpcap(name.as_bytes()),
                name == "snf10x",
                "{name}"
            );
        }
    }

    #[cfg(own_capture)]
    #[test]
    fn a_buffer_size_below_1_changes_nothing() {
        let mut capture = Capture::create(b"lo").expect("lo");
        for (size, kept) in [(0, None), (-1, None), (4096, Some(4096)), (0, Some(4096))] {
            assert_eq!(capture.set_buffer_size(size), 0);
            let Backend::Own(own) = &mut capture.backend else {
                panic!("lo goes through libpcap");
            };
            assert_eq!(own.settings().buffer_size, kept, "{size}");
        }
    }

    #[test]
    #[ignore = "needs root"]
    fn an_active_capture_refuses_settings_and_a_second_activation() {
        let mut capture = Capture::create(b"lo").expect("lo");
        assert_eq!(capture.set_snaplen(100), 0);
        assert!(capture.activate() >= 0, "{}", capture.geterr());
        capture.break_on_interrupt();
        // pcap.c, pcapint_check_activated.
        let text = "can't perform  operation on activated capture";
        assert_eq!(capture.activate(), -4);
        assert_eq!(capture.geterr(), text);
        assert_eq!(capture.set_snaplen(200), -4);
        assert_eq!(capture.set_promisc(true), -4);
        assert_eq!(capture.set_rfmon(true), -4);
        assert_eq!(capture.set_timeout(1), -4);
        assert_eq!(capture.set_buffer_size(1), -4);
        assert_eq!(capture.set_immediate_mode(true), -4);
        assert_eq!(capture.set_tstamp_type(0), Ok(-4));
        assert_eq!(capture.set_tstamp_precision(true), Ok(-4));
        assert_eq!(capture.snapshot(), 100);
        // The capture still stops on a request.
        break_loop();
        assert!(matches!(capture.next_packet(), Next::Break));
    }
}
