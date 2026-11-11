//! Link-layer header types, after pcap/dlt.h and pcap-common.c of libpcap.
//!
//! Some `DLT_` values differ between platforms. The values here are those of
//! Linux, where the expected output of the tests comes from.

pub const DLT_EN10MB: u32 = 1;
pub const DLT_ATM_RFC1483: u32 = 11;
pub const DLT_RAW: u32 = 12;
pub const DLT_SLIP_BSDOS: u32 = 15;
pub const DLT_PPP_BSDOS: u32 = 16;
pub const DLT_ATM_CLIP: u32 = 19;
pub const DLT_LINUX_SLL: u32 = 113;
pub const DLT_PFLOG: u32 = 117;
pub const DLT_USB_LINUX: u32 = 189;
pub const DLT_USB_LINUX_MMAPPED: u32 = 220;
pub const DLT_DBUS: u32 = 231;
pub const DLT_NFLOG: u32 = 239;
pub const DLT_USBPCAP: u32 = 249;
pub const DLT_LINUX_SLL2: u32 = 276;
pub const DLT_EBHSCR: u32 = 279;

/// The highest link-layer type that has the same value on every platform,
/// `LINKTYPE_LOW_MATCHING_MAX` in pcap-common.c.
const LINKTYPE_LOW_MATCHING_MAX: u32 = 10;
const LINKTYPE_ATM_RFC1483: u32 = 100;
const LINKTYPE_RAW: u32 = 101;
const LINKTYPE_SLIP_BSDOS: u32 = 102;
const LINKTYPE_PPP_BSDOS: u32 = 103;
const LINKTYPE_ATM_CLIP: u32 = 106;

/// The largest snapshot length that libpcap takes for sane, pcap-int.h.
pub const MAXIMUM_SNAPLEN: u32 = 262144;

/// Maps the link-layer type of a capture file to a `DLT_` value.
///
/// pcap-common.c, linktype_to_dlt. The other mappings of the original do
/// nothing on Linux, where both values are equal.
pub fn linktype_to_dlt(linktype: u32) -> u32 {
    match linktype {
        0..=LINKTYPE_LOW_MATCHING_MAX => linktype,
        LINKTYPE_ATM_RFC1483 => DLT_ATM_RFC1483,
        LINKTYPE_RAW => DLT_RAW,
        LINKTYPE_SLIP_BSDOS => DLT_SLIP_BSDOS,
        LINKTYPE_PPP_BSDOS => DLT_PPP_BSDOS,
        LINKTYPE_ATM_CLIP => DLT_ATM_CLIP,
        _ => linktype,
    }
}

/// pcap-common.c, max_snaplen_for_dlt.
pub fn max_snaplen_for_dlt(dlt: u32) -> u32 {
    match dlt {
        DLT_DBUS => 128 * 1024 * 1024,
        DLT_EBHSCR => 8 * 1024 * 1024,
        DLT_USBPCAP => 1024 * 1024,
        _ => MAXIMUM_SNAPLEN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_types_map_to_the_values_of_linux() {
        for same in [
            0, 1, 10, 104, 105, 107, 108, 109, 112, 113, 246, 258, 0xffff,
        ] {
            assert_eq!(linktype_to_dlt(same), same);
        }
        assert_eq!(linktype_to_dlt(100), DLT_ATM_RFC1483);
        assert_eq!(linktype_to_dlt(101), DLT_RAW);
        assert_eq!(linktype_to_dlt(102), DLT_SLIP_BSDOS);
        assert_eq!(linktype_to_dlt(103), DLT_PPP_BSDOS);
        assert_eq!(linktype_to_dlt(106), DLT_ATM_CLIP);
        // Values between the two matching ranges pass through unchanged.
        assert_eq!(linktype_to_dlt(12), 12);
        assert_eq!(linktype_to_dlt(50), 50);
    }

    #[test]
    fn largest_snapshot_length_depends_on_the_link_type() {
        assert_eq!(max_snaplen_for_dlt(DLT_EN10MB), 262144);
        assert_eq!(max_snaplen_for_dlt(DLT_DBUS), 134217728);
        assert_eq!(max_snaplen_for_dlt(DLT_EBHSCR), 8388608);
        assert_eq!(max_snaplen_for_dlt(DLT_USBPCAP), 1048576);
    }
}
