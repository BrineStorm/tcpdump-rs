// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.
//
// Original code by Hannes Gredler (hannes@gredler.at)

//! GMPLS names shared by the printers of IS-IS, OSPF, RSVP and LMP, after
//! gmpls.c and gmpls.h. The tables of LMP come with the printer that uses
//! them.

use crate::util_print::printf_fixed;

pub const GMPLS_PSC1: u8 = 1;
pub const GMPLS_PSC2: u8 = 2;
pub const GMPLS_PSC3: u8 = 3;
pub const GMPLS_PSC4: u8 = 4;
pub const GMPLS_L2SC: u8 = 51;
pub const GMPLS_TSC: u8 = 100;
pub const GMPLS_LSC: u8 = 150;
pub const GMPLS_FSC: u8 = 200;

/// RFC 3471. gmpls.c, gmpls_link_prot_values.
pub const GMPLS_LINK_PROT_VALUES: &[(u8, &str)] = &[
    (0x01, "Extra Traffic"),
    (0x02, "Unprotected"),
    (0x04, "Shared"),
    (0x08, "Dedicated 1:1"),
    (0x10, "Dedicated 1+1"),
    (0x20, "Enhanced"),
    (0x40, "Reserved"),
    (0x80, "Reserved"),
];

/// gmpls.c, gmpls_switch_cap_values.
pub const GMPLS_SWITCH_CAP_VALUES: &[(u8, &str)] = &[
    (GMPLS_PSC1, "Packet-Switch Capable-1"),
    (GMPLS_PSC2, "Packet-Switch Capable-2"),
    (GMPLS_PSC3, "Packet-Switch Capable-3"),
    (GMPLS_PSC4, "Packet-Switch Capable-4"),
    (GMPLS_L2SC, "Layer-2 Switch Capable"),
    (GMPLS_TSC, "Time-Division-Multiplex"),
    (GMPLS_LSC, "Lambda-Switch Capable"),
    (GMPLS_FSC, "Fiber-Switch Capable"),
];

/// gmpls.c, gmpls_switch_cap_tsc_indication_values.
pub const GMPLS_SWITCH_CAP_TSC_INDICATION_VALUES: &[(u8, &str)] =
    &[(0, "Standard SONET/SDH"), (1, "Arbitrary SONET/SDH")];

/// RFC 4328. gmpls.c, gmpls_encoding_values.
pub const GMPLS_ENCODING_VALUES: &[(u8, &str)] = &[
    (1, "Packet"),
    (2, "Ethernet V2/DIX"),
    (3, "ANSI/ETSI PDH"),
    (4, "Reserved"),
    (5, "SDH ITU-T G.707/SONET ANSI T1.105"),
    (6, "Reserved"),
    (7, "Digital Wrapper"),
    (8, "Lambda (photonic)"),
    (9, "Fiber"),
    (10, "Reserved"),
    (11, "FiberChannel"),
];

/// RFC 3471 and the G.709 extensions. gmpls.c, gmpls_payload_values.
pub const GMPLS_PAYLOAD_VALUES: &[(u16, &str)] = &[
    (0, "Unknown"),
    (1, "Reserved"),
    (2, "Reserved"),
    (3, "Reserved"),
    (4, "Reserved"),
    (5, "Asynchronous mapping of E4"),
    (6, "Asynchronous mapping of DS3/T3"),
    (7, "Asynchronous mapping of E3"),
    (8, "Bit synchronous mapping of E3"),
    (9, "Byte synchronous mapping of E3"),
    (10, "Asynchronous mapping of DS2/T2"),
    (11, "Bit synchronous mapping of DS2/T2"),
    (12, "Reserved"),
    (13, "Asynchronous mapping of E1"),
    (14, "Byte synchronous mapping of E1"),
    (15, "Byte synchronous mapping of 31 * DS0"),
    (16, "Asynchronous mapping of DS1/T1"),
    (17, "Bit synchronous mapping of DS1/T1"),
    (18, "Byte synchronous mapping of DS1/T1"),
    (19, "VC-11 in VC-12"),
    (20, "Reserved"),
    (21, "Reserved"),
    (22, "DS1 SF Asynchronous"),
    (23, "DS1 ESF Asynchronous"),
    (24, "DS3 M23 Asynchronous"),
    (25, "DS3 C-Bit Parity Asynchronous"),
    (26, "VT/LOVC"),
    (27, "STS SPE/HOVC"),
    (28, "POS - No Scrambling, 16 bit CRC"),
    (29, "POS - No Scrambling, 32 bit CRC"),
    (30, "POS - Scrambling, 16 bit CRC"),
    (31, "POS - Scrambling, 32 bit CRC"),
    (32, "ATM mapping"),
    (33, "Ethernet PHY"),
    (34, "SONET/SDH"),
    (35, "Reserved (SONET deprecated)"),
    (36, "Digital Wrapper"),
    (37, "Lambda"),
    (38, "ANSI/ETSI PDH"),
    (39, "Reserved"),
    (40, "Link Access Protocol SDH (X.85 and X.86)"),
    (41, "FDDI"),
    (42, "DQDB (ETSI ETS 300 216)"),
    (43, "FiberChannel-3 (Services)"),
    (44, "HDLC"),
    (45, "Ethernet V2/DIX (only)"),
    (46, "Ethernet 802.3 (only)"),
    (47, "G.709 ODUj"),
    (48, "G.709 OTUk(v)"),
    (49, "CBR/CBRa"),
    (50, "CBRb"),
    (51, "BSOT"),
    (52, "BSNT"),
    (53, "IP/PPP (GFP)"),
    (54, "Ethernet MAC (framed GFP)"),
    (55, "Ethernet PHY (transparent GFP)"),
    (56, "ESCON"),
    (57, "FICON"),
    (58, "Fiber Channel"),
];

/// The bandwidth constraint models of DiffServ-aware traffic
/// engineering, private to gmpls.c.
const DIFFSERV_BC_MODEL_RDM: u8 = 0;
const DIFFSERV_BC_MODEL_MAM: u8 = 1;
const DIFFSERV_BC_MODEL_EXTD_MAM: u8 = 254;

/// gmpls.c, diffserv_te_bc_values.
pub const DIFFSERV_TE_BC_VALUES: &[(u8, &str)] = &[
    (DIFFSERV_BC_MODEL_RDM, "Russian dolls"),
    (DIFFSERV_BC_MODEL_MAM, "Maximum allocation"),
    (
        DIFFSERV_BC_MODEL_EXTD_MAM,
        "Maximum allocation with E-LSP support",
    ),
];

/// A bandwidth in bytes per second, an IEEE single precision field, as
/// megabits per second. `bw.f*8/1000000` in print-lmp.c and print-ospf.c
/// computes in single precision, and the result depends on it.
pub fn mbps(bits: u32) -> String {
    printf_fixed(f64::from(f32::from_bits(bits) * 8.0 / 1_000_000.0), 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let header = read("gmpls.h");
        let defines = c_defines(&header);
        let constants = rust_constants(include_str!("gmpls.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let source = read("gmpls.c");
        let mut all = c_defines(&source);
        all.extend(defines);
        assert_eq!(all.get("DIFFSERV_BC_MODEL_RDM"), Some(&0));
        assert_eq!(all.get("DIFFSERV_BC_MODEL_MAM"), Some(&1));
        assert_eq!(all.get("DIFFSERV_BC_MODEL_EXTD_MAM"), Some(&254));
        let tables = [
            (values(GMPLS_LINK_PROT_VALUES), "gmpls_link_prot_values"),
            (values(GMPLS_SWITCH_CAP_VALUES), "gmpls_switch_cap_values"),
            (
                values(GMPLS_SWITCH_CAP_TSC_INDICATION_VALUES),
                "gmpls_switch_cap_tsc_indication_values",
            ),
            (values(GMPLS_ENCODING_VALUES), "gmpls_encoding_values"),
            (values(GMPLS_PAYLOAD_VALUES), "gmpls_payload_values"),
            (values(DIFFSERV_TE_BC_VALUES), "diffserv_te_bc_values"),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &all), "{name}");
        }
    }
}
