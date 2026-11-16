// Copyright (c) 2000 Lennert Buytenhek
//
// This software may be distributed either under the terms of the
// BSD-style license that accompanies tcpdump or the GNU General
// Public License
//
// Contributed by Lennert Buytenhek <buytenh@gnu.org>

//! IEEE 802.1d Spanning Tree Protocol (STP) printer, with the rapid,
//! multiple and shortest path bridging variants. print-stp.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{get_be_u16, get_be_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, Truncated, nd_print};
use crate::util_print::{bittok2str, nd_print_invalid, nd_printjnp, printf_fixed, tok2str};

/// The times of a BPDU count 1/256 of a second.
const STP_TIME_BASE: u16 = 256;
const STP_BPDU_MSTP_MIN_LEN: u32 = 102;
/// The size of `struct stp_bpdu_`, up to and with the version 1 length.
const STP_BPDU_LEN: u32 = 36;

// The offsets of `struct stp_bpdu_`.
const PROTOCOL_VERSION: usize = 2;
const BPDU_TYPE: usize = 3;
const FLAGS: usize = 4;
const ROOT_ID: usize = 5;
const ROOT_PATH_COST: usize = 13;
const BRIDGE_ID: usize = 17;
const PORT_ID: usize = 25;
const MESSAGE_AGE: usize = 27;
const MAX_AGE: usize = 29;
const HELLO_TIME: usize = 31;
const FORWARD_DELAY: usize = 33;
const V1_LENGTH: usize = 35;

const STP_PROTO_REGULAR: u8 = 0x00;
const STP_PROTO_RAPID: u8 = 0x02;
const STP_PROTO_MSTP: u8 = 0x03;
const STP_PROTO_SPB: u8 = 0x04;

const STP_PROTO_VALUES: &[(u8, &str)] = &[
    (STP_PROTO_REGULAR, "802.1d"),
    (STP_PROTO_RAPID, "802.1w"),
    (STP_PROTO_MSTP, "802.1s"),
    (STP_PROTO_SPB, "802.1aq"),
];

const STP_BPDU_TYPE_CONFIG: u8 = 0x00;
const STP_BPDU_TYPE_RSTP: u8 = 0x02;
const STP_BPDU_TYPE_TOPO_CHANGE: u8 = 0x80;

const STP_BPDU_FLAG_VALUES: &[(u8, &str)] = &[
    (0x01, "Topology change"),
    (0x02, "Proposal"),
    (0x10, "Learn"),
    (0x20, "Forward"),
    (0x40, "Agreement"),
    (0x80, "Topology change ACK"),
];

const STP_BPDU_TYPE_VALUES: &[(u8, &str)] = &[
    (STP_BPDU_TYPE_CONFIG, "Config"),
    (STP_BPDU_TYPE_RSTP, "Rapid STP"),
    (STP_BPDU_TYPE_TOPO_CHANGE, "Topology Change"),
];

const RSTP_OBJ_PORT_ROLE_VALUES: &[(u8, &str)] = &[
    (0x00, "Unknown"),
    (0x01, "Alternate"),
    (0x02, "Root"),
    (0x03, "Designated"),
];

const MST_BPDU_MSTI_LENGTH: u16 = 16;
const MST_BPDU_CONFIG_INFO_LENGTH: u16 = 64;
const MST_BPDU_VER3_LEN_OFFSET: usize = 36;
const MST_BPDU_CONFIG_NAME_OFFSET: usize = 39;
const MST_BPDU_CONFIG_DIGEST_OFFSET: usize = 73;
const MST_BPDU_CIST_INT_PATH_COST_OFFSET: usize = 89;
const MST_BPDU_CIST_BRIDGE_ID_OFFSET: usize = 93;
const MST_BPDU_CIST_REMAIN_HOPS_OFFSET: usize = 101;
const MST_BPDU_MSTI_OFFSET: usize = 102;
const MST_BPDU_MSTI_ROOT_PRIO_OFFSET: usize = 1;
const MST_BPDU_MSTI_ROOT_PATH_COST_OFFSET: usize = 9;
const MST_BPDU_MSTI_BRIDGE_PRIO_OFFSET: usize = 13;
const MST_BPDU_MSTI_PORT_PRIO_OFFSET: usize = 14;
const MST_BPDU_MSTI_REMAIN_HOPS_OFFSET: usize = 15;

const SPB_BPDU_MIN_LEN: u32 = 87;
const SPB_BPDU_CONFIG_NAME_OFFSET: usize = 3;
const SPB_BPDU_CONFIG_REV_OFFSET: usize = SPB_BPDU_CONFIG_NAME_OFFSET + 32;
const SPB_BPDU_CONFIG_DIGEST_OFFSET: usize = SPB_BPDU_CONFIG_REV_OFFSET + 2;
const SPB_BPDU_AGREEMENT_OFFSET: usize = SPB_BPDU_CONFIG_DIGEST_OFFSET + 16;
const SPB_BPDU_AGREEMENT_UNUSED_OFFSET: usize = SPB_BPDU_AGREEMENT_OFFSET + 1;
const SPB_BPDU_AGREEMENT_FORMAT_OFFSET: usize = SPB_BPDU_AGREEMENT_UNUSED_OFFSET + 1;
const SPB_BPDU_AGREEMENT_CON_OFFSET: usize = SPB_BPDU_AGREEMENT_FORMAT_OFFSET + 1;
const SPB_BPDU_AGREEMENT_EDGE_OFFSET: usize = SPB_BPDU_AGREEMENT_CON_OFFSET + 1;
const SPB_BPDU_AGREEMENT_RES1_OFFSET: usize = SPB_BPDU_AGREEMENT_EDGE_OFFSET + 2;
const SPB_BPDU_AGREEMENT_RES2_OFFSET: usize = SPB_BPDU_AGREEMENT_RES1_OFFSET + 4;
const SPB_BPDU_AGREEMENT_DIGEST_OFFSET: usize = SPB_BPDU_AGREEMENT_RES2_OFFSET + 4;

/// The port role in the flags of a rapid or multiple STP BPDU.
fn port_role(flags: u8) -> &'static str {
    tok2str(RSTP_OBJ_PORT_ROLE_VALUES, (flags & 0x0c) >> 2).unwrap_or("Unknown")
}

fn flags(flags: u8) -> String {
    bittok2str(STP_BPDU_FLAG_VALUES, u32::from(flags)).unwrap_or_else(|| "none".to_string())
}

/// A bridge ID as priority and MAC address. print-stp.c,
/// stp_print_bridge_id.
fn bridge_id(p: &[u8], at: usize) -> Result<String, Truncated> {
    let mut id = String::with_capacity(22);
    for i in 0..8 {
        let separator = match i {
            2 => ".",
            3.. => ":",
            _ => "",
        };
        id.push_str(separator);
        id.push_str(&format!("{:02x}", get_u8(p, at + i)?));
    }
    Ok(id)
}

/// A time of the BPDU in seconds.
fn time(p: &[u8], at: usize) -> Result<String, Truncated> {
    let value = get_be_u16(p, at)?;
    Ok(printf_fixed(f64::from(value) / f64::from(STP_TIME_BASE), 2))
}

/// The four times every BPDU after the configuration has.
fn times_print(ndo: &mut Netdissect, p: &[u8]) -> PrintResult {
    nd_print!(
        ndo,
        "\n\tmessage-age {}s, max-age {}s, hello-time {}s, forwarding-delay {}s",
        time(p, MESSAGE_AGE)?,
        time(p, MAX_AGE)?,
        time(p, HELLO_TIME)?,
        time(p, FORWARD_DELAY)?
    )
}

/// A digest of `words` 32-bit words.
fn digest(p: &[u8], at: usize, words: usize) -> Result<String, Truncated> {
    let mut text = String::with_capacity(8 * words);
    for i in 0..words {
        text.push_str(&format!("{:08x}", get_be_u32(p, at + 4 * i)?));
    }
    Ok(text)
}

/// print-stp.c, stp_print_config_bpdu.
fn config_bpdu_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    let bpdu_flags = get_u8(p, FLAGS)?;
    nd_print!(ndo, ", Flags [{}]", flags(bpdu_flags))?;
    nd_print!(
        ndo,
        ", bridge-id {}.{:04x}, length {length}",
        bridge_id(p, BRIDGE_ID)?,
        get_be_u16(p, PORT_ID)?
    )?;
    // Without -v the bridge ID is all.
    if ndo.vflag == 0 {
        return Ok(());
    }
    times_print(ndo, p)?;
    nd_print!(
        ndo,
        "\n\troot-id {}, root-pathcost {}",
        bridge_id(p, ROOT_ID)?,
        get_be_u32(p, ROOT_PATH_COST)?
    )?;
    // Only 802.1w has a port role here.
    if get_u8(p, PROTOCOL_VERSION)? == STP_PROTO_RAPID {
        nd_print!(ndo, ", port-role {}", port_role(bpdu_flags))?;
    }
    Ok(())
}

/// print-stp.c, stp_print_mstp_bpdu.
fn mstp_bpdu_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    let bpdu_flags = get_u8(p, FLAGS)?;
    nd_print!(ndo, ", CIST Flags [{}], length {length}", flags(bpdu_flags))?;
    // Without -v the flags are all.
    if ndo.vflag == 0 {
        return Ok(());
    }
    nd_print!(ndo, "\n\tport-role {}, ", port_role(bpdu_flags))?;
    nd_print!(
        ndo,
        "CIST root-id {}, CIST ext-pathcost {}",
        bridge_id(p, ROOT_ID)?,
        get_be_u32(p, ROOT_PATH_COST)?
    )?;
    nd_print!(
        ndo,
        "\n\tCIST regional-root-id {}, ",
        bridge_id(p, BRIDGE_ID)?
    )?;
    nd_print!(ndo, "CIST port-id {:04x},", get_be_u16(p, PORT_ID)?)?;
    times_print(ndo, p)?;
    nd_print!(
        ndo,
        "\n\tv3len {}, ",
        get_be_u16(p, MST_BPDU_VER3_LEN_OFFSET)?
    )?;
    nd_print!(ndo, "MCID Name ")?;
    nd_printjnp(ndo, p, MST_BPDU_CONFIG_NAME_OFFSET, 32)?;
    nd_print!(
        ndo,
        ", rev {},\n\t\tdigest {}, ",
        get_be_u16(p, MST_BPDU_CONFIG_NAME_OFFSET + 32)?,
        digest(p, MST_BPDU_CONFIG_DIGEST_OFFSET, 4)?
    )?;
    nd_print!(
        ndo,
        "CIST int-root-pathcost {},",
        get_be_u32(p, MST_BPDU_CIST_INT_PATH_COST_OFFSET)?
    )?;
    nd_print!(
        ndo,
        "\n\tCIST bridge-id {}, ",
        bridge_id(p, MST_BPDU_CIST_BRIDGE_ID_OFFSET)?
    )?;
    nd_print!(
        ndo,
        "CIST remaining-hops {}",
        get_u8(p, MST_BPDU_CIST_REMAIN_HOPS_OFFSET)?
    )?;

    // Every MSTI configuration message.
    let v3len = get_be_u16(p, MST_BPDU_VER3_LEN_OFFSET)?;
    if v3len > MST_BPDU_CONFIG_INFO_LENGTH {
        let mut len = v3len - MST_BPDU_CONFIG_INFO_LENGTH;
        let mut offset = MST_BPDU_MSTI_OFFSET;
        while len >= MST_BPDU_MSTI_LENGTH {
            let msti = get_be_u16(p, offset + MST_BPDU_MSTI_ROOT_PRIO_OFFSET)? & 0x0fff;
            let msti_flags = get_u8(p, offset)?;
            nd_print!(
                ndo,
                "\n\tMSTI {msti}, Flags [{}], port-role {}",
                flags(msti_flags),
                port_role(msti_flags)
            )?;
            nd_print!(
                ndo,
                "\n\t\tMSTI regional-root-id {}, pathcost {}",
                bridge_id(p, offset + MST_BPDU_MSTI_ROOT_PRIO_OFFSET)?,
                get_be_u32(p, offset + MST_BPDU_MSTI_ROOT_PATH_COST_OFFSET)?
            )?;
            nd_print!(
                ndo,
                "\n\t\tMSTI bridge-prio {}, port-prio {}, hops {}",
                get_u8(p, offset + MST_BPDU_MSTI_BRIDGE_PRIO_OFFSET)? >> 4,
                get_u8(p, offset + MST_BPDU_MSTI_PORT_PRIO_OFFSET)? >> 4,
                get_u8(p, offset + MST_BPDU_MSTI_REMAIN_HOPS_OFFSET)?
            )?;
            len -= MST_BPDU_MSTI_LENGTH;
            offset += usize::from(MST_BPDU_MSTI_LENGTH);
        }
    }
    Ok(())
}

/// The SPB part at `offset`, past the MSTP part. print-stp.c,
/// stp_print_spb_bpdu.
fn spb_bpdu_print(ndo: &mut Netdissect, p: &[u8], offset: usize) -> PrintResult {
    // Without -v nothing.
    if ndo.vflag == 0 {
        return Ok(());
    }
    nd_print!(ndo, "\n\tv4len {}, ", get_be_u16(p, offset)?)?;
    nd_print!(ndo, "AUXMCID Name ")?;
    nd_printjnp(ndo, p, offset + SPB_BPDU_CONFIG_NAME_OFFSET, 32)?;
    nd_print!(
        ndo,
        ", Rev {},\n\t\tdigest {}",
        get_be_u16(p, offset + SPB_BPDU_CONFIG_REV_OFFSET)?,
        digest(p, offset + SPB_BPDU_CONFIG_DIGEST_OFFSET, 4)?
    )?;
    let agreement = get_u8(p, offset + SPB_BPDU_AGREEMENT_OFFSET)?;
    let format = get_u8(p, offset + SPB_BPDU_AGREEMENT_FORMAT_OFFSET)?;
    let convention = get_u8(p, offset + SPB_BPDU_AGREEMENT_CON_OFFSET)?;
    // The original prints the whole byte as the capability, after the
    // four bits of the ID.
    nd_print!(
        ndo,
        "\n\tAgreement num {}, Discarded Agreement num {}, Agreement valid-flag {},\
         \n\tRestricted role-flag: {}, Format id {} cap {}, Convention id {} cap {},\
         \n\tEdge count {}, Agreement digest {}",
        agreement >> 6,
        (agreement >> 4) & 0x3,
        (agreement >> 3) & 0x1,
        (agreement >> 2) & 0x1,
        format >> 4,
        format,
        convention >> 4,
        convention,
        get_be_u16(p, offset + SPB_BPDU_AGREEMENT_EDGE_OFFSET)?,
        digest(p, offset + SPB_BPDU_AGREEMENT_DIGEST_OFFSET, 5)?
    )
}

/// Prints the BPDU in `p` of `length` bytes. print-stp.c, stp_print.
pub fn stp_print(ndo: &mut Netdissect, p: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "stp";
    if length < 4 {
        return nd_print_invalid(ndo);
    }
    if get_be_u16(p, 0)? != 0 {
        return nd_print!(ndo, "unknown STP version, length {length}");
    }
    let protocol_version = get_u8(p, PROTOCOL_VERSION)?;
    match tok2str(STP_PROTO_VALUES, protocol_version) {
        Some(name) => nd_print!(ndo, "STP {name}")?,
        None => {
            return nd_print!(ndo, "STP Unknown STP protocol (0x{protocol_version:02x})");
        }
    }
    let bpdu_type = get_u8(p, BPDU_TYPE)?;
    match tok2str(STP_BPDU_TYPE_VALUES, bpdu_type) {
        Some(name) => nd_print!(ndo, ", {name}")?,
        None => nd_print!(ndo, ", Unknown BPDU Type (0x{bpdu_type:02x})")?,
    }
    match bpdu_type {
        STP_BPDU_TYPE_CONFIG => {
            if length < STP_BPDU_LEN - 1 {
                return nd_print_invalid(ndo);
            }
            config_bpdu_print(ndo, p, length)
        }
        STP_BPDU_TYPE_RSTP if protocol_version == STP_PROTO_RAPID => {
            if length < STP_BPDU_LEN {
                return nd_print_invalid(ndo);
            }
            config_bpdu_print(ndo, p, length)
        }
        STP_BPDU_TYPE_RSTP if matches!(protocol_version, STP_PROTO_MSTP | STP_PROTO_SPB) => {
            if length < STP_BPDU_MSTP_MIN_LEN || get_u8(p, V1_LENGTH)? != 0 {
                return nd_print_invalid(ndo);
            }
            // The version 3 length counts the bytes after its own two.
            let mstp_len = u32::from(get_be_u16(p, MST_BPDU_VER3_LEN_OFFSET)?) + 2;
            if length < STP_BPDU_LEN + mstp_len {
                return nd_print_invalid(ndo);
            }
            mstp_bpdu_print(ndo, p, length)?;
            if protocol_version == STP_PROTO_SPB {
                let v4len_at = MST_BPDU_VER3_LEN_OFFSET + mstp_len as usize;
                let spb_len = u32::from(get_be_u16(p, v4len_at)?) + 2;
                if length < STP_BPDU_LEN + mstp_len + spb_len || spb_len < SPB_BPDU_MIN_LEN {
                    return nd_print_invalid(ndo);
                }
                // The SPB part starts at the version 4 length.
                spb_bpdu_print(ndo, p, v4len_at)?;
            }
            Ok(())
        }
        // A topology change has no more data. Other types print nothing.
        _ => Ok(()),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{c_defines, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-stp.c");
        let mut defines = c_defines(&source);
        // The SPB offsets of the original are sums of the previous one and
        // a number.
        for line in source.lines() {
            let mut words = line.split_whitespace();
            if let (Some("#define"), Some(name), Some(base), Some("+"), Some(add)) = (
                words.next(),
                words.next(),
                words.next(),
                words.next(),
                words.next(),
            ) {
                let value = defines[base] + add.parse::<u64>().expect(add);
                defines.insert(name, value);
            }
        }
        let numbers: [(&str, usize); 32] = [
            ("STP_TIME_BASE", STP_TIME_BASE.into()),
            ("STP_BPDU_MSTP_MIN_LEN", STP_BPDU_MSTP_MIN_LEN as usize),
            ("STP_PROTO_REGULAR", STP_PROTO_REGULAR.into()),
            ("STP_PROTO_RAPID", STP_PROTO_RAPID.into()),
            ("STP_PROTO_MSTP", STP_PROTO_MSTP.into()),
            ("STP_PROTO_SPB", STP_PROTO_SPB.into()),
            ("STP_BPDU_TYPE_CONFIG", STP_BPDU_TYPE_CONFIG.into()),
            ("STP_BPDU_TYPE_RSTP", STP_BPDU_TYPE_RSTP.into()),
            (
                "STP_BPDU_TYPE_TOPO_CHANGE",
                STP_BPDU_TYPE_TOPO_CHANGE.into(),
            ),
            ("MST_BPDU_MSTI_LENGTH", MST_BPDU_MSTI_LENGTH.into()),
            (
                "MST_BPDU_CONFIG_INFO_LENGTH",
                MST_BPDU_CONFIG_INFO_LENGTH.into(),
            ),
            ("MST_BPDU_VER3_LEN_OFFSET", MST_BPDU_VER3_LEN_OFFSET),
            ("MST_BPDU_CONFIG_NAME_OFFSET", MST_BPDU_CONFIG_NAME_OFFSET),
            (
                "MST_BPDU_CONFIG_DIGEST_OFFSET",
                MST_BPDU_CONFIG_DIGEST_OFFSET,
            ),
            (
                "MST_BPDU_CIST_INT_PATH_COST_OFFSET",
                MST_BPDU_CIST_INT_PATH_COST_OFFSET,
            ),
            (
                "MST_BPDU_CIST_BRIDGE_ID_OFFSET",
                MST_BPDU_CIST_BRIDGE_ID_OFFSET,
            ),
            (
                "MST_BPDU_CIST_REMAIN_HOPS_OFFSET",
                MST_BPDU_CIST_REMAIN_HOPS_OFFSET,
            ),
            ("MST_BPDU_MSTI_OFFSET", MST_BPDU_MSTI_OFFSET),
            (
                "MST_BPDU_MSTI_ROOT_PRIO_OFFSET",
                MST_BPDU_MSTI_ROOT_PRIO_OFFSET,
            ),
            (
                "MST_BPDU_MSTI_ROOT_PATH_COST_OFFSET",
                MST_BPDU_MSTI_ROOT_PATH_COST_OFFSET,
            ),
            (
                "MST_BPDU_MSTI_BRIDGE_PRIO_OFFSET",
                MST_BPDU_MSTI_BRIDGE_PRIO_OFFSET,
            ),
            (
                "MST_BPDU_MSTI_PORT_PRIO_OFFSET",
                MST_BPDU_MSTI_PORT_PRIO_OFFSET,
            ),
            (
                "MST_BPDU_MSTI_REMAIN_HOPS_OFFSET",
                MST_BPDU_MSTI_REMAIN_HOPS_OFFSET,
            ),
            ("SPB_BPDU_MIN_LEN", SPB_BPDU_MIN_LEN as usize),
            ("SPB_BPDU_CONFIG_NAME_OFFSET", SPB_BPDU_CONFIG_NAME_OFFSET),
            ("SPB_BPDU_CONFIG_REV_OFFSET", SPB_BPDU_CONFIG_REV_OFFSET),
            (
                "SPB_BPDU_CONFIG_DIGEST_OFFSET",
                SPB_BPDU_CONFIG_DIGEST_OFFSET,
            ),
            ("SPB_BPDU_AGREEMENT_OFFSET", SPB_BPDU_AGREEMENT_OFFSET),
            (
                "SPB_BPDU_AGREEMENT_FORMAT_OFFSET",
                SPB_BPDU_AGREEMENT_FORMAT_OFFSET,
            ),
            (
                "SPB_BPDU_AGREEMENT_CON_OFFSET",
                SPB_BPDU_AGREEMENT_CON_OFFSET,
            ),
            (
                "SPB_BPDU_AGREEMENT_EDGE_OFFSET",
                SPB_BPDU_AGREEMENT_EDGE_OFFSET,
            ),
            (
                "SPB_BPDU_AGREEMENT_DIGEST_OFFSET",
                SPB_BPDU_AGREEMENT_DIGEST_OFFSET,
            ),
        ];
        for (name, value) in numbers {
            assert_eq!(defines[name], value as u64, "{name}");
        }
        // The fields of struct stp_bpdu_ in their order and sizes.
        let sizes = [2, 1, 1, 1, 8, 4, 8, 2, 2, 2, 2, 2, 1];
        let offsets: Vec<usize> = sizes
            .iter()
            .scan(0, |at, size| {
                let start = *at;
                *at += size;
                Some(start)
            })
            .collect();
        assert_eq!(
            offsets[1..],
            [
                PROTOCOL_VERSION,
                BPDU_TYPE,
                FLAGS,
                ROOT_ID,
                ROOT_PATH_COST,
                BRIDGE_ID,
                PORT_ID,
                MESSAGE_AGE,
                MAX_AGE,
                HELLO_TIME,
                FORWARD_DELAY,
                V1_LENGTH
            ]
        );
        assert_eq!(sizes.iter().sum::<usize>(), STP_BPDU_LEN as usize);
        for (table, ours) in [
            ("stp_proto_values", STP_PROTO_VALUES),
            ("stp_bpdu_flag_values", STP_BPDU_FLAG_VALUES),
            ("stp_bpdu_type_values", STP_BPDU_TYPE_VALUES),
            ("rstp_obj_port_role_values", RSTP_OBJ_PORT_ROLE_VALUES),
        ] {
            assert_eq!(
                c_table_values(&source, table, &defines),
                values(ours),
                "{table}"
            );
        }
    }

    /// The output of stp_print for `data` of `len` bytes, with the marker
    /// of the original for a stopped packet.
    fn print_len(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            if let Err(Stop::Truncated) = stp_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_len(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A BPDU of `version` and `bpdu_type` with the flags 0x81 and the
    /// times 0.125, 0.375, 2 and 15 seconds.
    fn bpdu(version: u8, bpdu_type: u8) -> Vec<u8> {
        [
            &[0, 0, version, bpdu_type, 0x81][..],
            &[0x80, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55],
            &[0, 0, 0, 4],
            &[0x80, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            &[0x80, 0x02],
            &[0, 0x20, 0, 0x60, 2, 0, 15, 0],
            &[0],
        ]
        .concat()
    }

    #[test]
    fn short_and_unknown_bpdus() {
        assert_eq!(print(&[0, 0, 0], 1), " (invalid)");
        assert_eq!(print_len(&[0], 4, 1), " [|stp]");
        assert_eq!(print(&[0, 1, 0, 0], 1), "unknown STP version, length 4");
        assert_eq!(print(&[0, 0, 9, 0], 1), "STP Unknown STP protocol (0x09)");
        assert_eq!(
            print(&[0, 0, 0, 7], 1),
            "STP 802.1d, Unknown BPDU Type (0x07)"
        );
        assert_eq!(print(&[0, 0, 2, 0x80], 1), "STP 802.1w, Topology Change");
        // A rapid BPDU of 802.1d has nothing more.
        assert_eq!(print(&bpdu(0, 2), 1), "STP 802.1d, Rapid STP");
        assert_eq!(print_len(&[0, 0, 2], 4, 1), "STP 802.1w [|stp]");
    }

    #[test]
    fn config_bpdus() {
        let config = bpdu(0, 0);
        let flags = "STP 802.1d, Config, Flags [Topology change, Topology change ACK]";
        let bridge = ", bridge-id 8001.aa:bb:cc:dd:ee:ff.8002, length 36";
        assert_eq!(print(&config, 0), format!("{flags}{bridge}"));
        // glibc rounds the halves 0.125 and 0.375 to even.
        assert_eq!(
            print(&config, 1),
            format!(
                "{flags}{bridge}\n\tmessage-age 0.12s, max-age 0.38s, hello-time 2.00s, \
                 forwarding-delay 15.00s\n\troot-id 8000.00:11:22:33:44:55, root-pathcost 4"
            )
        );
        // A configuration BPDU may leave out the version 1 length.
        assert_eq!(
            print(&config[..35], 0),
            format!("{flags}, bridge-id 8001.aa:bb:cc:dd:ee:ff.8002, length 35")
        );
        assert_eq!(print(&config[..34], 0), "STP 802.1d, Config (invalid)");
        assert_eq!(print_len(&config[..20], 36, 0), format!("{flags} [|stp]"));
        assert_eq!(
            print_len(&config[..30], 36, 1),
            format!("{flags}{bridge} [|stp]")
        );
        let mut none = config.clone();
        none[4] = 0x0c;
        assert!(print(&none, 0).starts_with("STP 802.1d, Config, Flags [none],"));
    }

    #[test]
    fn rapid_bpdus() {
        let mut rapid = bpdu(2, 2);
        assert_eq!(print(&rapid[..35], 1), "STP 802.1w, Rapid STP (invalid)");
        for (flags, role) in [
            (0x00, "Unknown"),
            (0x04, "Alternate"),
            (0x08, "Root"),
            (0x0c, "Designated"),
        ] {
            rapid[4] = flags | 0x20;
            let out = print(&rapid, 1);
            assert!(
                out.starts_with("STP 802.1w, Rapid STP, Flags [Forward], bridge-id"),
                "{out}"
            );
            assert!(
                out.ends_with(&format!("root-pathcost 4, port-role {role}")),
                "{out}"
            );
        }
        // Without -v the port role is left out.
        assert!(print(&rapid, 0).ends_with("length 36"));
    }

    /// A configuration name of 32 bytes that ends at a NUL byte.
    fn name(text: &[u8]) -> [u8; 32] {
        let mut name = [b'z'; 32];
        name[..text.len()].copy_from_slice(text);
        name[text.len()] = 0;
        name
    }

    /// An MSTP BPDU of `version` with `mstis` MSTI messages, and the SPB
    /// part for 802.1aq.
    fn mstp(version: u8, mstis: u16) -> Vec<u8> {
        let mut data = bpdu(version, 2);
        data[4] = 0x58;
        data.extend_from_slice(&(64 + 16 * mstis).to_be_bytes());
        data.push(0);
        data.extend_from_slice(&name(b"region"));
        data.extend_from_slice(&[0, 7]);
        data.extend(0x11..=0x20);
        data.extend_from_slice(&[0, 0, 1, 0]);
        data.extend_from_slice(&[0x70, 0, 1, 2, 3, 4, 5, 6]);
        data.push(20);
        for i in 0..mstis {
            let id = (0x8000 | (i + 1)).to_be_bytes();
            data.extend_from_slice(&[0x46, id[0], id[1], 1, 2, 3, 4, 5, 6]);
            data.extend_from_slice(&[0, 0, 0x10, 0, 0x90, 0xa0, 19]);
        }
        if version == STP_PROTO_SPB {
            data.extend_from_slice(&[0, 85, 0]);
            data.extend_from_slice(&name(b"aux"));
            data.extend_from_slice(&[0, 9]);
            data.extend_from_slice(&[0xab; 16]);
            data.extend_from_slice(&[0b1101_1100, 0, 0x21, 0x43, 0, 5]);
            data.extend_from_slice(&[0; 8]);
            data.extend(1..=20);
        }
        data
    }

    const MSTP_CIST: &str = "\n\tport-role Root, CIST root-id 8000.00:11:22:33:44:55, \
         CIST ext-pathcost 4\
         \n\tCIST regional-root-id 8001.aa:bb:cc:dd:ee:ff, CIST port-id 8002,\
         \n\tmessage-age 0.12s, max-age 0.38s, hello-time 2.00s, forwarding-delay 15.00s";

    const MSTP_CONFIG: &str = " MCID Name region, rev 7,\
         \n\t\tdigest 1112131415161718191a1b1c1d1e1f20, CIST int-root-pathcost 256,\
         \n\tCIST bridge-id 7000.01:02:03:04:05:06, CIST remaining-hops 20";

    fn msti(id: u16) -> String {
        format!(
            "\n\tMSTI {id}, Flags [Proposal, Agreement], port-role Alternate\
             \n\t\tMSTI regional-root-id 80{id:02x}.01:02:03:04:05:06, pathcost 4096\
             \n\t\tMSTI bridge-prio 9, port-prio 10, hops 19"
        )
    }

    #[test]
    fn mstp_bpdus() {
        let data = mstp(3, 2);
        let head = "STP 802.1s, Rapid STP, CIST Flags [Learn, Agreement], length 134";
        assert_eq!(print(&data, 0), head);
        assert_eq!(
            print(&data, 1),
            format!(
                "{head}{MSTP_CIST}\n\tv3len 96,{MSTP_CONFIG}{}{}",
                msti(1),
                msti(2)
            )
        );
        // Without MSTI messages, and with a version 3 length short of the
        // configuration.
        let plain = mstp(3, 0);
        assert!(print(&plain, 1).ends_with("CIST remaining-hops 20"));
        let mut short = plain.clone();
        short[37] = 10;
        assert!(print(&short, 1).ends_with(
            "v3len 10, MCID Name region, rev 7,\
             \n\t\tdigest 1112131415161718191a1b1c1d1e1f20, CIST int-root-pathcost 256,\
             \n\tCIST bridge-id 7000.01:02:03:04:05:06, CIST remaining-hops 20"
        ));
        // A version 3 length that leaves part of an MSTI message.
        let mut part = data.clone();
        part[37] = 64 + 16 + 15;
        assert!(print(&part, 1).ends_with(&msti(1)));

        let invalid = "STP 802.1s, Rapid STP (invalid)";
        assert_eq!(print(&plain[..101], 1), invalid);
        let mut v1 = plain.clone();
        v1[35] = 1;
        assert_eq!(print(&v1, 1), invalid);
        assert_eq!(print(&data[..133], 1), invalid);
        assert_eq!(
            print_len(&data[..60], 134, 1),
            format!("{head}{MSTP_CIST}\n\tv3len 96, MCID Name region [|stp]")
        );
        assert_eq!(
            print_len(&data[..120], 134, 1),
            format!(
                "{head}{MSTP_CIST}\n\tv3len 96,{MSTP_CONFIG}{} [|stp]",
                msti(1)
            )
        );
    }

    #[test]
    fn spb_bpdus() {
        let data = mstp(4, 1);
        let head = "STP 802.1aq, Rapid STP, CIST Flags [Learn, Agreement], length 205";
        assert_eq!(print(&data, 0), head);
        assert_eq!(
            print(&data, 1),
            format!(
                "{head}{MSTP_CIST}\n\tv3len 80,{MSTP_CONFIG}{}\
                 \n\tv4len 85, AUXMCID Name aux, Rev 9,\
                 \n\t\tdigest abababababababababababababababab\
                 \n\tAgreement num 3, Discarded Agreement num 1, Agreement valid-flag 1,\
                 \n\tRestricted role-flag: 1, Format id 2 cap 33, Convention id 4 cap 67,\
                 \n\tEdge count 5, Agreement digest 0102030405060708090a0b0c0d0e0f1011121314",
                msti(1)
            )
        );
        // The MSTP part is printed before the SPB part is checked.
        let mstp_part = format!("{head}{MSTP_CIST}\n\tv3len 80,{MSTP_CONFIG}{}", msti(1));
        let mut short = data.clone();
        short[119] = 84;
        assert_eq!(print(&short, 1), format!("{mstp_part} (invalid)"));
        assert_eq!(
            print(&data[..204], 1),
            format!("{mstp_part} (invalid)").replace("length 205", "length 204")
        );
        assert_eq!(
            print_len(&data[..119], 205, 1),
            format!("{mstp_part} [|stp]")
        );
        assert_eq!(
            print_len(&data[..200], 205, 1),
            format!(
                "{mstp_part}\n\tv4len 85, AUXMCID Name aux, Rev 9,\
                     \n\t\tdigest abababababababababababababababab [|stp]"
            )
        );
    }

    #[test]
    fn damaged_bpdus_do_not_panic() {
        for data in [bpdu(0, 0), bpdu(2, 2), mstp(3, 3), mstp(4, 2)] {
            for cut in 0..=data.len() {
                for vflag in 0..2 {
                    for len in [0, 4, 102, 300, u32::MAX] {
                        print_len(&data[..cut], len, vflag);
                    }
                    print(&data[..cut], vflag);
                }
            }
            for at in 0..data.len() {
                for value in [0, 1, 2, 3, 4, 0x40, 0x80, 0xff] {
                    let mut data = data.clone();
                    data[at] = value;
                    print(&data, 1);
                    print_len(&data, u32::MAX, 1);
                }
            }
        }
    }
}
