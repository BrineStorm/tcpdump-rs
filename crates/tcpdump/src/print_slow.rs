// Copyright (c) 1998-2006 The TCPDUMP project
//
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
// support for the IEEE "slow protocols" LACP, MARKER as per 802.3ad
//                                       OAM as per 802.3ah
//
// Original code by Hannes Gredler (hannes@gredler.at)

//! The Slow Protocols of IEEE 802.3, which are LACP, Marker and OAM.
//! print-slow.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_etheraddr_string;
use crate::extract::{
    after, get_be_u16, get_be_u24, get_be_u32, get_be_u64, get_u8, tcheck_len_longjmp,
};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::oui::OUI_VALUES;
use crate::util_print::{bittok2str, print_unknown_data, tok2str, tok2str_or_else};

const SLOW_PROTO_LACP: u8 = 1;
const SLOW_PROTO_MARKER: u8 = 2;
const SLOW_PROTO_OAM: u8 = 3;

const LACP_VERSION: u8 = 1;
const MARKER_VERSION: u8 = 1;

const SLOW_PROTO_VALUES: &[(u8, &str)] = &[
    (SLOW_PROTO_LACP, "LACP"),
    (SLOW_PROTO_MARKER, "MARKER"),
    (SLOW_PROTO_OAM, "OAM"),
];

const SLOW_OAM_FLAG_VALUES: &[(u16, &str)] = &[
    (0x0001, "Link Fault"),
    (0x0002, "Dying Gasp"),
    (0x0004, "Critical Event"),
    (0x0008, "Local Evaluating"),
    (0x0010, "Local Stable"),
    (0x0020, "Remote Evaluating"),
    (0x0040, "Remote Stable"),
];

const SLOW_OAM_CODE_INFO: u8 = 0x00;
const SLOW_OAM_CODE_EVENT_NOTIF: u8 = 0x01;
const SLOW_OAM_CODE_VAR_REQUEST: u8 = 0x02;
const SLOW_OAM_CODE_VAR_RESPONSE: u8 = 0x03;
const SLOW_OAM_CODE_LOOPBACK_CTRL: u8 = 0x04;
const SLOW_OAM_CODE_PRIVATE: u8 = 0xfe;

const SLOW_OAM_CODE_VALUES: &[(u8, &str)] = &[
    (SLOW_OAM_CODE_INFO, "Information"),
    (SLOW_OAM_CODE_EVENT_NOTIF, "Event Notification"),
    (SLOW_OAM_CODE_VAR_REQUEST, "Variable Request"),
    (SLOW_OAM_CODE_VAR_RESPONSE, "Variable Response"),
    (SLOW_OAM_CODE_LOOPBACK_CTRL, "Loopback Control"),
    (SLOW_OAM_CODE_PRIVATE, "Vendor Private"),
];

/// struct slow_oam_info_t.
struct SlowOamInfo;

impl SlowOamInfo {
    const INFO_LENGTH: usize = 1;
    const OAM_VERSION: usize = 2;
    const REVISION: usize = 3;
    const STATE: usize = 5;
    const OAM_CONFIG: usize = 6;
    const OAM_PDU_CONFIG: usize = 7;
    const OUI: usize = 9;
    const VENDOR_PRIVATE: usize = 12;
    const SIZE: u8 = 16;
}

const SLOW_OAM_INFO_TYPE_END_OF_TLV: u8 = 0x00;
const SLOW_OAM_INFO_TYPE_LOCAL: u8 = 0x01;
const SLOW_OAM_INFO_TYPE_REMOTE: u8 = 0x02;
const SLOW_OAM_INFO_TYPE_ORG_SPECIFIC: u8 = 0xfe;

const SLOW_OAM_INFO_TYPE_VALUES: &[(u8, &str)] = &[
    (SLOW_OAM_INFO_TYPE_END_OF_TLV, "End of TLV marker"),
    (SLOW_OAM_INFO_TYPE_LOCAL, "Local"),
    (SLOW_OAM_INFO_TYPE_REMOTE, "Remote"),
    (SLOW_OAM_INFO_TYPE_ORG_SPECIFIC, "Organization specific"),
];

const OAM_INFO_TYPE_PARSER_MASK: u8 = 0x3;
const SLOW_OAM_INFO_TYPE_STATE_PARSER_VALUES: &[(u8, &str)] = &[
    (0x00, "forwarding"),
    (0x01, "looping back"),
    (0x02, "discarding"),
    (0x03, "reserved"),
];

const OAM_INFO_TYPE_MUX_MASK: u8 = 0x4;
const SLOW_OAM_INFO_TYPE_STATE_MUX_VALUES: &[(u8, &str)] =
    &[(0x00, "forwarding"), (0x04, "discarding")];

const SLOW_OAM_INFO_TYPE_OAM_CONFIG_VALUES: &[(u8, &str)] = &[
    (0x01, "Active"),
    (0x02, "Unidirectional"),
    (0x04, "Remote-Loopback"),
    (0x08, "Link-Events"),
    (0x10, "Variable-Retrieval"),
];

/// 11 bits.
const OAM_INFO_TYPE_PDU_SIZE_MASK: u16 = 0x7ff;

const SLOW_OAM_LINK_EVENT_END_OF_TLV: u8 = 0x00;
const SLOW_OAM_LINK_EVENT_ERR_SYM_PER: u8 = 0x01;
const SLOW_OAM_LINK_EVENT_ERR_FRM: u8 = 0x02;
const SLOW_OAM_LINK_EVENT_ERR_FRM_PER: u8 = 0x03;
const SLOW_OAM_LINK_EVENT_ERR_FRM_SUMM: u8 = 0x04;
const SLOW_OAM_LINK_EVENT_ORG_SPECIFIC: u8 = 0xfe;

const SLOW_OAM_LINK_EVENT_VALUES: &[(u8, &str)] = &[
    (SLOW_OAM_LINK_EVENT_END_OF_TLV, "End of TLV marker"),
    (
        SLOW_OAM_LINK_EVENT_ERR_SYM_PER,
        "Errored Symbol Period Event",
    ),
    (SLOW_OAM_LINK_EVENT_ERR_FRM, "Errored Frame Event"),
    (
        SLOW_OAM_LINK_EVENT_ERR_FRM_PER,
        "Errored Frame Period Event",
    ),
    (
        SLOW_OAM_LINK_EVENT_ERR_FRM_SUMM,
        "Errored Frame Seconds Summary Event",
    ),
    (SLOW_OAM_LINK_EVENT_ORG_SPECIFIC, "Organization specific"),
];

/// struct slow_oam_link_event_t.
struct SlowOamLinkEvent;

impl SlowOamLinkEvent {
    const EVENT_LENGTH: usize = 1;
    const TIME_STAMP: usize = 2;
    const WINDOW: usize = 4;
    const THRESHOLD: usize = 12;
    const ERRORS: usize = 20;
    const ERRORS_RUNNING_TOTAL: usize = 28;
    const EVENT_RUNNING_TOTAL: usize = 36;
    const SIZE: u8 = 40;
}

const SLOW_OAM_LOOPBACKCTRL_CMD_VALUES: &[(u8, &str)] = &[
    (0x01, "Enable OAM Remote Loopback"),
    (0x02, "Disable OAM Remote Loopback"),
];

/// The size of struct tlv_header_t and of struct slow_oam_tlv_header_t.
const TLV_HEADER_SIZE: u8 = 2;

/// The size of struct slow_oam_common_header_t, the flags and the code.
const OAM_COMMON_HEADER_SIZE: u32 = 3;

/// The same code for LACP and Marker.
const LACP_MARKER_TLV_TERMINATOR: u8 = 0x00;

const LACP_TLV_ACTOR_INFO: u8 = 0x01;
const LACP_TLV_PARTNER_INFO: u8 = 0x02;
const LACP_TLV_COLLECTOR_INFO: u8 = 0x03;

const MARKER_TLV_MARKER_INFO: u8 = 0x01;

const fn tlv(proto: u8, tlv_type: u8) -> u16 {
    ((proto as u16) << 8) + tlv_type as u16
}

const SLOW_TLV_VALUES: &[(u16, &str)] = &[
    (
        tlv(SLOW_PROTO_LACP, LACP_MARKER_TLV_TERMINATOR),
        "Terminator",
    ),
    (
        tlv(SLOW_PROTO_LACP, LACP_TLV_ACTOR_INFO),
        "Actor Information",
    ),
    (
        tlv(SLOW_PROTO_LACP, LACP_TLV_PARTNER_INFO),
        "Partner Information",
    ),
    (
        tlv(SLOW_PROTO_LACP, LACP_TLV_COLLECTOR_INFO),
        "Collector Information",
    ),
    (
        tlv(SLOW_PROTO_MARKER, LACP_MARKER_TLV_TERMINATOR),
        "Terminator",
    ),
    (
        tlv(SLOW_PROTO_MARKER, MARKER_TLV_MARKER_INFO),
        "Marker Information",
    ),
];

/// struct lacp_tlv_actor_partner_info_t.
struct LacpTlvActorPartnerInfo;

impl LacpTlvActorPartnerInfo {
    const SYS_PRI: usize = 0;
    const SYS: usize = 2;
    const KEY: usize = 8;
    const PORT_PRI: usize = 10;
    const PORT: usize = 12;
    const STATE: usize = 14;
    const SIZE: u32 = 18;
}

const LACP_TLV_ACTOR_PARTNER_INFO_STATE_VALUES: &[(u8, &str)] = &[
    (0x01, "Activity"),
    (0x02, "Timeout"),
    (0x04, "Aggregation"),
    (0x08, "Synchronization"),
    (0x10, "Collecting"),
    (0x20, "Distributing"),
    (0x40, "Default"),
    (0x80, "Expired"),
];

/// struct lacp_tlv_collector_info_t.
struct LacpTlvCollectorInfo;

impl LacpTlvCollectorInfo {
    const MAX_DELAY: usize = 0;
    const SIZE: u32 = 14;
}

/// struct marker_tlv_marker_info_t.
struct MarkerTlvMarkerInfo;

impl MarkerTlvMarkerInfo {
    const REQ_PORT: usize = 0;
    const REQ_SYS: usize = 2;
    const REQ_TRANS_ID: usize = 8;
    const SIZE: u32 = 14;
}

const TOO_SHORT: &str = "\n\t\t packet is too short";

/// Prints a Slow Protocols frame. print-slow.c, slow_print.
pub fn slow_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "slow";
    let too_short = |ndo: &mut Netdissect| {
        if ndo.vflag == 0 {
            nd_print!(ndo, " (packet is too short)")
        } else {
            nd_print!(ndo, "{TOO_SHORT}")
        }
    };
    if len < 1 {
        return too_short(ndo);
    }
    let subtype = get_u8(pptr, 0)?;
    // Sanity checking of the header. Some protocols have no version.
    let print_version = match subtype {
        SLOW_PROTO_LACP | SLOW_PROTO_MARKER => {
            if len < 2 {
                return too_short(ndo);
            }
            let (name, version) = if subtype == SLOW_PROTO_LACP {
                ("LACP", LACP_VERSION)
            } else {
                ("MARKER", MARKER_VERSION)
            };
            let found = get_u8(pptr, 1)?;
            if found != version {
                return nd_print!(ndo, "{name} version {found} packet not supported");
            }
            Some(true)
        }
        SLOW_PROTO_OAM => Some(false),
        _ => None,
    };
    let name = tok2str_or_else(SLOW_PROTO_VALUES, subtype, |v| format!("unknown ({v})"));
    if print_version == Some(true) {
        nd_print!(ndo, "{name}v{}, length {len}", get_u8(pptr, 1)?)?;
    } else {
        nd_print!(ndo, "{name}, length {len}")?;
    }
    let Some(print_version) = print_version else {
        print_unknown_data(ndo, pptr, 0, "\n\t", len)?;
        return Ok(());
    };
    if ndo.vflag == 0 {
        return Ok(());
    }
    if print_version {
        // LACP and Marker share the same semantics after the subtype and
        // the version.
        slow_marker_lacp_print(ndo, after(pptr, 2), len - 2, subtype)
    } else {
        slow_oam_print(ndo, after(pptr, 1), len - 1)
    }
}

/// Prints the TLVs of LACP and Marker. print-slow.c,
/// slow_marker_lacp_print.
fn slow_marker_lacp_print(
    ndo: &mut Netdissect,
    mut tptr: &[u8],
    mut tlen: u32,
    proto_subtype: u8,
) -> PrintResult {
    let header = u32::from(TLV_HEADER_SIZE);
    while tlen > 0 {
        if tlen < header {
            return nd_print!(ndo, "{TOO_SHORT}");
        }
        let tlv_type = get_u8(tptr, 0)?;
        let tlv_len = get_u8(tptr, 1)?;
        let key = tlv(proto_subtype, tlv_type);
        nd_print!(
            ndo,
            "\n\t{} TLV (0x{tlv_type:02x}), length {tlv_len}",
            tok2str(SLOW_TLV_VALUES, key).unwrap_or("Unknown")
        )?;
        if tlv_type == LACP_MARKER_TLV_TERMINATOR {
            // This TLV has a length of zero and ends the TLVs.
            return Ok(());
        }
        // The length includes the type and length fields.
        if tlv_len < TLV_HEADER_SIZE {
            return nd_print!(ndo, "\n\t    ERROR: illegal length - should be >= {header}");
        }
        let tlv_len = u32::from(tlv_len);
        if tlen < tlv_len {
            return nd_print!(ndo, "{TOO_SHORT}");
        }
        tcheck_len_longjmp(tptr, 0, tlv_len as usize)?;
        let tlv_tptr = after(tptr, TLV_HEADER_SIZE.into());
        let tlv_tlen = tlv_len - header;
        let bad_length = |ndo: &mut Netdissect, size: u32| {
            nd_print!(
                ndo,
                "\n\t    ERROR: illegal length - should be {}",
                header + size
            )
        };
        match key {
            k if k == tlv(SLOW_PROTO_LACP, LACP_TLV_ACTOR_INFO)
                || k == tlv(SLOW_PROTO_LACP, LACP_TLV_PARTNER_INFO) =>
            {
                type Info = LacpTlvActorPartnerInfo;
                if tlv_tlen == Info::SIZE {
                    let state = get_u8(tlv_tptr, Info::STATE)?;
                    let flags = bittok2str(LACP_TLV_ACTOR_PARTNER_INFO_STATE_VALUES, state.into());
                    nd_print!(
                        ndo,
                        "\n\t  System {}, System Priority {}, Key {}, Port {}, Port Priority {}\
                         \n\t  State Flags [{}]",
                        get_etheraddr_string(ndo, tlv_tptr, Info::SYS)?,
                        get_be_u16(tlv_tptr, Info::SYS_PRI)?,
                        get_be_u16(tlv_tptr, Info::KEY)?,
                        get_be_u16(tlv_tptr, Info::PORT)?,
                        get_be_u16(tlv_tptr, Info::PORT_PRI)?,
                        flags.as_deref().unwrap_or("none")
                    )?;
                } else {
                    bad_length(ndo, Info::SIZE)?;
                }
            }
            k if k == tlv(SLOW_PROTO_LACP, LACP_TLV_COLLECTOR_INFO) => {
                type Info = LacpTlvCollectorInfo;
                if tlv_tlen == Info::SIZE {
                    let delay = get_be_u16(tlv_tptr, Info::MAX_DELAY)?;
                    nd_print!(ndo, "\n\t  Max Delay {delay}")?;
                } else {
                    bad_length(ndo, Info::SIZE)?;
                }
            }
            k if k == tlv(SLOW_PROTO_MARKER, MARKER_TLV_MARKER_INFO) => {
                type Info = MarkerTlvMarkerInfo;
                if tlv_tlen == Info::SIZE {
                    nd_print!(
                        ndo,
                        "\n\t  Request System {}, Request Port {}, Request Transaction ID 0x{:08x}",
                        get_etheraddr_string(ndo, tlv_tptr, Info::REQ_SYS)?,
                        get_be_u16(tlv_tptr, Info::REQ_PORT)?,
                        get_be_u32(tlv_tptr, Info::REQ_TRANS_ID)?
                    )?;
                } else {
                    bad_length(ndo, Info::SIZE)?;
                }
            }
            _ => {
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, tlv_tptr, 0, "\n\t  ", tlv_tlen)?;
                }
            }
        }
        // An additional hex dump.
        if ndo.vflag > 1 {
            print_unknown_data(ndo, tptr, TLV_HEADER_SIZE.into(), "\n\t  ", tlv_tlen)?;
        }
        tptr = after(tptr, tlv_len as usize);
        tlen -= tlv_len;
    }
    Ok(())
}

/// Prints an OAM PDU after its subtype. print-slow.c, slow_oam_print.
fn slow_oam_print(ndo: &mut Netdissect, tptr: &[u8], tlen: u32) -> PrintResult {
    if tlen < OAM_COMMON_HEADER_SIZE {
        return nd_print!(ndo, "{TOO_SHORT}");
    }
    tcheck_len_longjmp(tptr, 0, OAM_COMMON_HEADER_SIZE as usize)?;
    let flags = get_be_u16(tptr, 0)?;
    let code = get_u8(tptr, 2)?;
    let tptr = after(tptr, OAM_COMMON_HEADER_SIZE as usize);
    let tlen = tlen - OAM_COMMON_HEADER_SIZE;
    nd_print!(
        ndo,
        "\n\tCode {} OAM PDU, Flags [{}]",
        tok2str_or_else(SLOW_OAM_CODE_VALUES, code, |v| format!("Unknown ({v})")),
        bittok2str(SLOW_OAM_FLAG_VALUES, flags.into())
            .as_deref()
            .unwrap_or("none")
    )?;
    match code {
        SLOW_OAM_CODE_INFO => oam_tlvs_print(ndo, tptr, tlen, OamTlvs::Info),
        SLOW_OAM_CODE_EVENT_NOTIF => {
            if tlen < 2 {
                return nd_print!(ndo, "{TOO_SHORT}");
            }
            nd_print!(ndo, "\n\t  Sequence Number {}", get_be_u16(tptr, 0)?)?;
            oam_tlvs_print(ndo, after(tptr, 2), tlen - 2, OamTlvs::LinkEvent)
        }
        SLOW_OAM_CODE_LOOPBACK_CTRL => {
            if tlen < 1 {
                return nd_print!(ndo, "{TOO_SHORT}");
            }
            let command = get_u8(tptr, 0)?;
            let name = tok2str(SLOW_OAM_LOOPBACKCTRL_CMD_VALUES, command).unwrap_or("Unknown");
            nd_print!(ndo, "\n\t  Command {name} ({command})")
        }
        // The variable requests and responses and the vendor private codes
        // have no decoder in the original.
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, tptr, 0, "\n\t  ", tlen)?;
            }
            Ok(())
        }
    }
}

/// The two kinds of OAM TLV lists.
#[derive(Clone, Copy, PartialEq)]
enum OamTlvs {
    Info,
    LinkEvent,
}

/// Prints the TLVs of an Information or an Event Notification OAM PDU.
/// print-slow.c, slow_oam_print, the loops of SLOW_OAM_CODE_INFO and
/// SLOW_OAM_CODE_EVENT_NOTIF.
fn oam_tlvs_print(
    ndo: &mut Netdissect,
    mut tptr: &[u8],
    mut tlen: u32,
    kind: OamTlvs,
) -> PrintResult {
    while tlen > 0 {
        if tlen < TLV_HEADER_SIZE.into() {
            return nd_print!(ndo, "{TOO_SHORT}");
        }
        if kind == OamTlvs::Info {
            tcheck_len_longjmp(tptr, 0, TLV_HEADER_SIZE.into())?;
        }
        let tlv_type = get_u8(tptr, 0)?;
        let length = get_u8(tptr, 1)?;
        let (table, what) = match kind {
            OamTlvs::Info => (SLOW_OAM_INFO_TYPE_VALUES, "Information"),
            OamTlvs::LinkEvent => (SLOW_OAM_LINK_EVENT_VALUES, "Link Event"),
        };
        nd_print!(
            ndo,
            "\n\t  {} {what} Type ({tlv_type}), length {length}",
            tok2str(table, tlv_type).unwrap_or("Reserved")
        )?;
        // IEEE Std 802.3-2015 says that the length and value of the End of
        // TLV marker can be ignored.
        if tlv_type == SLOW_OAM_INFO_TYPE_END_OF_TLV {
            return Ok(());
        }
        // The length includes the type and length fields.
        if length < TLV_HEADER_SIZE {
            return nd_print!(
                ndo,
                "\n\t    ERROR: illegal length - should be >= {TLV_HEADER_SIZE}"
            );
        }
        if tlen < length.into() {
            return nd_print!(ndo, "{TOO_SHORT}");
        }
        tcheck_len_longjmp(tptr, 0, length.into())?;
        let hexdump = match (kind, tlv_type) {
            (OamTlvs::Info, SLOW_OAM_INFO_TYPE_LOCAL | SLOW_OAM_INFO_TYPE_REMOTE) => {
                oam_info_print(ndo, tptr)?
            }
            (
                OamTlvs::LinkEvent,
                SLOW_OAM_LINK_EVENT_ERR_SYM_PER
                | SLOW_OAM_LINK_EVENT_ERR_FRM
                | SLOW_OAM_LINK_EVENT_ERR_FRM_PER
                | SLOW_OAM_LINK_EVENT_ERR_FRM_SUMM,
            ) => oam_link_event_print(ndo, tptr)?,
            // The organization specific TLVs and the others.
            _ => true,
        };
        if ndo.vflag > 1 || hexdump {
            print_unknown_data(ndo, tptr, 0, "\n\t  ", length.into())?;
        }
        tlen -= u32::from(length);
        tptr = after(tptr, length.into());
    }
    Ok(())
}

/// Prints a Local or Remote Information TLV and returns whether a hex dump
/// follows for its bad length.
fn oam_info_print(ndo: &mut Netdissect, tptr: &[u8]) -> Result<bool, crate::netdissect::Stop> {
    type Info = SlowOamInfo;
    if get_u8(tptr, Info::INFO_LENGTH)? != Info::SIZE {
        nd_print!(
            ndo,
            "\n\t    ERROR: illegal length - should be {}",
            Info::SIZE
        )?;
        return Ok(true);
    }
    nd_print!(
        ndo,
        "\n\t    OAM-Version {}, Revision {}",
        get_u8(tptr, Info::OAM_VERSION)?,
        get_be_u16(tptr, Info::REVISION)?
    )?;
    let state = get_u8(tptr, Info::STATE)?;
    nd_print!(
        ndo,
        "\n\t    State-Parser-Action {}, State-MUX-Action {}",
        tok2str(
            SLOW_OAM_INFO_TYPE_STATE_PARSER_VALUES,
            state & OAM_INFO_TYPE_PARSER_MASK
        )
        .unwrap_or("Reserved"),
        tok2str(
            SLOW_OAM_INFO_TYPE_STATE_MUX_VALUES,
            state & OAM_INFO_TYPE_MUX_MASK
        )
        .unwrap_or("Reserved")
    )?;
    let config = get_u8(tptr, Info::OAM_CONFIG)?;
    nd_print!(
        ndo,
        "\n\t    OAM-Config Flags [{}], OAM-PDU-Config max-PDU size {}",
        bittok2str(SLOW_OAM_INFO_TYPE_OAM_CONFIG_VALUES, config.into())
            .as_deref()
            .unwrap_or("none"),
        get_be_u16(tptr, Info::OAM_PDU_CONFIG)? & OAM_INFO_TYPE_PDU_SIZE_MASK
    )?;
    let oui = get_be_u24(tptr, Info::OUI)?;
    nd_print!(
        ndo,
        "\n\t    OUI {} (0x{oui:06x}), Vendor-Private 0x{:08x}",
        tok2str(OUI_VALUES, oui).unwrap_or("Unknown"),
        get_be_u32(tptr, Info::VENDOR_PRIVATE)?
    )?;
    Ok(false)
}

/// Prints an Errored Event TLV and returns whether a hex dump follows for
/// its bad length.
fn oam_link_event_print(
    ndo: &mut Netdissect,
    tptr: &[u8],
) -> Result<bool, crate::netdissect::Stop> {
    type Event = SlowOamLinkEvent;
    if get_u8(tptr, Event::EVENT_LENGTH)? != Event::SIZE {
        nd_print!(
            ndo,
            "\n\t    ERROR: illegal length - should be {}",
            Event::SIZE
        )?;
        return Ok(true);
    }
    nd_print!(
        ndo,
        "\n\t    Timestamp {} ms, Errored Window {}\
         \n\t    Errored Threshold {}\
         \n\t    Errors {}\
         \n\t    Error Running Total {}\
         \n\t    Event Running Total {}",
        u32::from(get_be_u16(tptr, Event::TIME_STAMP)?) * 100,
        get_be_u64(tptr, Event::WINDOW)?,
        get_be_u64(tptr, Event::THRESHOLD)?,
        get_be_u64(tptr, Event::ERRORS)?,
        get_be_u64(tptr, Event::ERRORS_RUNNING_TOTAL)?,
        get_be_u32(tptr, Event::EVENT_RUNNING_TOTAL)?
    )?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, module_constants, read, values,
    };

    fn print(data: &[u8], vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            let len = data.len().try_into().expect("length");
            result = slow_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    fn whole(data: &[u8], vflag: u32) -> String {
        let (out, result) = print(data, vflag);
        assert!(result.is_ok(), "{out}");
        out
    }

    #[test]
    fn constants_tables_and_structures_match_the_original() {
        let source = read("print-slow.c");
        let defines = c_constants(&[&source]);
        let constants = module_constants(include_str!("print_slow.rs"));
        for (name, value) in &constants {
            if !matches!(*name, "TLV_HEADER_SIZE" | "OAM_COMMON_HEADER_SIZE") {
                assert_eq!(defines.get(name), Some(value), "{name}");
            }
        }
        assert_eq!(constants.len(), 31);
        let tables = [
            ("slow_proto_values", values(SLOW_PROTO_VALUES)),
            ("slow_oam_flag_values", values(SLOW_OAM_FLAG_VALUES)),
            ("slow_oam_code_values", values(SLOW_OAM_CODE_VALUES)),
            (
                "slow_oam_info_type_values",
                values(SLOW_OAM_INFO_TYPE_VALUES),
            ),
            (
                "slow_oam_info_type_state_parser_values",
                values(SLOW_OAM_INFO_TYPE_STATE_PARSER_VALUES),
            ),
            (
                "slow_oam_info_type_state_mux_values",
                values(SLOW_OAM_INFO_TYPE_STATE_MUX_VALUES),
            ),
            (
                "slow_oam_info_type_oam_config_values",
                values(SLOW_OAM_INFO_TYPE_OAM_CONFIG_VALUES),
            ),
            (
                "slow_oam_link_event_values",
                values(SLOW_OAM_LINK_EVENT_VALUES),
            ),
            (
                "slow_oam_loopbackctrl_cmd_values",
                values(SLOW_OAM_LOOPBACKCTRL_CMD_VALUES),
            ),
            ("slow_tlv_values", values(SLOW_TLV_VALUES)),
            (
                "lacp_tlv_actor_partner_info_state_values",
                values(LACP_TLV_ACTOR_PARTNER_INFO_STATE_VALUES),
            ),
        ];
        for (name, table) in tables {
            assert_eq!(c_table_values(&source, name, &defines), table, "{name}");
        }
        let size = |name| c_struct_size(&source, name);
        assert_eq!(size("slow_oam_info_t"), SlowOamInfo::SIZE.into());
        assert_eq!(size("slow_oam_link_event_t"), SlowOamLinkEvent::SIZE.into());
        assert_eq!(size("tlv_header_t"), TLV_HEADER_SIZE.into());
        assert_eq!(
            size("lacp_tlv_actor_partner_info_t"),
            LacpTlvActorPartnerInfo::SIZE
        );
        assert_eq!(
            size("lacp_tlv_collector_info_t"),
            LacpTlvCollectorInfo::SIZE
        );
        assert_eq!(size("marker_tlv_marker_info_t"), MarkerTlvMarkerInfo::SIZE);
    }

    /// The LACP frame of the first packet of lacp-ev.pcap, as lacp-ev.out
    /// shows it.
    fn lacp() -> Vec<u8> {
        let mut data = vec![SLOW_PROTO_LACP, LACP_VERSION, 1, 20, 0x80, 0];
        data.extend_from_slice(&[
            0x00, 0x13, 0xc4, 0x12, 0x0f, 0x00, 0, 13, 0x80, 0, 0, 22, 0x85,
        ]);
        data.extend_from_slice(&[0; 3]);
        data.extend_from_slice(&[2, 20, 0x80, 0, 0x00, 0x0e, 0x83, 0x16, 0xf5, 0x00]);
        data.extend_from_slice(&[0, 13, 0x80, 0, 0, 25, 0x36, 0, 0, 0]);
        data.extend_from_slice(&[3, 16, 0x80, 0]);
        data.extend_from_slice(&[0; 12]);
        data.extend_from_slice(&[0, 0]);
        data
    }

    #[test]
    fn lacp_frames() {
        assert_eq!(
            whole(&lacp(), 0),
            format!("LACPv1, length {}", lacp().len())
        );
        assert_eq!(
            whole(&lacp(), 1),
            "LACPv1, length 60\
             \n\tActor Information TLV (0x01), length 20\
             \n\t  System 00:13:c4:12:0f:00, System Priority 32768, Key 13, Port 22, Port Priority 32768\
             \n\t  State Flags [Activity, Aggregation, Expired]\
             \n\tPartner Information TLV (0x02), length 20\
             \n\t  System 00:0e:83:16:f5:00, System Priority 32768, Key 13, Port 25, Port Priority 32768\
             \n\t  State Flags [Timeout, Aggregation, Collecting, Distributing]\
             \n\tCollector Information TLV (0x03), length 16\
             \n\t  Max Delay 32768\
             \n\tTerminator TLV (0x00), length 0"
        );
        assert_eq!(
            whole(&[1, 1, 3, 4, 0, 7], 2),
            "LACPv1, length 6\n\tCollector Information TLV (0x03), length 4\
             \n\t    ERROR: illegal length - should be 16\n\t  0x0000:  0007"
        );
        assert_eq!(
            whole(&[1, 1, 9, 3, 5], 1),
            "LACPv1, length 5\n\tUnknown TLV (0x09), length 3\n\t  0x0000:  05"
        );
        assert_eq!(
            whole(&[1, 1, 9, 1], 1),
            "LACPv1, length 4\n\tUnknown TLV (0x09), length 1\
             \n\t    ERROR: illegal length - should be >= 2"
        );
        assert_eq!(
            whole(&[1, 1, 9, 9, 5], 1),
            "LACPv1, length 5\n\tUnknown TLV (0x09), length 9\n\t\t packet is too short"
        );
        assert_eq!(
            whole(&[1, 1, 9], 1),
            "LACPv1, length 3\n\t\t packet is too short"
        );
    }

    #[test]
    fn headers() {
        assert_eq!(whole(&[1], 0), " (packet is too short)");
        assert_eq!(whole(&[2], 1), "\n\t\t packet is too short");
        assert_eq!(whole(&[2, 2], 1), "MARKER version 2 packet not supported");
        assert_eq!(
            whole(&[7, 0x12], 0),
            "unknown (7), length 2\n\t0x0000:  0712"
        );
        let mut marker = vec![2, 1, 1, 16, 0, 9, 1, 2, 3, 4, 5, 6, 0, 0, 1, 0];
        marker.extend_from_slice(&[0, 0]);
        assert_eq!(
            whole(&marker, 1),
            "MARKERv1, length 18\n\tMarker Information TLV (0x01), length 16\
             \n\t  Request System 01:02:03:04:05:06, Request Port 9, Request Transaction ID 0x00000100"
        );
        let (out, result) = print(&[1, 1, 1, 20, 0x80], 1);
        assert_eq!(
            out,
            "LACPv1, length 5\n\tActor Information TLV (0x01), length 20\n\t\t packet is too short"
        );
        assert!(result.is_ok());
    }

    #[test]
    fn oam_pdus() {
        let mut info = vec![3, 0x00, 0x09, SLOW_OAM_CODE_INFO];
        info.extend_from_slice(&[1, 16, 1, 0, 2, 0x05, 0x15, 0x05, 0xee, 0x00, 0x00, 0x0c]);
        info.extend_from_slice(&[0, 0, 0, 7, 0xfe, 3, 0xaa, 0, 9]);
        assert_eq!(
            whole(&info, 1),
            "OAM, length 25\n\tCode Information OAM PDU, Flags [Link Fault, Local Evaluating]\
             \n\t  Local Information Type (1), length 16\
             \n\t    OAM-Version 1, Revision 2\
             \n\t    State-Parser-Action looping back, State-MUX-Action discarding\
             \n\t    OAM-Config Flags [Active, Remote-Loopback, Variable-Retrieval], OAM-PDU-Config max-PDU size 1518\
             \n\t    OUI Cisco (0x00000c), Vendor-Private 0x00000007\
             \n\t  Organization specific Information Type (254), length 3\
             \n\t  0x0000:  fe03 aa\
             \n\t  End of TLV marker Information Type (0), length 9"
        );
        let mut event = vec![3, 0, 0, SLOW_OAM_CODE_EVENT_NOTIF, 0, 5, 1, 40, 0, 3];
        for value in 1..=4u64 {
            event.extend_from_slice(&value.to_be_bytes());
        }
        event.extend_from_slice(&[0, 0, 0, 5, 2, 3, 0]);
        assert_eq!(
            whole(&event, 1),
            "OAM, length 49\n\tCode Event Notification OAM PDU, Flags [none]\
             \n\t  Sequence Number 5\
             \n\t  Errored Symbol Period Event Link Event Type (1), length 40\
             \n\t    Timestamp 300 ms, Errored Window 1\
             \n\t    Errored Threshold 2\n\t    Errors 3\n\t    Error Running Total 4\
             \n\t    Event Running Total 5\
             \n\t  Errored Frame Event Link Event Type (2), length 3\
             \n\t    ERROR: illegal length - should be 40\n\t  0x0000:  0203 00"
        );
        assert_eq!(
            whole(&[3, 0, 0, SLOW_OAM_CODE_LOOPBACK_CTRL, 2], 1),
            "OAM, length 5\n\tCode Loopback Control OAM PDU, Flags [none]\
             \n\t  Command Disable OAM Remote Loopback (2)"
        );
        assert_eq!(
            whole(&[3, 0, 0, 9, 0xab], 1),
            "OAM, length 5\n\tCode Unknown (9) OAM PDU, Flags [none]\n\t  0x0000:  ab"
        );
        assert_eq!(
            whole(&[3, 0, 0, 2, 0xab], 2),
            "OAM, length 5\n\tCode Variable Request OAM PDU, Flags [none]"
        );
        assert_eq!(
            whole(&[3, 0, 0], 1),
            "OAM, length 3\n\t\t packet is too short"
        );
        let (out, result) = print(&[3, 0, 0, 1, 0, 1, 2, 40, 0], 1);
        assert!(out.ends_with(
            "Errored Frame Event Link Event Type (2), length 40\n\t\t packet is too short"
        ));
        assert!(result.is_ok());
        let mut cut = info.clone();
        cut.truncate(8);
        let (_, result) = slow_cut(&cut, 25);
        assert!(matches!(result, Err(Stop::Truncated)));
    }

    /// Prints a frame whose captured part is shorter than `len`.
    fn slow_cut(data: &[u8], len: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = 1;
            result = slow_print(&mut ndo, data, len);
        }
        (String::from_utf8(out).expect("text"), result)
    }
}
