// Copyright (c) 1998-2007 The TCPDUMP project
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
// Original code by Hannes Gredler (hannes@gredler.at)
// IEEE and TIA extensions by Carles Kishimoto <carles.kishimoto@gmail.com>
// DCBX extensions by Kaladhar Musunuru <kaladharm@sourceforge.net>

//! IEEE 802.1ab Link Layer Discovery Protocol (LLDP) printer, after
//! print-lldp.c.
//!
//! The original defines no ND_LONGJMP_FROM_TCHECK here, so a failed
//! ND_TCHECK goes to the `trunc` label of its function. In lldp_print that
//! label prints the truncation marker like a failed GET does. In
//! lldp_private_dcbx_print it only ends the TLV list.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_etheraddr_string, get_ip6addr_string, get_ipaddr_string};
use crate::af::{AF_VALUES, AFNUM_802, AFNUM_INET, AFNUM_INET6};
use crate::extract::{after, get_be_u16, get_be_u24, get_be_u32, get_u8, tcheck_len};
use crate::netdissect::{
    Goto, MAC_ADDR_LEN, Netdissect, PrintResult, Stop, nd_print, tcheck, trunc_here,
};
use crate::oui::{
    OUI_DCBX, OUI_IANA, OUI_IEEE_8021_PRIVATE, OUI_IEEE_8023_PRIVATE, OUI_TIA, OUI_VALUES,
};
use crate::util_print::{
    bittok2str_or, nd_printjnp, nd_printn, print_unknown_data, printf_fixed, tok2str,
};

const LLDP_CHASSIS_ID_TLV: u32 = 1;
const LLDP_PORT_ID_TLV: u32 = 2;
const LLDP_TTL_TLV: u32 = 3;
const LLDP_PORT_DESCR_TLV: u32 = 4;
const LLDP_SYSTEM_NAME_TLV: u32 = 5;
const LLDP_SYSTEM_DESCR_TLV: u32 = 6;
const LLDP_SYSTEM_CAP_TLV: u32 = 7;
const LLDP_MGMT_ADDR_TLV: u32 = 8;
const LLDP_PRIVATE_TLV: u32 = 127;

const LLDP_CHASSIS_MAC_ADDR_SUBTYPE: u32 = 4;
const LLDP_CHASSIS_NETWORK_ADDR_SUBTYPE: u32 = 5;

const LLDP_PORT_MAC_ADDR_SUBTYPE: u32 = 3;
const LLDP_PORT_NETWORK_ADDR_SUBTYPE: u32 = 4;

const LLDP_PRIVATE_8021_SUBTYPE_PORT_VLAN_ID: u32 = 1;
const LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_VLAN_ID: u32 = 2;
const LLDP_PRIVATE_8021_SUBTYPE_VLAN_NAME: u32 = 3;
const LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_IDENTITY: u32 = 4;
const LLDP_PRIVATE_8021_SUBTYPE_LINKAGGR: u32 = 7;
const LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION: u32 = 8;
const LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION: u32 = 9;
const LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION: u32 = 10;
const LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION: u32 = 11;
const LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY: u32 = 12;
const LLDP_PRIVATE_8021_SUBTYPE_EVB: u32 = 13;
const LLDP_PRIVATE_8021_SUBTYPE_CDCP: u32 = 14;

const LLDP_PRIVATE_8023_SUBTYPE_MACPHY: u32 = 1;
const LLDP_PRIVATE_8023_SUBTYPE_MDIPOWER: u32 = 2;
const LLDP_PRIVATE_8023_SUBTYPE_LINKAGGR: u32 = 3;
const LLDP_PRIVATE_8023_SUBTYPE_MTU: u32 = 4;

const LLDP_PRIVATE_TIA_SUBTYPE_CAPABILITIES: u32 = 1;
const LLDP_PRIVATE_TIA_SUBTYPE_NETWORK_POLICY: u32 = 2;
const LLDP_PRIVATE_TIA_SUBTYPE_LOCAL_ID: u32 = 3;
const LLDP_PRIVATE_TIA_SUBTYPE_EXTENDED_POWER_MDI: u32 = 4;
const LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_HARDWARE_REV: u32 = 5;
const LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_ASSET_ID: u32 = 11;

const LLDP_TIA_LOCATION_DATA_FORMAT_COORDINATE_BASED: u32 = 1;
const LLDP_TIA_LOCATION_DATA_FORMAT_CIVIC_ADDRESS: u32 = 2;
const LLDP_TIA_LOCATION_DATA_FORMAT_ECS_ELIN: u32 = 3;

const LLDP_TIA_POWER_VAL_MAX: u16 = 1024;

const LLDP_DCBX_SUBTYPE_1: u32 = 1;

const LLDP_DCBX_CONTROL_TLV: u16 = 1;
const LLDP_DCBX_PRIORITY_GROUPS_TLV: u16 = 2;
const LLDP_DCBX_PRIORITY_FLOW_CONTROL_TLV: u16 = 3;
const LLDP_DCBX_APPLICATION_TLV: u16 = 4;

const LLDP_INTF_NUM_LEN: u16 = 5;

const NO_OF_BITS: u8 = 8;
const LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION_LENGTH: u16 = 6;
const LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION_LENGTH: u16 = 25;
const LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION_LENGTH: u16 = 25;
const LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION_LENGTH: u16 = 6;
const LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY_MIN_LENGTH: u16 = 5;
const LLDP_PRIVATE_8021_SUBTYPE_EVB_LENGTH: u16 = 9;
const LLDP_PRIVATE_8021_SUBTYPE_CDCP_MIN_LENGTH: u16 = 8;

const LLDP_IANA_SUBTYPE_MUDURL: u32 = 1;

const LLDP_TLV_VALUES: &[(u32, &str)] = &[
    (0, "End"),
    (1, "Chassis ID"),
    (2, "Port ID"),
    (3, "Time to Live"),
    (4, "Port Description"),
    (5, "System Name"),
    (6, "System Description"),
    (7, "System Capabilities"),
    (8, "Management Address"),
    (127, "Organization specific"),
];

const LLDP_CHASSIS_SUBTYPE_VALUES: &[(u32, &str)] = &[
    (1, "Chassis component"),
    (2, "Interface alias"),
    (3, "Port component"),
    (4, "MAC address"),
    (5, "Network address"),
    (6, "Interface name"),
    (7, "Local"),
];

const LLDP_PORT_SUBTYPE_VALUES: &[(u32, &str)] = &[
    (1, "Interface alias"),
    (2, "Port component"),
    (3, "MAC address"),
    (4, "Network Address"),
    (5, "Interface Name"),
    (6, "Agent circuit ID"),
    (7, "Local"),
];

const LLDP_CAP_VALUES: &[(u32, &str)] = &[
    (0x0001, "Other"),
    (0x0002, "Repeater"),
    (0x0004, "Bridge"),
    (0x0008, "WLAN AP"),
    (0x0010, "Router"),
    (0x0020, "Telephone"),
    (0x0040, "Docsis"),
    (0x0080, "Station Only"),
];

const LLDP_8021_SUBTYPE_VALUES: &[(u32, &str)] = &[
    (1, "Port VLAN Id"),
    (2, "Port and Protocol VLAN ID"),
    (3, "VLAN name"),
    (4, "Protocol Identity"),
    (7, "Link aggregation"),
    (8, "Congestion Notification"),
    (9, "ETS Configuration"),
    (10, "ETS Recommendation"),
    (11, "Priority Flow Control Configuration"),
    (12, "Application Priority"),
    (13, "EVB"),
    (14, "CDCP"),
];

const LLDP_8021_PORT_PROTOCOL_ID_VALUES: &[(u32, &str)] =
    &[(0x0002, "supported"), (0x0004, "enabled")];

const LLDP_8023_SUBTYPE_VALUES: &[(u32, &str)] = &[
    (1, "MAC/PHY configuration/status"),
    (2, "Power via MDI"),
    (3, "Link aggregation"),
    (4, "Max frame size"),
];

const LLDP_TIA_SUBTYPE_VALUES: &[(u32, &str)] = &[
    (1, "LLDP-MED Capabilities"),
    (2, "Network policy"),
    (3, "Location identification"),
    (4, "Extended power-via-MDI"),
    (5, "Inventory - hardware revision"),
    (6, "Inventory - firmware revision"),
    (7, "Inventory - software revision"),
    (8, "Inventory - serial number"),
    (9, "Inventory - manufacturer name"),
    (10, "Inventory - model name"),
    (11, "Inventory - asset ID"),
];

const LLDP_TIA_LOCATION_ALTITUDE_TYPE_VALUES: &[(u32, &str)] = &[(1, "meters"), (2, "floors")];

const LLDP_TIA_LOCATION_LCI_CATYPE_VALUES: &[(u32, &str)] = &[
    (
        1,
        "national subdivisions (state,canton,region,province,prefecture)",
    ),
    (2, "county, parish, gun, district"),
    (3, "city, township, shi"),
    (4, "city division, borough, city district, ward chou"),
    (5, "neighborhood, block"),
    (6, "street"),
];

const LLDP_TIA_LOCATION_LCI_WHAT_VALUES: &[(u32, &str)] = &[
    (0, "location of DHCP server"),
    (
        1,
        "location of the network element believed to be closest to the client",
    ),
    (2, "location of the client"),
];

const LLDP_MAU_TYPES_VALUES: &[(u32, &str)] = &[
    (0, "Unknown"),
    (1, "AUI"),
    (2, "10BASE_5"),
    (3, "FOIRL"),
    (4, "10BASE2"),
    (5, "10BASET duplex mode unknown"),
    (6, "10BASEFP"),
    (7, "10BASEFB"),
    (8, "10BASEFL duplex mode unknown"),
    (9, "10BROAD36"),
    (10, "10BASET hdx"),
    (11, "10BASET fdx"),
    (12, "10BASEFL hdx"),
    (13, "10BASEFL fdx"),
    (14, "100BASET4"),
    (15, "100BASETX hdx"),
    (16, "100BASETX fdx"),
    (17, "100BASEFX hdx"),
    (18, "100BASEFX fdx"),
    (19, "100BASET2 hdx"),
    (20, "100BASET2 fdx"),
    (21, "1000BASEX hdx"),
    (22, "1000BASEX fdx"),
    (23, "1000BASELX hdx"),
    (24, "1000BASELX fdx"),
    (25, "1000BASESX hdx"),
    (26, "1000BASESX fdx"),
    (27, "1000BASECX hdx"),
    (28, "1000BASECX fdx"),
    (29, "1000BASET hdx"),
    (30, "1000BASET fdx"),
    (31, "10GBASEX"),
    (32, "10GBASELX4"),
    (33, "10GBASER"),
    (34, "10GBASEER"),
    (35, "10GBASELR"),
    (36, "10GBASESR"),
    (37, "10GBASEW"),
    (38, "10GBASEEW"),
    (39, "10GBASELW"),
    (40, "10GBASESW"),
];

const LLDP_8023_AUTONEGOTIATION_VALUES: &[(u32, &str)] =
    &[(0x0001, "supported"), (0x0002, "enabled")];

const LLDP_TIA_CAPABILITIES_VALUES: &[(u32, &str)] = &[
    (0x0001, "LLDP-MED capabilities"),
    (0x0002, "network policy"),
    (0x0004, "location identification"),
    (0x0008, "extended power via MDI-PSE"),
    (0x0010, "extended power via MDI-PD"),
    (0x0020, "Inventory"),
];

const LLDP_TIA_DEVICE_TYPE_VALUES: &[(u32, &str)] = &[
    (1, "endpoint class 1"),
    (2, "endpoint class 2"),
    (3, "endpoint class 3"),
    (4, "network connectivity"),
];

const LLDP_TIA_APPLICATION_TYPE_VALUES: &[(u32, &str)] = &[
    (1, "voice"),
    (2, "voice signaling"),
    (3, "guest voice"),
    (4, "guest voice signaling"),
    (5, "softphone voice"),
    (6, "video conferencing"),
    (7, "streaming video"),
    (8, "video signaling"),
];

const LLDP_TIA_NETWORK_POLICY_BITS_VALUES: &[(u32, &str)] = &[
    (0x0080, "Unknown"),
    (0x0040, "Tagged"),
    (0x0020, "reserved"),
];

const LLDP_TIA_LOCATION_DATA_FORMAT_VALUES: &[(u32, &str)] = &[
    (1, "coordinate-based LCI"),
    (2, "civic address LCI"),
    (3, "ECS ELIN"),
];

const LLDP_TIA_LOCATION_DATUM_TYPE_VALUES: &[(u32, &str)] = &[
    (1, "World Geodesic System 1984"),
    (2, "North American Datum 1983 (NAVD88)"),
    (3, "North American Datum 1983 (MLLW)"),
];

const LLDP_TIA_POWER_SOURCE_VALUES: &[(u32, &str)] = &[
    (1, "PSE - primary power source"),
    (2, "local - backup power source"),
    (3, "PSE+local - reserved"),
];

const LLDP_TIA_POWER_PRIORITY_VALUES: &[(u32, &str)] = &[(1, "critical"), (2, "high"), (3, "low")];

const LLDP_TIA_INVENTORY_VALUES: &[(u32, &str)] = &[
    (5, "Hardware revision"),
    (6, "Firmware revision"),
    (7, "Software revision"),
    (8, "Serial number"),
    (9, "Manufacturer name"),
    (10, "Model name"),
    (11, "Asset ID"),
];

const LLDP_PMD_CAPABILITY_VALUES: &[(u32, &str)] = &[
    (0x4000, "10BASE-T hdx"),
    (0x2000, "10BASE-T fdx"),
    (0x1000, "100BASE-T4"),
    (0x0800, "100BASE-TX hdx"),
    (0x0400, "100BASE-TX fdx"),
    (0x0200, "100BASE-T2 hdx"),
    (0x0100, "100BASE-T2 fdx"),
    (0x0080, "Pause for fdx links"),
    (0x0040, "Asym PAUSE for fdx"),
    (0x0020, "Sym PAUSE for fdx"),
    (0x0010, "Asym and Sym PAUSE for fdx"),
    (0x0008, "1000BASE-{X LX SX CX} hdx"),
    (0x0004, "1000BASE-{X LX SX CX} fdx"),
    (0x0002, "1000BASE-T hdx"),
    (0x0001, "1000BASE-T fdx"),
];

const LLDP_MDI_VALUES: &[(u32, &str)] = &[
    (0x0001, "PSE"),
    (0x0002, "supported"),
    (0x0004, "enabled"),
    (0x0008, "can be controlled"),
];

const LLDP_MDI_POWER_PAIRS_VALUES: &[(u32, &str)] = &[(1, "signal"), (2, "spare")];

const LLDP_MDI_POWER_CLASS_VALUES: &[(u32, &str)] = &[
    (1, "class0"),
    (2, "class1"),
    (3, "class2"),
    (4, "class3"),
    (5, "class4"),
];

const LLDP_AGGREGATION_VALUES: &[(u32, &str)] = &[(0x0001, "supported"), (0x0002, "enabled")];

const LLDP_DCBX_SUBTYPE_VALUES: &[(u32, &str)] = &[
    (1, "DCB Capability Exchange Protocol Rev 1"),
    (2, "DCB Capability Exchange Protocol Rev 1.01"),
];

const LLDP_INTF_NUMB_SUBTYPE_VALUES: &[(u32, &str)] =
    &[(2, "Interface Index"), (3, "System Port Number")];

const LLDP_EVB_MODE_VALUES: &[(u32, &str)] = &[
    (0, "Not Supported"),
    (1, "EVB Bridge"),
    (2, "EVB Station"),
    (3, "Reserved for future Standardization"),
];

const LLDP_IANA_SUBTYPE_VALUES: &[(u32, &str)] = &[(1, "MUD-URL")];

/// Prints the line with the subtype of an organization specific TLV and
/// returns the subtype.
fn subtype_print(
    ndo: &mut Netdissect,
    t: &[u8],
    table: &[(u32, &'static str)],
) -> Result<u32, Stop> {
    let subtype = u32::from(get_u8(t, 3)?);
    nd_print!(
        ndo,
        "\n\t  {} Subtype ({subtype})",
        tok2str(table, subtype).unwrap_or("unknown")
    )?;
    Ok(subtype)
}

/// Prints `values` like `%-3d` with a space apart.
fn values_print(ndo: &mut Netdissect, values: &[u8]) -> PrintResult {
    let values: Vec<String> = values.iter().map(|v| format!("{v:<3}")).collect();
    nd_print!(ndo, "{}", values.join(" "))
}

/// print-lldp.c, print_ets_priority_assignment_table.
fn print_ets_priority_assignment_table(
    ndo: &mut Netdissect,
    t: &[u8],
    offset: usize,
) -> PrintResult {
    nd_print!(ndo, "\n\t    Priority Assignment Table")?;
    nd_print!(ndo, "\n\t     Priority : 0   1   2   3   4   5   6   7")?;
    let mut values = Vec::new();
    for i in 0..4 {
        let byte = get_u8(t, offset + i)?;
        values.extend([byte >> 4, byte & 0x0f]);
    }
    nd_print!(ndo, "\n\t     Value    : ")?;
    values_print(ndo, &values)
}

/// print-lldp.c, print_tc_bandwidth_table and print_tsa_assignment_table.
fn print_class_table(
    ndo: &mut Netdissect,
    t: &[u8],
    offset: usize,
    title: &str,
    head: &str,
    value: &str,
) -> PrintResult {
    nd_print!(ndo, "\n\t    {title}")?;
    nd_print!(ndo, "\n\t     {head}: 0   1   2   3   4   5   6   7")?;
    let values = (0..8)
        .map(|i| get_u8(t, offset + i))
        .collect::<Result<Vec<_>, _>>()?;
    nd_print!(ndo, "\n\t     {value}: ")?;
    values_print(ndo, &values)
}

/// The tables of priority assignment, bandwidth and transmission selection
/// of ETS configurations and recommendations.
fn ets_tables_print(ndo: &mut Netdissect, t: &[u8]) -> PrintResult {
    print_ets_priority_assignment_table(ndo, t, 5)?;
    print_class_table(ndo, t, 9, "TC Bandwidth Table", "TC%   ", "Value ")?;
    print_class_table(
        ndo,
        t,
        17,
        "TSA Assignment Table",
        "Traffic Class",
        "Value        ",
    )
}

/// Prints the bits of `tval` from the lowest on, one for each priority.
fn priority_bits_print(ndo: &mut Netdissect, tval: u8) -> PrintResult {
    nd_print!(ndo, "\n\t     Priority : 0  1  2  3  4  5  6  7")?;
    nd_print!(ndo, "\n\t     Value    : ")?;
    for i in 0..NO_OF_BITS {
        nd_print!(ndo, "{:<2} ", (tval >> i) & 0x01)?;
    }
    Ok(())
}

/// Prints the IEEE 802.1 extensions of 802.1AB annex E and returns whether
/// the TLV needs a dump. print-lldp.c, lldp_private_8021_print.
fn lldp_private_8021_print(ndo: &mut Netdissect, t: &[u8], tlv_len: u16) -> Result<bool, Stop> {
    if tlv_len < 4 {
        return Ok(false);
    }
    match subtype_print(ndo, t, LLDP_8021_SUBTYPE_VALUES)? {
        LLDP_PRIVATE_8021_SUBTYPE_PORT_VLAN_ID => {
            if tlv_len < 6 {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    port vlan id (PVID): {}", get_be_u16(t, 4)?)?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_VLAN_ID => {
            if tlv_len < 7 {
                return Ok(false);
            }
            let ppvid = get_be_u16(t, 5)?;
            let flags = get_u8(t, 4)?;
            nd_print!(
                ndo,
                "\n\t    port and protocol vlan id (PPVID): {ppvid}, flags [{}] (0x{flags:02x})",
                bittok2str_or(LLDP_8021_PORT_PROTOCOL_ID_VALUES, u32::from(flags), "none")
            )?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_VLAN_NAME => {
            if tlv_len < 6 {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    vlan id (VID): {}", get_be_u16(t, 4)?)?;
            if tlv_len < 7 {
                return Ok(false);
            }
            let sublen = get_u8(t, 6)?;
            if tlv_len < 7 + u16::from(sublen) {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    vlan name: ")?;
            nd_printjnp(ndo, t, 7, sublen.into())?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_IDENTITY => {
            if tlv_len < 5 {
                return Ok(false);
            }
            let sublen = get_u8(t, 4)?;
            if tlv_len < 5 + u16::from(sublen) {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    protocol identity: ")?;
            nd_printjnp(ndo, t, 5, sublen.into())?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_LINKAGGR => {
            if tlv_len < 9 {
                return Ok(false);
            }
            linkaggr_print(ndo, t)?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION => {
            if tlv_len < LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION_LENGTH {
                return Ok(false);
            }
            let tval = get_u8(t, 4)?;
            nd_print!(ndo, "\n\t    Pre-Priority CNPV Indicator")?;
            priority_bits_print(ndo, tval)?;
            let tval = get_u8(t, 5)?;
            nd_print!(ndo, "\n\t    Pre-Priority Ready Indicator")?;
            priority_bits_print(ndo, tval)?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION => {
            if tlv_len < LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION_LENGTH {
                return Ok(false);
            }
            let tval = get_u8(t, 4)?;
            // The mask of CBS is 0x02 in the original.
            nd_print!(
                ndo,
                "\n\t    Willing:{}, CBS:{}, RES:{}, Max TCs:{}",
                tval >> 7,
                (tval >> 6) & 0x02,
                (tval >> 3) & 0x07,
                tval & 0x07
            )?;
            ets_tables_print(ndo, t)?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION => {
            if tlv_len < LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION_LENGTH {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    RES: {}", get_u8(t, 4)?)?;
            ets_tables_print(ndo, t)?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION => {
            if tlv_len < LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION_LENGTH {
                return Ok(false);
            }
            let tval = get_u8(t, 4)?;
            nd_print!(
                ndo,
                "\n\t    Willing: {}, MBC: {}, RES: {}, PFC cap:{} ",
                tval >> 7,
                (tval >> 6) & 0x01,
                (tval >> 4) & 0x03,
                tval & 0x0f
            )?;
            nd_print!(ndo, "\n\t    PFC Enable")?;
            let tval = get_u8(t, 5)?;
            priority_bits_print(ndo, tval)?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY => {
            if tlv_len < LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY_MIN_LENGTH {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    RES: {}", get_u8(t, 4)?)?;
            if tlv_len <= LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY_MIN_LENGTH {
                return Ok(false);
            }
            // The table has entries of 3 bytes.
            let sublen = usize::from(tlv_len - 5);
            if sublen % 3 != 0 {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    Application Priority Table")?;
            for i in (0..sublen).step_by(3) {
                let tval = get_u8(t, i + 5)?;
                nd_print!(
                    ndo,
                    "\n\t      Priority: {}, RES: {}, Sel: {}, Protocol ID: {}",
                    tval >> 5,
                    (tval >> 3) & 0x03,
                    tval & 0x07,
                    get_be_u16(t, i + 6)?
                )?;
            }
        }
        LLDP_PRIVATE_8021_SUBTYPE_EVB => {
            if tlv_len < LLDP_PRIVATE_8021_SUBTYPE_EVB_LENGTH {
                return Ok(false);
            }
            evb_print(ndo, t)?;
        }
        LLDP_PRIVATE_8021_SUBTYPE_CDCP => {
            if tlv_len < LLDP_PRIVATE_8021_SUBTYPE_CDCP_MIN_LENGTH {
                return Ok(false);
            }
            let tval = get_u8(t, 4)?;
            nd_print!(
                ndo,
                "\n\t    Role: {}, RES: {}, Scomp: {} ",
                tval >> 7,
                (tval >> 4) & 0x07,
                (tval >> 3) & 0x01
            )?;
            nd_print!(ndo, "ChnCap: {}", get_be_u16(t, 6)? & 0x0fff)?;
            // The channels have entries of 3 bytes.
            let sublen = usize::from(tlv_len - 8);
            if sublen % 3 != 0 {
                return Ok(false);
            }
            for i in (0..sublen).step_by(3) {
                let tval = get_be_u24(t, i + 8)?;
                nd_print!(
                    ndo,
                    "\n\t    SCID: {}, SVID: {}",
                    tval >> 12,
                    tval & 0x000fff
                )?;
            }
        }
        _ => return Ok(true),
    }
    Ok(false)
}

/// The link aggregation subtype of both IEEE extensions.
fn linkaggr_print(ndo: &mut Netdissect, t: &[u8]) -> PrintResult {
    let status = get_u8(t, 4)?;
    let port_id = get_be_u32(t, 5)?;
    nd_print!(
        ndo,
        "\n\t    aggregation status [{}], aggregation port ID {port_id}",
        bittok2str_or(LLDP_AGGREGATION_VALUES, u32::from(status), "none")
    )
}

/// The EVB subtype of the IEEE 802.1 extensions.
fn evb_print(ndo: &mut Netdissect, t: &[u8]) -> PrintResult {
    nd_print!(ndo, "\n\t    EVB Bridge Status")?;
    let tval = get_u8(t, 4)?;
    nd_print!(
        ndo,
        "\n\t      RES: {}, BGID: {}, RRCAP: {}, RRCTR: {}",
        tval >> 3,
        (tval >> 2) & 0x01,
        (tval >> 1) & 0x01,
        tval & 0x01
    )?;
    nd_print!(ndo, "\n\t    EVB Station Status")?;
    let tval = get_u8(t, 5)?;
    nd_print!(
        ndo,
        "\n\t      RES: {}, SGID: {}, RRREQ: {},RRSTAT: {}",
        tval >> 4,
        (tval >> 3) & 0x01,
        (tval >> 2) & 0x01,
        tval & 0x03
    )?;
    let tval = get_u8(t, 6)?;
    nd_print!(ndo, "\n\t    R: {}, RTE: {}, ", tval >> 5, tval & 0x1f)?;
    let tval = get_u8(t, 7)?;
    nd_print!(
        ndo,
        "EVB Mode: {} [{}]",
        tok2str(LLDP_EVB_MODE_VALUES, u32::from(tval >> 6)).unwrap_or("unknown"),
        tval >> 6
    )?;
    nd_print!(
        ndo,
        "\n\t    ROL: {}, RWD: {}, ",
        (tval >> 5) & 0x01,
        tval & 0x1f
    )?;
    let tval = get_u8(t, 8)?;
    nd_print!(
        ndo,
        "RES: {}, ROL: {}, RKA: {}",
        tval >> 6,
        (tval >> 5) & 0x01,
        tval & 0x1f
    )
}

/// Prints the IEEE 802.3 extensions of 802.3bc and returns whether the TLV
/// needs a dump. print-lldp.c, lldp_private_8023_print.
fn lldp_private_8023_print(ndo: &mut Netdissect, t: &[u8], tlv_len: u16) -> Result<bool, Stop> {
    if tlv_len < 4 {
        return Ok(false);
    }
    match subtype_print(ndo, t, LLDP_8023_SUBTYPE_VALUES)? {
        LLDP_PRIVATE_8023_SUBTYPE_MACPHY => {
            if tlv_len < 9 {
                return Ok(false);
            }
            let autoneg = get_u8(t, 4)?;
            nd_print!(
                ndo,
                "\n\t    autonegotiation [{}] (0x{autoneg:02x})",
                bittok2str_or(LLDP_8023_AUTONEGOTIATION_VALUES, u32::from(autoneg), "none")
            )?;
            let pmd = get_be_u16(t, 5)?;
            nd_print!(
                ndo,
                "\n\t    PMD autoneg capability [{}] (0x{pmd:04x})",
                bittok2str_or(LLDP_PMD_CAPABILITY_VALUES, u32::from(pmd), "unknown")
            )?;
            let mau = get_be_u16(t, 7)?;
            nd_print!(
                ndo,
                "\n\t    MAU type {} (0x{mau:04x})",
                tok2str(LLDP_MAU_TYPES_VALUES, u32::from(mau)).unwrap_or("unknown")
            )?;
        }
        LLDP_PRIVATE_8023_SUBTYPE_MDIPOWER => {
            if tlv_len < 7 {
                return Ok(false);
            }
            let support = get_u8(t, 4)?;
            let pairs = get_u8(t, 5)?;
            let class = get_u8(t, 6)?;
            nd_print!(
                ndo,
                "\n\t    MDI power support [{}], power pair {}, power class {}",
                bittok2str_or(LLDP_MDI_VALUES, u32::from(support), "none"),
                tok2str(LLDP_MDI_POWER_PAIRS_VALUES, u32::from(pairs)).unwrap_or("unknown"),
                tok2str(LLDP_MDI_POWER_CLASS_VALUES, u32::from(class)).unwrap_or("unknown")
            )?;
        }
        LLDP_PRIVATE_8023_SUBTYPE_LINKAGGR => {
            if tlv_len < 9 {
                return Ok(false);
            }
            linkaggr_print(ndo, t)?;
        }
        LLDP_PRIVATE_8023_SUBTYPE_MTU => {
            if tlv_len < 6 {
                return Ok(false);
            }
            nd_print!(ndo, "\n\t    MTU size {}", get_be_u16(t, 4)?)?;
        }
        _ => return Ok(true),
    }
    Ok(false)
}

/// The resolution and the 34 bits of a latitude or longitude at `offset`.
/// print-lldp.c, lldp_extract_latlon.
fn lldp_extract_latlon(t: &[u8], offset: usize) -> Result<(u8, u64), Stop> {
    let first = get_u8(t, offset)?;
    let latlon = u64::from(first & 0x3) << 32 | u64::from(get_be_u32(t, offset + 1)?);
    Ok((first >> 2, latlon))
}

/// Prints the objects of the IANA OUI 00-00-5e and returns whether the TLV
/// needs a dump. print-lldp.c, lldp_private_iana_print.
fn lldp_private_iana_print(ndo: &mut Netdissect, t: &[u8], tlv_len: u16) -> Result<bool, Stop> {
    if tlv_len < 8 {
        return Ok(false);
    }
    match subtype_print(ndo, t, LLDP_IANA_SUBTYPE_VALUES)? {
        LLDP_IANA_SUBTYPE_MUDURL => {
            nd_print!(ndo, "\n\t  MUD-URL=")?;
            nd_printn(ndo, t, 4, u32::from(tlv_len - 4))?;
            Ok(false)
        }
        _ => Ok(true),
    }
}

/// Prints the location identification of the TIA extensions and returns
/// whether the TLV needs a dump. print-lldp.c, lldp_private_tia_print.
fn tia_location_print(ndo: &mut Netdissect, t: &[u8], tlv_len: u16) -> Result<bool, Stop> {
    if tlv_len < 5 {
        return Ok(false);
    }
    let location_format = get_u8(t, 4)?;
    nd_print!(
        ndo,
        "\n\t    Location data format {} (0x{location_format:02x})",
        tok2str(
            LLDP_TIA_LOCATION_DATA_FORMAT_VALUES,
            u32::from(location_format)
        )
        .unwrap_or("unknown")
    )?;
    match u32::from(location_format) {
        LLDP_TIA_LOCATION_DATA_FORMAT_COORDINATE_BASED => {
            if tlv_len < 21 {
                return Ok(false);
            }
            let (resolution, latitude) = lldp_extract_latlon(t, 5)?;
            nd_print!(
                ndo,
                "\n\t    Latitude resolution {resolution}, latitude value {latitude}"
            )?;
            let (resolution, longitude) = lldp_extract_latlon(t, 10)?;
            nd_print!(
                ndo,
                "\n\t    Longitude resolution {resolution}, longitude value {longitude}"
            )?;
            let altitude_type = get_u8(t, 15)? >> 4;
            nd_print!(
                ndo,
                "\n\t    Altitude type {} ({altitude_type})",
                tok2str(
                    LLDP_TIA_LOCATION_ALTITUDE_TYPE_VALUES,
                    u32::from(altitude_type)
                )
                .unwrap_or("unknown")
            )?;
            let resolution = (get_be_u16(t, 15)? >> 6) & 0x3f;
            let altitude = get_be_u32(t, 16)? & 0x3fff_ffff;
            nd_print!(
                ndo,
                "\n\t    Altitude resolution {resolution}, altitude value 0x{altitude:x}"
            )?;
            let datum = get_u8(t, 20)?;
            nd_print!(
                ndo,
                "\n\t    Datum {} (0x{datum:02x})",
                tok2str(LLDP_TIA_LOCATION_DATUM_TYPE_VALUES, u32::from(datum)).unwrap_or("unknown")
            )?;
        }
        LLDP_TIA_LOCATION_DATA_FORMAT_CIVIC_ADDRESS => {
            if tlv_len < 6 {
                return Ok(false);
            }
            let lci_len = get_u8(t, 5)?;
            if lci_len < 3 || tlv_len < 7 + u16::from(lci_len) {
                return Ok(false);
            }
            let what = get_u8(t, 6)?;
            nd_print!(
                ndo,
                "\n\t    LCI length {lci_len}, LCI what {} (0x{what:02x}), Country-code ",
                tok2str(LLDP_TIA_LOCATION_LCI_WHAT_VALUES, u32::from(what)).unwrap_or("unknown")
            )?;
            nd_printjnp(ndo, t, 7, 2)?;

            // The civic address elements follow the country code.
            let mut lci_len = lci_len - 3;
            let mut tptr = 9;
            while lci_len > 0 {
                if lci_len < 2 {
                    return Ok(false);
                }
                let ca_type = get_u8(t, tptr)?;
                let ca_len = get_u8(t, tptr + 1)?;
                tptr += 2;
                lci_len -= 2;
                nd_print!(
                    ndo,
                    "\n\t      CA type '{}' ({ca_type}), length {ca_len}: ",
                    tok2str(LLDP_TIA_LOCATION_LCI_CATYPE_VALUES, u32::from(ca_type))
                        .unwrap_or("unknown")
                )?;
                if ca_type == 0 || ca_len == 0 || lci_len < ca_len {
                    return Ok(false);
                }
                nd_printjnp(ndo, t, tptr, ca_len.into())?;
                tptr += usize::from(ca_len);
                lci_len -= ca_len;
            }
        }
        LLDP_TIA_LOCATION_DATA_FORMAT_ECS_ELIN => {
            nd_print!(ndo, "\n\t    ECS ELIN id ")?;
            nd_printjnp(ndo, t, 5, u32::from(tlv_len - 5))?;
        }
        _ => {
            nd_print!(ndo, "\n\t    Location ID ")?;
            print_unknown_data(ndo, t, 5, "\n\t      ", u32::from(tlv_len - 5))?;
        }
    }
    Ok(false)
}

/// Prints the TIA extensions and returns whether the TLV needs a dump.
/// print-lldp.c, lldp_private_tia_print.
fn lldp_private_tia_print(ndo: &mut Netdissect, t: &[u8], tlv_len: u16) -> Result<bool, Stop> {
    if tlv_len < 4 {
        return Ok(false);
    }
    match subtype_print(ndo, t, LLDP_TIA_SUBTYPE_VALUES)? {
        LLDP_PRIVATE_TIA_SUBTYPE_CAPABILITIES => {
            if tlv_len < 7 {
                return Ok(false);
            }
            let capabilities = get_be_u16(t, 4)?;
            nd_print!(
                ndo,
                "\n\t    Media capabilities [{}] (0x{capabilities:04x})",
                bittok2str_or(
                    LLDP_TIA_CAPABILITIES_VALUES,
                    u32::from(capabilities),
                    "none"
                )
            )?;
            let device_type = get_u8(t, 6)?;
            nd_print!(
                ndo,
                "\n\t    Device type [{}] (0x{device_type:02x})",
                tok2str(LLDP_TIA_DEVICE_TYPE_VALUES, u32::from(device_type)).unwrap_or("unknown")
            )?;
        }
        LLDP_PRIVATE_TIA_SUBTYPE_NETWORK_POLICY => {
            if tlv_len < 8 {
                return Ok(false);
            }
            let application = get_u8(t, 4)?;
            nd_print!(
                ndo,
                "\n\t    Application type [{}] (0x{application:02x})",
                tok2str(LLDP_TIA_APPLICATION_TYPE_VALUES, u32::from(application)).unwrap_or("none")
            )?;
            let flags = get_u8(t, 5)?;
            nd_print!(
                ndo,
                ", Flags [{}]",
                bittok2str_or(
                    LLDP_TIA_NETWORK_POLICY_BITS_VALUES,
                    u32::from(flags),
                    "none"
                )
            )?;
            nd_print!(ndo, "\n\t    Vlan id {}", (get_be_u16(t, 5)? & 0x1ffe) >> 1)?;
            let priority = get_be_u16(t, 6)?;
            nd_print!(ndo, ", L2 priority {}", (priority & 0x01ff) >> 6)?;
            nd_print!(ndo, ", DSCP value {}", priority & 0x003f)?;
        }
        LLDP_PRIVATE_TIA_SUBTYPE_LOCAL_ID => return tia_location_print(ndo, t, tlv_len),
        LLDP_PRIVATE_TIA_SUBTYPE_EXTENDED_POWER_MDI => {
            if tlv_len < 7 {
                return Ok(false);
            }
            let power = get_u8(t, 4)?;
            // The original masks with `0xC0 >> 6`, which is 3.
            nd_print!(
                ndo,
                "\n\t    Power type [{}]",
                if power & 0x03 != 0 {
                    "PD device"
                } else {
                    "PSE device"
                }
            )?;
            nd_print!(
                ndo,
                ", Power source [{}]",
                tok2str(LLDP_TIA_POWER_SOURCE_VALUES, u32::from((power & 0x30) >> 4))
                    .unwrap_or("none")
            )?;
            nd_print!(
                ndo,
                "\n\t    Power priority [{}] (0x{:02x})",
                tok2str(LLDP_TIA_POWER_PRIORITY_VALUES, u32::from(power & 0x0f)).unwrap_or("none"),
                power & 0x0f
            )?;
            let power_val = get_be_u16(t, 5)?;
            if power_val < LLDP_TIA_POWER_VAL_MAX {
                // A float divided like in the original, then printed as a double.
                let watts = f64::from(f32::from(power_val) / 10.0);
                nd_print!(ndo, ", Power {} Watts", printf_fixed(watts, 1))?;
            } else {
                nd_print!(ndo, ", Power {power_val} (Reserved)")?;
            }
        }
        subtype @ LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_HARDWARE_REV
            ..=LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_ASSET_ID => {
            nd_print!(
                ndo,
                "\n\t  {} ",
                tok2str(LLDP_TIA_INVENTORY_VALUES, subtype).unwrap_or("unknown")
            )?;
            nd_printjnp(ndo, t, 4, u32::from(tlv_len - 4))?;
        }
        _ => return Ok(true),
    }
    Ok(false)
}

/// The versions, the info block and the subtype of a DCBX TLV, from
/// `Max_Version` on. A control TLV has the versions only.
fn dcbx_versions_print(ndo: &mut Netdissect, t: &[u8], feature: bool) -> PrintResult {
    nd_print!(ndo, "\n\t      Oper_Version: {}", get_u8(t, 0)?)?;
    nd_print!(ndo, "\n\t      Max_Version: {}", get_u8(t, 1)?)?;
    if !feature {
        return Ok(());
    }
    let tval = get_u8(t, 2)?;
    nd_print!(ndo, "\n\t      Info block(0x{tval:02X}): ")?;
    nd_print!(
        ndo,
        "Enable bit: {}, Willing bit: {}, Error Bit: {}",
        u8::from(tval & 0x80 != 0),
        u8::from(tval & 0x40 != 0),
        u8::from(tval & 0x20 != 0)
    )?;
    nd_print!(ndo, "\n\t      SubType: {}", get_u8(t, 3)?)
}

/// Prints one DCBX TLV of `tlv_len` bytes and returns whether it needs a
/// dump, or `None` where the original ends the list.
fn dcbx_tlv_print(
    ndo: &mut Netdissect,
    t: &[u8],
    tlv_type: u16,
    tlv_len: u16,
) -> Result<Option<bool>, Stop> {
    match tlv_type {
        LLDP_DCBX_CONTROL_TLV => {
            if tlv_len < 10 {
                return Ok(None);
            }
            nd_print!(
                ndo,
                "\n\t    Control - Protocol Control (type 0x{LLDP_DCBX_CONTROL_TLV:x}, length {tlv_len})"
            )?;
            dcbx_versions_print(ndo, t, false)?;
            nd_print!(ndo, "\n\t      Sequence Number: {}", get_be_u32(t, 2)?)?;
            nd_print!(
                ndo,
                "\n\t      Acknowledgement Number: {}",
                get_be_u32(t, 6)?
            )?;
        }
        LLDP_DCBX_PRIORITY_GROUPS_TLV => {
            if tlv_len < 17 {
                return Ok(None);
            }
            nd_print!(
                ndo,
                "\n\t    Feature - Priority Group (type 0x{LLDP_DCBX_PRIORITY_GROUPS_TLV:x}, length {tlv_len})"
            )?;
            dcbx_versions_print(ndo, t, true)?;
            nd_print!(ndo, "\n\t      Priority Allocation")?;
            // Eight priority group IDs of 4 bits.
            let pgval = get_be_u32(t, 4)?;
            for i in 0..8 {
                nd_print!(
                    ndo,
                    "\n\t          PgId_{i}: {}",
                    (pgval >> (28 - 4 * i)) & 0xf
                )?;
            }
            nd_print!(ndo, "\n\t      Priority Group Allocation")?;
            for i in 0..8 {
                nd_print!(
                    ndo,
                    "\n\t          Pg percentage[{i}]: {}",
                    get_u8(t, 8 + i)?
                )?;
            }
            nd_print!(ndo, "\n\t      NumTCsSupported: {}", get_u8(t, 16)?)?;
        }
        LLDP_DCBX_PRIORITY_FLOW_CONTROL_TLV => {
            if tlv_len < 6 {
                return Ok(None);
            }
            nd_print!(
                ndo,
                "\n\t    Feature - Priority Flow Control (type 0x{LLDP_DCBX_PRIORITY_FLOW_CONTROL_TLV:x}, length {tlv_len})"
            )?;
            dcbx_versions_print(ndo, t, true)?;
            let tval = get_u8(t, 4)?;
            nd_print!(ndo, "\n\t      PFC Config (0x{tval:02X})")?;
            for i in 0..8 {
                let state = if tval & (1 << i) != 0 {
                    "Enabled"
                } else {
                    "Disabled"
                };
                nd_print!(ndo, "\n\t          Priority Bit {i}: {state}")?;
            }
            nd_print!(ndo, "\n\t      NumTCPFCSupported: {}", get_u8(t, 5)?)?;
        }
        LLDP_DCBX_APPLICATION_TLV => {
            if tlv_len < 4 {
                return Ok(None);
            }
            nd_print!(
                ndo,
                "\n\t    Feature - Application (type 0x{LLDP_DCBX_APPLICATION_TLV:x}, length {tlv_len})"
            )?;
            dcbx_versions_print(ndo, t, true)?;
            // Application values of 6 bytes follow.
            let mut tval = tlv_len - 4;
            let mut mptr = 4;
            while tval >= 6 {
                nd_print!(ndo, "\n\t      Application Value")?;
                nd_print!(
                    ndo,
                    "\n\t          Application Protocol ID: 0x{:04x}",
                    get_be_u16(t, mptr)?
                )?;
                let uval = get_be_u24(t, mptr + 2)?;
                nd_print!(
                    ndo,
                    "\n\t          SF (0x{:x}) Application Protocol ID is {}",
                    uval >> 22,
                    if uval >> 22 != 0 {
                        "Socket Number"
                    } else {
                        "L2 EtherType"
                    }
                )?;
                nd_print!(ndo, "\n\t          OUI: 0x{:06x}", uval & 0x3f_ffff)?;
                nd_print!(
                    ndo,
                    "\n\t          User Priority Map: 0x{:02x}",
                    get_u8(t, mptr + 5)?
                )?;
                tval -= 6;
                mptr += 6;
            }
        }
        _ => return Ok(Some(true)),
    }
    Ok(Some(false))
}

/// Prints the DCBX fields of version 1.01 and returns whether the TLV
/// needs a dump. print-lldp.c, lldp_private_dcbx_print.
fn lldp_private_dcbx_print(ndo: &mut Netdissect, p: &[u8], len: u16) -> Result<bool, Stop> {
    if len < 4 {
        return Ok(false);
    }
    let subtype = subtype_print(ndo, p, LLDP_DCBX_SUBTYPE_VALUES)?;
    // The old version is passed over.
    if subtype == LLDP_DCBX_SUBTYPE_1 {
        return Ok(true);
    }

    let mut hexdump = false;
    let mut tptr = 4;
    let mut tlen = len - 4;
    while tlen >= 2 {
        // The checks of the trunc label return the dump flag of the last
        // TLV. The TLV around the list is checked already, so they only
        // guard against a wrong length.
        let Ok(tlv) = get_be_u16(p, tptr) else {
            return Ok(hexdump);
        };
        let tlv_type = tlv >> 9;
        let tlv_len = tlv & 0x01ff;
        tlen -= 2;
        tptr += 2;

        // The loop check.
        if tlv_type == 0 || tlv_len == 0 {
            return Ok(false);
        }
        // A TLV past the data of the TLV around it ends the list. The
        // original resets the flag before it.
        if tlen < tlv_len || tcheck_len(p, tptr, tlv_len.into()).is_err() {
            return Ok(false);
        }
        let Some(dump) = dcbx_tlv_print(ndo, after(p, tptr), tlv_type, tlv_len)? else {
            return Ok(false);
        };
        hexdump = dump;
        if ndo.vflag > 1 || (ndo.vflag != 0 && hexdump) {
            print_unknown_data(ndo, p, tptr, "\n\t    ", tlv_len.into())?;
        }
        tlen -= tlv_len;
        tptr += usize::from(tlv_len);
    }
    Ok(hexdump)
}

/// The text of a network address of `len` bytes, or `None` where it is too
/// short. print-lldp.c, lldp_network_addr_print.
fn lldp_network_addr_print(ndo: &Netdissect, t: &[u8], len: u16) -> Result<Option<String>, Stop> {
    if len < 1 {
        return Ok(None);
    }
    let len = usize::from(len - 1);
    let af = get_u8(t, 0)?;
    let af_name = tok2str(AF_VALUES, u16::from(af)).unwrap_or("Unknown");
    let address = match u16::from(af) {
        AFNUM_INET if len < 4 => return Ok(None),
        AFNUM_INET => get_ipaddr_string(ndo, t, 1)?,
        AFNUM_INET6 if len < 16 => return Ok(None),
        AFNUM_INET6 => get_ip6addr_string(ndo, t, 1)?,
        AFNUM_802 if len < MAC_ADDR_LEN => return Ok(None),
        AFNUM_802 => get_etheraddr_string(ndo, t, 1)?,
        _ => return Ok(Some(format!("AFI {af_name} ({af}), no AF printer !"))),
    };
    Ok(Some(format!("AFI {af_name} ({af}): {address}")))
}

/// Prints a management address TLV and returns false where it is too
/// short. print-lldp.c, lldp_mgmt_addr_tlv_print.
fn lldp_mgmt_addr_tlv_print(ndo: &mut Netdissect, t: &[u8], len: u16) -> Result<bool, Stop> {
    let mut tlen = len;
    if tlen < 1 {
        return Ok(false);
    }
    let mgmt_addr_len = get_u8(t, 0)?;
    let mut tptr = 1;
    tlen -= 1;
    if tlen < u16::from(mgmt_addr_len) {
        return Ok(false);
    }
    let Some(mgmt_addr) = lldp_network_addr_print(ndo, after(t, tptr), mgmt_addr_len.into())?
    else {
        return Ok(false);
    };
    nd_print!(
        ndo,
        "\n\t  Management Address length {mgmt_addr_len}, {mgmt_addr}"
    )?;
    tptr += usize::from(mgmt_addr_len);
    tlen -= u16::from(mgmt_addr_len);

    if tlen < LLDP_INTF_NUM_LEN {
        return Ok(false);
    }
    let intf_num_subtype = get_u8(t, tptr)?;
    let intf_num = get_be_u32(t, tptr + 1)?;
    nd_print!(
        ndo,
        "\n\t  {} Interface Numbering ({intf_num_subtype}): {intf_num}",
        tok2str(LLDP_INTF_NUMB_SUBTYPE_VALUES, u32::from(intf_num_subtype)).unwrap_or("Unknown")
    )?;
    tptr += usize::from(LLDP_INTF_NUM_LEN);
    tlen -= LLDP_INTF_NUM_LEN;

    // The OID is optional.
    if tlen != 0 {
        let oid_len = get_u8(t, tptr)?;
        if tlen < 1 + u16::from(oid_len) {
            return Ok(false);
        }
        if oid_len != 0 {
            nd_print!(ndo, "\n\t  OID length {oid_len}")?;
            nd_printjnp(ndo, t, tptr + 1, oid_len.into())?;
        }
    }
    Ok(true)
}

/// Prints a chassis or port ID with -v and returns whether it needs a
/// dump. The subtypes `mac` and `network` name addresses, the other
/// subtypes of `table` strings.
fn id_print(
    ndo: &mut Netdissect,
    t: &[u8],
    tlv_len: u16,
    table: &[(u32, &'static str)],
    mac: u32,
    network: u32,
) -> Result<bool, Goto> {
    if tlv_len < 2 {
        return Err(Goto::Trunc);
    }
    let subtype = u32::from(get_u8(t, 0)?);
    nd_print!(
        ndo,
        "\n\t  Subtype {} ({subtype}): ",
        tok2str(table, subtype).unwrap_or("Unknown")
    )?;
    if subtype == mac {
        if tlv_len < 1 + 6 {
            return Err(Goto::Trunc);
        }
        let address = get_etheraddr_string(ndo, t, 1)?;
        nd_print!(ndo, "{address}")?;
    } else if subtype == network {
        let Some(address) = lldp_network_addr_print(ndo, after(t, 1), tlv_len - 1)? else {
            return Err(Goto::Trunc);
        };
        nd_print!(ndo, "{address}")?;
    } else if tok2str(table, subtype).is_some() {
        nd_printjnp(ndo, t, 1, u32::from(tlv_len - 1))?;
    } else {
        return Ok(true);
    }
    Ok(false)
}

/// Prints the value of a TLV of `tlv_len` bytes and returns whether it
/// needs a dump. print-lldp.c, lldp_print.
fn lldp_tlv_print(
    ndo: &mut Netdissect,
    t: &[u8],
    tlv_type: u32,
    tlv_len: u16,
) -> Result<bool, Goto> {
    let verbose = ndo.vflag != 0;
    match tlv_type {
        LLDP_CHASSIS_ID_TLV if verbose => id_print(
            ndo,
            t,
            tlv_len,
            LLDP_CHASSIS_SUBTYPE_VALUES,
            LLDP_CHASSIS_MAC_ADDR_SUBTYPE,
            LLDP_CHASSIS_NETWORK_ADDR_SUBTYPE,
        ),
        LLDP_PORT_ID_TLV if verbose => id_print(
            ndo,
            t,
            tlv_len,
            LLDP_PORT_SUBTYPE_VALUES,
            LLDP_PORT_MAC_ADDR_SUBTYPE,
            LLDP_PORT_NETWORK_ADDR_SUBTYPE,
        ),
        LLDP_TTL_TLV if verbose => {
            if tlv_len < 2 {
                return Err(Goto::Trunc);
            }
            nd_print!(ndo, ": TTL {}s", get_be_u16(t, 0)?)?;
            Ok(false)
        }
        LLDP_PORT_DESCR_TLV if verbose => {
            nd_print!(ndo, ": ")?;
            nd_printjnp(ndo, t, 0, tlv_len.into())?;
            Ok(false)
        }
        // The system name prints without -v too, like in the CDP printer.
        LLDP_SYSTEM_NAME_TLV => {
            nd_print!(ndo, ": ")?;
            nd_printjnp(ndo, t, 0, tlv_len.into())?;
            Ok(false)
        }
        LLDP_SYSTEM_DESCR_TLV if verbose => {
            nd_print!(ndo, "\n\t  ")?;
            nd_printjnp(ndo, t, 0, tlv_len.into())?;
            Ok(false)
        }
        LLDP_SYSTEM_CAP_TLV if verbose => {
            if tlv_len < 4 {
                return Err(Goto::Trunc);
            }
            let cap = get_be_u16(t, 0)?;
            let ena_cap = get_be_u16(t, 2)?;
            nd_print!(
                ndo,
                "\n\t  System  Capabilities [{}] (0x{cap:04x})",
                bittok2str_or(LLDP_CAP_VALUES, u32::from(cap), "none")
            )?;
            nd_print!(
                ndo,
                "\n\t  Enabled Capabilities [{}] (0x{ena_cap:04x})",
                bittok2str_or(LLDP_CAP_VALUES, u32::from(ena_cap), "none")
            )?;
            Ok(false)
        }
        LLDP_MGMT_ADDR_TLV if verbose => {
            if !lldp_mgmt_addr_tlv_print(ndo, t, tlv_len)? {
                return Err(Goto::Trunc);
            }
            Ok(false)
        }
        LLDP_PRIVATE_TLV if verbose => {
            if tlv_len < 3 {
                return Err(Goto::Trunc);
            }
            let oui = get_be_u24(t, 0)?;
            nd_print!(
                ndo,
                ": OUI {} (0x{oui:06x})",
                tok2str(OUI_VALUES, oui).unwrap_or("Unknown")
            )?;
            match oui {
                OUI_IEEE_8021_PRIVATE => Ok(lldp_private_8021_print(ndo, t, tlv_len)?),
                OUI_IEEE_8023_PRIVATE => Ok(lldp_private_8023_print(ndo, t, tlv_len)?),
                OUI_IANA => Ok(lldp_private_iana_print(ndo, t, tlv_len)?),
                OUI_TIA => Ok(lldp_private_tia_print(ndo, t, tlv_len)?),
                OUI_DCBX => Ok(lldp_private_dcbx_print(ndo, t, tlv_len)?),
                _ => Ok(true),
            }
        }
        LLDP_CHASSIS_ID_TLV
        | LLDP_PORT_ID_TLV
        | LLDP_TTL_TLV
        | LLDP_PORT_DESCR_TLV
        | LLDP_SYSTEM_DESCR_TLV
        | LLDP_SYSTEM_CAP_TLV
        | LLDP_MGMT_ADDR_TLV
        | LLDP_PRIVATE_TLV => Ok(false),
        _ => Ok(true),
    }
}

/// Prints an LLDP frame of `len` bytes. print-lldp.c, lldp_print.
pub fn lldp_print(ndo: &mut Netdissect, bp: &[u8], len: u32) -> PrintResult {
    ndo.protocol = "lldp";
    let mut tptr = 0;
    let mut tlen = len;
    nd_print!(ndo, "LLDP, length {len}")?;
    // A short TLV or a TLV past the capture ends the frame with the
    // marker, and the printer that called this one goes on.
    trunc_here(ndo, |ndo| {
        while tlen >= 2 {
            // ND_TCHECK_LEN goes to the label, which keeps the link-layer
            // header out of the dump of `-x`.
            tcheck(bp, tptr, 2)?;
            let tlv = get_be_u16(bp, tptr)?;
            let tlv_type = u32::from(tlv >> 9);
            let tlv_len = tlv & 0x01ff;
            tlen -= 2;
            tptr += 2;

            if ndo.vflag != 0 {
                nd_print!(
                    ndo,
                    "\n\t{} TLV ({tlv_type}), length {tlv_len}",
                    tok2str(LLDP_TLV_VALUES, tlv_type).unwrap_or("Unknown")
                )?;
            }
            // The check against an endless loop.
            if tlv_type == 0 || tlv_len == 0 {
                break;
            }
            tcheck(bp, tptr, tlv_len.into())?;
            if tlen < u32::from(tlv_len) {
                return Err(Goto::Trunc);
            }

            let hexdump = lldp_tlv_print(ndo, after(bp, tptr), tlv_type, tlv_len)?;
            if ndo.vflag > 1 || (ndo.vflag != 0 && hexdump) {
                print_unknown_data(ndo, bp, tptr, "\n\t  ", tlv_len.into())?;
            }
            tlen -= u32::from(tlv_len);
            tptr += usize::from(tlv_len);
        }
        Ok(())
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, values};
    use crate::util_print::nd_print_trunc;

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-lldp.c");
        let defines = c_defines(&source);
        let constants: [(&str, u64); 50] = [
            ("LLDP_CHASSIS_ID_TLV", LLDP_CHASSIS_ID_TLV.into()),
            ("LLDP_PORT_ID_TLV", LLDP_PORT_ID_TLV.into()),
            ("LLDP_TTL_TLV", LLDP_TTL_TLV.into()),
            ("LLDP_PORT_DESCR_TLV", LLDP_PORT_DESCR_TLV.into()),
            ("LLDP_SYSTEM_NAME_TLV", LLDP_SYSTEM_NAME_TLV.into()),
            ("LLDP_SYSTEM_DESCR_TLV", LLDP_SYSTEM_DESCR_TLV.into()),
            ("LLDP_SYSTEM_CAP_TLV", LLDP_SYSTEM_CAP_TLV.into()),
            ("LLDP_MGMT_ADDR_TLV", LLDP_MGMT_ADDR_TLV.into()),
            ("LLDP_PRIVATE_TLV", LLDP_PRIVATE_TLV.into()),
            (
                "LLDP_CHASSIS_MAC_ADDR_SUBTYPE",
                LLDP_CHASSIS_MAC_ADDR_SUBTYPE.into(),
            ),
            (
                "LLDP_CHASSIS_NETWORK_ADDR_SUBTYPE",
                LLDP_CHASSIS_NETWORK_ADDR_SUBTYPE.into(),
            ),
            (
                "LLDP_PORT_MAC_ADDR_SUBTYPE",
                LLDP_PORT_MAC_ADDR_SUBTYPE.into(),
            ),
            (
                "LLDP_PORT_NETWORK_ADDR_SUBTYPE",
                LLDP_PORT_NETWORK_ADDR_SUBTYPE.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_PORT_VLAN_ID",
                LLDP_PRIVATE_8021_SUBTYPE_PORT_VLAN_ID.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_VLAN_ID",
                LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_VLAN_ID.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_VLAN_NAME",
                LLDP_PRIVATE_8021_SUBTYPE_VLAN_NAME.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_IDENTITY",
                LLDP_PRIVATE_8021_SUBTYPE_PROTOCOL_IDENTITY.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_LINKAGGR",
                LLDP_PRIVATE_8021_SUBTYPE_LINKAGGR.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION",
                LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION",
                LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION",
                LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION",
                LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY",
                LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_EVB",
                LLDP_PRIVATE_8021_SUBTYPE_EVB.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_CDCP",
                LLDP_PRIVATE_8021_SUBTYPE_CDCP.into(),
            ),
            (
                "LLDP_PRIVATE_8023_SUBTYPE_MACPHY",
                LLDP_PRIVATE_8023_SUBTYPE_MACPHY.into(),
            ),
            (
                "LLDP_PRIVATE_8023_SUBTYPE_MDIPOWER",
                LLDP_PRIVATE_8023_SUBTYPE_MDIPOWER.into(),
            ),
            (
                "LLDP_PRIVATE_8023_SUBTYPE_LINKAGGR",
                LLDP_PRIVATE_8023_SUBTYPE_LINKAGGR.into(),
            ),
            (
                "LLDP_PRIVATE_8023_SUBTYPE_MTU",
                LLDP_PRIVATE_8023_SUBTYPE_MTU.into(),
            ),
            (
                "LLDP_PRIVATE_TIA_SUBTYPE_CAPABILITIES",
                LLDP_PRIVATE_TIA_SUBTYPE_CAPABILITIES.into(),
            ),
            (
                "LLDP_PRIVATE_TIA_SUBTYPE_NETWORK_POLICY",
                LLDP_PRIVATE_TIA_SUBTYPE_NETWORK_POLICY.into(),
            ),
            (
                "LLDP_PRIVATE_TIA_SUBTYPE_LOCAL_ID",
                LLDP_PRIVATE_TIA_SUBTYPE_LOCAL_ID.into(),
            ),
            (
                "LLDP_PRIVATE_TIA_SUBTYPE_EXTENDED_POWER_MDI",
                LLDP_PRIVATE_TIA_SUBTYPE_EXTENDED_POWER_MDI.into(),
            ),
            (
                "LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_HARDWARE_REV",
                LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_HARDWARE_REV.into(),
            ),
            (
                "LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_ASSET_ID",
                LLDP_PRIVATE_TIA_SUBTYPE_INVENTORY_ASSET_ID.into(),
            ),
            (
                "LLDP_TIA_LOCATION_DATA_FORMAT_COORDINATE_BASED",
                LLDP_TIA_LOCATION_DATA_FORMAT_COORDINATE_BASED.into(),
            ),
            (
                "LLDP_TIA_LOCATION_DATA_FORMAT_CIVIC_ADDRESS",
                LLDP_TIA_LOCATION_DATA_FORMAT_CIVIC_ADDRESS.into(),
            ),
            (
                "LLDP_TIA_LOCATION_DATA_FORMAT_ECS_ELIN",
                LLDP_TIA_LOCATION_DATA_FORMAT_ECS_ELIN.into(),
            ),
            ("LLDP_TIA_POWER_VAL_MAX", LLDP_TIA_POWER_VAL_MAX.into()),
            ("LLDP_DCBX_SUBTYPE_1", LLDP_DCBX_SUBTYPE_1.into()),
            ("LLDP_DCBX_CONTROL_TLV", LLDP_DCBX_CONTROL_TLV.into()),
            (
                "LLDP_DCBX_PRIORITY_GROUPS_TLV",
                LLDP_DCBX_PRIORITY_GROUPS_TLV.into(),
            ),
            (
                "LLDP_DCBX_PRIORITY_FLOW_CONTROL_TLV",
                LLDP_DCBX_PRIORITY_FLOW_CONTROL_TLV.into(),
            ),
            (
                "LLDP_DCBX_APPLICATION_TLV",
                LLDP_DCBX_APPLICATION_TLV.into(),
            ),
            ("LLDP_INTF_NUM_LEN", LLDP_INTF_NUM_LEN.into()),
            ("NO_OF_BITS", NO_OF_BITS.into()),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION_LENGTH",
                LLDP_PRIVATE_8021_SUBTYPE_ETS_CONFIGURATION_LENGTH.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_EVB_LENGTH",
                LLDP_PRIVATE_8021_SUBTYPE_EVB_LENGTH.into(),
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_CDCP_MIN_LENGTH",
                LLDP_PRIVATE_8021_SUBTYPE_CDCP_MIN_LENGTH.into(),
            ),
            ("LLDP_IANA_SUBTYPE_MUDURL", LLDP_IANA_SUBTYPE_MUDURL.into()),
        ];
        for (name, value) in constants {
            assert_eq!(defines[name], value, "{name}");
        }
        for (name, value) in [
            (
                "LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION_LENGTH",
                LLDP_PRIVATE_8021_SUBTYPE_CONGESTION_NOTIFICATION_LENGTH,
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION_LENGTH",
                LLDP_PRIVATE_8021_SUBTYPE_ETS_RECOMMENDATION_LENGTH,
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION_LENGTH",
                LLDP_PRIVATE_8021_SUBTYPE_PFC_CONFIGURATION_LENGTH,
            ),
            (
                "LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY_MIN_LENGTH",
                LLDP_PRIVATE_8021_SUBTYPE_APPLICATION_PRIORITY_MIN_LENGTH,
            ),
        ] {
            assert_eq!(defines[name], u64::from(value), "{name}");
        }
        let tables: [(&str, &[(u32, &str)]); 31] = [
            ("lldp_tlv_values", LLDP_TLV_VALUES),
            ("lldp_chassis_subtype_values", LLDP_CHASSIS_SUBTYPE_VALUES),
            ("lldp_port_subtype_values", LLDP_PORT_SUBTYPE_VALUES),
            ("lldp_cap_values", LLDP_CAP_VALUES),
            ("lldp_8021_subtype_values", LLDP_8021_SUBTYPE_VALUES),
            (
                "lldp_8021_port_protocol_id_values",
                LLDP_8021_PORT_PROTOCOL_ID_VALUES,
            ),
            ("lldp_8023_subtype_values", LLDP_8023_SUBTYPE_VALUES),
            ("lldp_tia_subtype_values", LLDP_TIA_SUBTYPE_VALUES),
            (
                "lldp_tia_location_altitude_type_values",
                LLDP_TIA_LOCATION_ALTITUDE_TYPE_VALUES,
            ),
            (
                "lldp_tia_location_lci_catype_values",
                LLDP_TIA_LOCATION_LCI_CATYPE_VALUES,
            ),
            (
                "lldp_tia_location_lci_what_values",
                LLDP_TIA_LOCATION_LCI_WHAT_VALUES,
            ),
            ("lldp_mau_types_values", LLDP_MAU_TYPES_VALUES),
            (
                "lldp_8023_autonegotiation_values",
                LLDP_8023_AUTONEGOTIATION_VALUES,
            ),
            ("lldp_tia_capabilities_values", LLDP_TIA_CAPABILITIES_VALUES),
            ("lldp_tia_device_type_values", LLDP_TIA_DEVICE_TYPE_VALUES),
            (
                "lldp_tia_application_type_values",
                LLDP_TIA_APPLICATION_TYPE_VALUES,
            ),
            (
                "lldp_tia_network_policy_bits_values",
                LLDP_TIA_NETWORK_POLICY_BITS_VALUES,
            ),
            (
                "lldp_tia_location_data_format_values",
                LLDP_TIA_LOCATION_DATA_FORMAT_VALUES,
            ),
            (
                "lldp_tia_location_datum_type_values",
                LLDP_TIA_LOCATION_DATUM_TYPE_VALUES,
            ),
            ("lldp_tia_power_source_values", LLDP_TIA_POWER_SOURCE_VALUES),
            (
                "lldp_tia_power_priority_values",
                LLDP_TIA_POWER_PRIORITY_VALUES,
            ),
            ("lldp_tia_inventory_values", LLDP_TIA_INVENTORY_VALUES),
            ("lldp_pmd_capability_values", LLDP_PMD_CAPABILITY_VALUES),
            ("lldp_mdi_values", LLDP_MDI_VALUES),
            ("lldp_mdi_power_pairs_values", LLDP_MDI_POWER_PAIRS_VALUES),
            ("lldp_mdi_power_class_values", LLDP_MDI_POWER_CLASS_VALUES),
            ("lldp_aggregation_values", LLDP_AGGREGATION_VALUES),
            ("lldp_dcbx_subtype_values", LLDP_DCBX_SUBTYPE_VALUES),
            (
                "lldp_intf_numb_subtype_values",
                LLDP_INTF_NUMB_SUBTYPE_VALUES,
            ),
            ("lldp_evb_mode_values", LLDP_EVB_MODE_VALUES),
            ("lldp_iana_subtype_values", LLDP_IANA_SUBTYPE_VALUES),
        ];
        for (name, table) in tables {
            assert_eq!(
                c_table_values(&source, name, &defines),
                values(table),
                "{name}"
            );
        }
    }

    /// The output of lldp_print with `vflag` and `-n` for `data` of `len`
    /// bytes.
    fn print_len(data: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            ndo.nflag = 1;
            if let Err(Stop::Truncated) = lldp_print(&mut ndo, data, len) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    fn print(data: &[u8], vflag: u32) -> String {
        print_len(data, u32::try_from(data.len()).expect("small"), vflag)
    }

    /// A TLV of `tlv_type` with `value`.
    fn tlv(tlv_type: u16, value: &[u8]) -> Vec<u8> {
        let len = u16::try_from(value.len()).expect("short");
        let mut data = ((tlv_type << 9) | len).to_be_bytes().to_vec();
        data.extend_from_slice(value);
        data
    }

    /// The output for a single organization specific TLV with `-v` after
    /// the line of its OUI.
    fn private(value: &[u8]) -> String {
        let data = tlv(127, value);
        let out = print(&data, 1);
        let head = format!(
            "LLDP, length {}\n\tOrganization specific TLV (127), length {}: OUI ",
            data.len(),
            value.len()
        );
        let rest = out.strip_prefix(&head).unwrap_or_else(|| panic!("{out}"));
        let (_, rest) = rest.split_once(')').expect("OUI");
        rest.to_string()
    }

    #[test]
    fn basic_tlvs() {
        let mut data = tlv(5, b"sw1");
        data.extend(tlv(3, &[0, 120]));
        data.extend(tlv(0, &[]));
        // The system name prints without -v.
        assert_eq!(print(&data, 0), "LLDP, length 11: sw1");
        assert_eq!(
            print(&data, 1),
            "LLDP, length 11\n\tSystem Name TLV (5), length 3: sw1\
             \n\tTime to Live TLV (3), length 2: TTL 120s\n\tEnd TLV (0), length 0"
        );
        assert!(print(&data, 2).contains("TTL 120s\n\t  0x0000:  0078\n\tEnd"));
        // A TLV past the captured data, and past the length of the frame.
        assert_eq!(print(&tlv(5, b"sw1")[..4], 0), "LLDP, length 4 [|lldp]");
        assert_eq!(print_len(&tlv(5, b"sw1"), 4, 0), "LLDP, length 4 [|lldp]");
        // An unknown TLV is dumped with -v.
        assert_eq!(
            print(&tlv(9, &[1, 2]), 1),
            "LLDP, length 4\n\tUnknown TLV (9), length 2\n\t  0x0000:  0102"
        );
    }

    #[test]
    fn chassis_and_management_address() {
        assert_eq!(
            print(&tlv(1, &[4, 0, 1, 2, 3, 4, 5]), 1),
            "LLDP, length 9\n\tChassis ID TLV (1), length 7\
             \n\t  Subtype MAC address (4): 00:01:02:03:04:05"
        );
        assert_eq!(
            print(&tlv(1, &[4, 0, 1, 2, 3, 4]), 1),
            "LLDP, length 8\n\tChassis ID TLV (1), length 6\
             \n\t  Subtype MAC address (4):  [|lldp]"
        );
        assert_eq!(
            print(&tlv(1, &[9, b'a']), 1),
            "LLDP, length 4\n\tChassis ID TLV (1), length 2\
             \n\t  Subtype Unknown (9): \n\t  0x0000:  0961"
        );
        assert_eq!(
            print(&tlv(2, &[4, 99, 0]), 1),
            "LLDP, length 5\n\tPort ID TLV (2), length 3\
             \n\t  Subtype Network Address (4): AFI Unknown (99), no AF printer !"
        );
        let mgmt = [5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 7, 3, b'1', b'.', b'3'];
        assert_eq!(
            print(&tlv(8, &mgmt), 1),
            "LLDP, length 17\n\tManagement Address TLV (8), length 15\
             \n\t  Management Address length 5, AFI IPv4 (1): 10.0.0.1\
             \n\t  Interface Index Interface Numbering (2): 7\n\t  OID length 31.3"
        );
        // The OID is longer than the TLV.
        assert!(print(&tlv(8, &mgmt[..14]), 1).ends_with("Numbering (2): 7 [|lldp]"));
    }

    #[test]
    fn ieee_8023() {
        assert_eq!(
            private(&[0, 0x12, 0x0f, 4, 0x05, 0xdc]),
            "\n\t  Max frame size Subtype (4)\n\t    MTU size 1500"
        );
        assert_eq!(
            private(&[0, 0x12, 0x0f, 2, 0x07, 1, 2]),
            "\n\t  Power via MDI Subtype (2)\
             \n\t    MDI power support [PSE, supported, enabled], power pair signal, power class class1"
        );
        // A subtype without a printer is dumped.
        assert_eq!(
            private(&[0, 0x12, 0x0f, 9]),
            "\n\t  unknown Subtype (9)\n\t  0x0000:  0012 0f09"
        );
    }

    #[test]
    fn tia_media_endpoints() {
        const TIA: [u8; 3] = [0, 0x12, 0xbb];
        let tia = |rest: &[u8]| private(&[&TIA[..], rest].concat());
        assert_eq!(
            tia(&[1, 0, 3, 4]),
            "\n\t  LLDP-MED Capabilities Subtype (1)\
             \n\t    Media capabilities [LLDP-MED capabilities, network policy] (0x0003)\
             \n\t    Device type [network connectivity] (0x04)"
        );
        assert_eq!(
            tia(&[2, 1, 0x40, 0xc8, 0xa5]),
            "\n\t  Network policy Subtype (2)\
             \n\t    Application type [voice] (0x01), Flags [Tagged]\
             \n\t    Vlan id 100, L2 priority 2, DSCP value 37"
        );
        assert_eq!(
            tia(&[
                3, 1, 0x29, 0, 0, 0, 2, 0x2a, 0, 0, 0, 3, 0x12, 0x40, 0, 1, 0, 1
            ]),
            "\n\t  Location identification Subtype (3)\
             \n\t    Location data format coordinate-based LCI (0x01)\
             \n\t    Latitude resolution 10, latitude value 4294967298\
             \n\t    Longitude resolution 10, longitude value 8589934595\
             \n\t    Altitude type meters (1)\
             \n\t    Altitude resolution 9, altitude value 0x100\
             \n\t    Datum World Geodesic System 1984 (0x01)"
        );
        // The original wants one byte more than the civic address needs.
        let civic = [3, 2, 7, 0, b'U', b'S', 3, 2, b'X', b'Y'];
        let civic_head = "\n\t  Location identification Subtype (3)\
             \n\t    Location data format civic address LCI (0x02)";
        assert_eq!(tia(&civic), civic_head);
        assert_eq!(
            tia(&[&civic[..], &[0]].concat()),
            format!(
                "{civic_head}\n\t    LCI length 7, LCI what location of DHCP server (0x00), \
                 Country-code US\n\t      CA type 'city, township, shi' (3), length 2: XY"
            )
        );
        let mut zero = civic.to_vec();
        zero[6] = 0;
        zero.push(0);
        assert!(tia(&zero).ends_with("US\n\t      CA type 'unknown' (0), length 2: "));
        assert_eq!(
            tia(&[3, 3, b'1', b'2']),
            "\n\t  Location identification Subtype (3)\
             \n\t    Location data format ECS ELIN (0x03)\n\t    ECS ELIN id 12"
        );
        assert_eq!(
            tia(&[3, 9, 0xab]),
            "\n\t  Location identification Subtype (3)\
             \n\t    Location data format unknown (0x09)\
             \n\t    Location ID \n\t      0x0000:  ab"
        );
        // The power type tests the low bits, after the precedence of C.
        assert_eq!(
            tia(&[4, 0x11, 0x03, 0xff]),
            "\n\t  Extended power-via-MDI Subtype (4)\
             \n\t    Power type [PD device], Power source [PSE - primary power source]\
             \n\t    Power priority [critical] (0x01), Power 102.3 Watts"
        );
        assert_eq!(
            tia(&[4, 0xc0, 0x04, 0x00]),
            "\n\t  Extended power-via-MDI Subtype (4)\
             \n\t    Power type [PSE device], Power source [none]\
             \n\t    Power priority [none] (0x00), Power 1024 (Reserved)"
        );
        assert_eq!(
            tia(&[8, b'S', b'N']),
            "\n\t  Inventory - serial number Subtype (8)\n\t  Serial number SN"
        );
    }

    #[test]
    fn dcbx() {
        const DCBX: [u8; 4] = [0, 0x1b, 0x21, 2];
        let dcbx = |rest: &[u8]| private(&[&DCBX[..], rest].concat());
        const HEAD: &str = "\n\t  DCB Capability Exchange Protocol Rev 1.01 Subtype (2)";
        let control = tlv(1, &[1, 2, 0, 0, 0, 5, 0, 0, 0, 6]);
        assert_eq!(
            dcbx(&control),
            format!(
                "{HEAD}\n\t    Control - Protocol Control (type 0x1, length 10)\
                 \n\t      Oper_Version: 1\n\t      Max_Version: 2\
                 \n\t      Sequence Number: 5\n\t      Acknowledgement Number: 6"
            )
        );
        let feature = "\n\t      Oper_Version: 1\n\t      Max_Version: 2\
             \n\t      Info block(0xA0): Enable bit: 1, Willing bit: 0, Error Bit: 1\
             \n\t      SubType: 3";
        let mut groups = vec![1, 2, 0xa0, 3, 0x01, 0x23, 0x45, 0x67];
        groups.extend(10..=17);
        groups.push(8);
        let pg_ids: String = (0..8)
            .map(|i| format!("\n\t          PgId_{i}: {i}"))
            .collect();
        let shares: String = (0..8)
            .map(|i| format!("\n\t          Pg percentage[{i}]: {}", 10 + i))
            .collect();
        assert_eq!(
            dcbx(&tlv(2, &groups)),
            format!(
                "{HEAD}\n\t    Feature - Priority Group (type 0x2, length 17){feature}\
                 \n\t      Priority Allocation{pg_ids}\
                 \n\t      Priority Group Allocation{shares}\n\t      NumTCsSupported: 8"
            )
        );
        let bits: String = (0..8)
            .map(|i| {
                let state = if i % 2 == 0 { "Enabled" } else { "Disabled" };
                format!("\n\t          Priority Bit {i}: {state}")
            })
            .collect();
        assert_eq!(
            dcbx(&tlv(3, &[1, 2, 0xa0, 3, 0x55, 4])),
            format!(
                "{HEAD}\n\t    Feature - Priority Flow Control (type 0x3, length 6){feature}\
                 \n\t      PFC Config (0x55){bits}\n\t      NumTCPFCSupported: 4"
            )
        );
        assert_eq!(
            dcbx(&tlv(
                4,
                &[1, 2, 0xa0, 3, 0x0c, 0xbc, 0x40, 0x1b, 0x21, 0x08, 0xff]
            )),
            format!(
                "{HEAD}\n\t    Feature - Application (type 0x4, length 11){feature}\
                 \n\t      Application Value\n\t          Application Protocol ID: 0x0cbc\
                 \n\t          SF (0x1) Application Protocol ID is Socket Number\
                 \n\t          OUI: 0x001b21\n\t          User Priority Map: 0x08"
            )
        );
        // A TLV longer than the list, or shorter than its type needs, ends
        // the list quietly.
        let mut long = control.clone();
        long[1] = 11;
        assert_eq!(dcbx(&long), HEAD);
        assert_eq!(dcbx(&tlv(1, &[1, 2])), HEAD);
        // An unknown TLV is dumped, and so is the whole TLV after it.
        assert_eq!(
            dcbx(&tlv(9, &[7])),
            format!("{HEAD}\n\t    0x0000:  07\n\t  0x0000:  001b 2102 1201 07")
        );
        // The first version is dumped whole.
        assert_eq!(
            private(&[0, 0x1b, 0x21, 1, 9]),
            "\n\t  DCB Capability Exchange Protocol Rev 1 Subtype (1)\
             \n\t  0x0000:  001b 2101 09"
        );
    }

    #[test]
    fn a_short_tlv_ends_only_the_frame() {
        // The jumps to `trunc` in lldp_print print the marker and return to
        // the caller, which goes on with what follows the frame.
        let cases: [(&[u8], u32, u32, &str); 4] = [
            // The header of the next TLV cut by the capture.
            (&[0x0a, 0x01, b'a', 0], 6, 0, ": a"),
            (
                &[0x06, 0x01, 0x78],
                3,
                1,
                "\n\tTime to Live TLV (3), length 1",
            ),
            (&[0x0c, 50, b'a'], 3, 0, ""),
            (&[0x06, 0x02, 0, 0x78], 3, 0, ""),
        ];
        for (data, len, vflag, tlvs) in cases {
            let mut out = Vec::new();
            let result;
            {
                let mut ndo = Netdissect::new(&mut out);
                ndo.vflag = vflag;
                result = lldp_print(&mut ndo, data, len);
            }
            assert!(result.is_ok(), "{data:?}");
            let text = String::from_utf8(out).expect("text");
            assert_eq!(text, format!("LLDP, length {len}{tlvs} [|lldp]"), "{vflag}");
        }
    }

    #[test]
    fn damaged_frames_do_not_panic() {
        let mut data = tlv(1, &[4, 0, 1, 2, 3, 4, 5]);
        data.extend(tlv(2, &[4, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        data.extend(tlv(8, &[5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 7, 1, b'x']));
        data.extend(tlv(
            127,
            &[
                0, 0x80, 0xc2, 9, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                18, 19, 20,
            ],
        ));
        data.extend(tlv(127, &[0, 0x80, 0xc2, 14, 0x80, 0, 0, 3, 0, 0x10, 0x01]));
        data.extend(tlv(
            127,
            &[0, 0x12, 0xbb, 3, 2, 7, 0, b'U', b'S', 3, 2, b'X', b'Y', 0],
        ));
        data.extend(tlv(
            127,
            &[0, 0x1b, 0x21, 2, 0x08, 6, 1, 2, 0xa0, 3, 0x55, 4],
        ));
        data.extend(tlv(0, &[]));
        for cut in 0..=data.len() {
            let data = &data[..cut];
            for vflag in 0..3 {
                for len in [0, 100, u32::MAX] {
                    print_len(data, len, vflag);
                }
                print(data, vflag);
            }
        }
        for at in 0..data.len() {
            for value in [0, 1, 0x7f, 0x80, 0xff] {
                let mut data = data.clone();
                data[at] = value;
                print(&data, 2);
            }
        }
    }
}
