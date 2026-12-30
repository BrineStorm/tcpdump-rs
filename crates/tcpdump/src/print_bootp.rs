// Copyright (c) 1990, 1991, 1993, 1994, 1995, 1996, 1997
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by the University of California,
// Lawrence Berkeley Laboratory and its contributors.'' Neither the name of
// the University nor the names of its contributors may be used to endorse
// or promote products derived from this software without specific prior
// written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
// Bootstrap Protocol (BOOTP).  RFC951 and RFC1048.
//
// Copyright 1988 by Carnegie Mellon.
//
// Permission to use, copy, modify, and distribute this program for any
// purpose and without fee is hereby granted, provided that this copyright
// and permission notice appear on all copies and supporting documentation,
// the name of Carnegie Mellon not be used in advertising or publicity
// pertaining to distribution of the program without specific prior
// permission, and notice be given in supporting documentation that copying
// and distribution is by permission of Carnegie Mellon and Stanford
// University.  Carnegie Mellon makes no representations about the
// suitability of this software for any purpose.  It is provided "as is"
// without express or implied warranty.

//! BOOTP and IPv4 DHCP printer, after print-bootp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_etheraddr_string, get_ipaddr_string};
use crate::extract::ttest_len;
use crate::extract::{after, get_be_u16, get_be_u32, get_bytes, get_u8};
use crate::netdissect::{
    Goto, MAC_ADDR_LEN, Netdissect, PrintResult, nd_print, tcheck, trunc_here,
};
use crate::util_print::{
    bittok2str, nd_print_invalid, nd_printjn, nd_printn, nd_printztn, print_unknown_data, tok2str,
    tok2str_or_else,
};

// The offsets of the fields of struct bootp.
const BP_OP: usize = 0;
const BP_HTYPE: usize = 1;
const BP_HLEN: usize = 2;
const BP_HOPS: usize = 3;
const BP_XID: usize = 4;
const BP_SECS: usize = 8;
const BP_FLAGS: usize = 10;
const BP_CIADDR: usize = 12;
const BP_YIADDR: usize = 16;
const BP_SIADDR: usize = 20;
const BP_GIADDR: usize = 24;
const BP_CHADDR: usize = 28;
const BP_SNAME: usize = 44;
const BP_FILE: usize = 108;
const BP_VEND: usize = 236;
const SNAME_LEN: u32 = 64;
const FILE_LEN: u32 = 128;

pub const BOOTPREPLY: u8 = 2;
pub const BOOTPREQUEST: u8 = 1;

/// The vendor magic cookies of CMU and of RFC 1048.
const VM_CMU: [u8; 4] = *b"CMU\0";
const VM_RFC1048: [u8; 4] = [99, 130, 83, 99];

pub const TAG_PAD: u8 = 0;
pub const TAG_SUBNET_MASK: u8 = 1;
pub const TAG_TIME_OFFSET: u8 = 2;
pub const TAG_GATEWAY: u8 = 3;
pub const TAG_TIME_SERVER: u8 = 4;
pub const TAG_NAME_SERVER: u8 = 5;
pub const TAG_DOMAIN_SERVER: u8 = 6;
pub const TAG_LOG_SERVER: u8 = 7;
pub const TAG_COOKIE_SERVER: u8 = 8;
pub const TAG_LPR_SERVER: u8 = 9;
pub const TAG_IMPRESS_SERVER: u8 = 10;
pub const TAG_RLP_SERVER: u8 = 11;
pub const TAG_HOSTNAME: u8 = 12;
pub const TAG_BOOTSIZE: u8 = 13;
pub const TAG_END: u8 = 255;
pub const TAG_DUMPPATH: u8 = 14;
pub const TAG_DOMAINNAME: u8 = 15;
pub const TAG_SWAP_SERVER: u8 = 16;
pub const TAG_ROOTPATH: u8 = 17;
pub const TAG_EXTPATH: u8 = 18;
pub const TAG_IP_FORWARD: u8 = 19;
pub const TAG_NL_SRCRT: u8 = 20;
pub const TAG_PFILTERS: u8 = 21;
pub const TAG_REASS_SIZE: u8 = 22;
pub const TAG_DEF_TTL: u8 = 23;
pub const TAG_MTU_TIMEOUT: u8 = 24;
pub const TAG_MTU_TABLE: u8 = 25;
pub const TAG_INT_MTU: u8 = 26;
pub const TAG_LOCAL_SUBNETS: u8 = 27;
pub const TAG_BROAD_ADDR: u8 = 28;
pub const TAG_DO_MASK_DISC: u8 = 29;
pub const TAG_SUPPLY_MASK: u8 = 30;
pub const TAG_DO_RDISC: u8 = 31;
pub const TAG_RTR_SOL_ADDR: u8 = 32;
pub const TAG_STATIC_ROUTE: u8 = 33;
pub const TAG_USE_TRAILERS: u8 = 34;
pub const TAG_ARP_TIMEOUT: u8 = 35;
pub const TAG_ETH_ENCAP: u8 = 36;
pub const TAG_TCP_TTL: u8 = 37;
pub const TAG_TCP_KEEPALIVE: u8 = 38;
pub const TAG_KEEPALIVE_GO: u8 = 39;
pub const TAG_NIS_DOMAIN: u8 = 40;
pub const TAG_NIS_SERVERS: u8 = 41;
pub const TAG_NTP_SERVERS: u8 = 42;
pub const TAG_VENDOR_OPTS: u8 = 43;
pub const TAG_NETBIOS_NS: u8 = 44;
pub const TAG_NETBIOS_DDS: u8 = 45;
pub const TAG_NETBIOS_NODE: u8 = 46;
pub const TAG_NETBIOS_SCOPE: u8 = 47;
pub const TAG_XWIN_FS: u8 = 48;
pub const TAG_XWIN_DM: u8 = 49;
pub const TAG_NIS_P_DOMAIN: u8 = 64;
pub const TAG_NIS_P_SERVERS: u8 = 65;
pub const TAG_MOBILE_HOME: u8 = 68;
pub const TAG_SMTP_SERVER: u8 = 69;
pub const TAG_POP3_SERVER: u8 = 70;
pub const TAG_NNTP_SERVER: u8 = 71;
pub const TAG_WWW_SERVER: u8 = 72;
pub const TAG_FINGER_SERVER: u8 = 73;
pub const TAG_IRC_SERVER: u8 = 74;
pub const TAG_STREETTALK_SRVR: u8 = 75;
pub const TAG_STREETTALK_STDA: u8 = 76;
pub const TAG_REQUESTED_IP: u8 = 50;
pub const TAG_IP_LEASE: u8 = 51;
pub const TAG_OPT_OVERLOAD: u8 = 52;
pub const TAG_TFTP_SERVER: u8 = 66;
pub const TAG_BOOTFILENAME: u8 = 67;
pub const TAG_DHCP_MESSAGE: u8 = 53;
pub const TAG_SERVER_ID: u8 = 54;
pub const TAG_PARM_REQUEST: u8 = 55;
pub const TAG_MESSAGE: u8 = 56;
pub const TAG_MAX_MSG_SIZE: u8 = 57;
pub const TAG_RENEWAL_TIME: u8 = 58;
pub const TAG_REBIND_TIME: u8 = 59;
pub const TAG_VENDOR_CLASS: u8 = 60;
pub const TAG_CLIENT_ID: u8 = 61;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const TAG_NDS_SERVERS: u8 = 85;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const TAG_NDS_TREE_NAME: u8 = 86;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const TAG_NDS_CONTEXT: u8 = 87;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const TAG_NDS_IPDOMAIN: u8 = 62;
#[allow(dead_code, reason = "the defines of the original are ported whole")]
pub const TAG_NDS_IPINFO: u8 = 63;
pub const TAG_OPEN_GROUP_UAP: u8 = 98;
pub const TAG_AUTO_CONFIGURE: u8 = 116;
pub const TAG_SLP_DA: u8 = 78;
pub const TAG_SLP_SCOPE: u8 = 79;
pub const TAG_NS_SEARCH: u8 = 117;
pub const TAG_USER_CLASS: u8 = 77;
pub const TAG_IP4_SUBNET_SELECT: u8 = 118;
pub const TAG_CLASSLESS_STATIC_RT: u8 = 121;
pub const TAG_CLASSLESS_STA_RT_MS: u8 = 249;
pub const TAG_SZTP_REDIRECT: u8 = 143;
pub const TAG_TFTP_SERVER_ADDRESS: u8 = 150;
pub const TAG_SLP_NAMING_AUTH: u8 = 80;
pub const TAG_CLIENT_FQDN: u8 = 81;
pub const TAG_AGENT_CIRCUIT: u8 = 82;
pub const TAG_AGENT_REMOTE: u8 = 83;
pub const TAG_TZ_STRING: u8 = 88;
pub const TAG_FQDN_OPTION: u8 = 89;
pub const TAG_AUTH: u8 = 90;
pub const TAG_CLIENT_LAST_TRANSACTION_TIME: u8 = 91;
pub const TAG_ASSOCIATED_IP: u8 = 92;
pub const TAG_CLIENT_ARCH: u8 = 93;
pub const TAG_CLIENT_NDI: u8 = 94;
pub const TAG_CLIENT_GUID: u8 = 97;
pub const TAG_LDAP_URL: u8 = 95;
pub const TAG_TZ_PCODE: u8 = 100;
pub const TAG_TZ_TCODE: u8 = 101;
pub const TAG_NETINFO_PARENT: u8 = 112;
pub const TAG_NETINFO_PARENT_TAG: u8 = 113;
pub const TAG_URL: u8 = 114;
pub const TAG_MUDURL: u8 = 161;

pub const DHCPDISCOVER: u8 = 1;
pub const DHCPOFFER: u8 = 2;
pub const DHCPREQUEST: u8 = 3;
pub const DHCPDECLINE: u8 = 4;
pub const DHCPACK: u8 = 5;
pub const DHCPNAK: u8 = 6;
pub const DHCPRELEASE: u8 = 7;
pub const DHCPINFORM: u8 = 8;
pub const DHCPLEASEQUERY: u8 = 10;
pub const DHCPLEASEUNASSIGNED: u8 = 11;
pub const DHCPLEASEUNKNOWN: u8 = 12;
pub const DHCPLEASEACTIVE: u8 = 13;

/// The subnet mask of the CMU vendor area is valid.
pub const VF_SMASK: u8 = 1;

pub const CLIENT_FQDN_FLAGS_S: u8 = 0x01;
pub const CLIENT_FQDN_FLAGS_O: u8 = 0x02;
pub const CLIENT_FQDN_FLAGS_E: u8 = 0x04;
pub const CLIENT_FQDN_FLAGS_N: u8 = 0x08;

pub const AGENT_SUBOPTION_CIRCUIT_ID: u8 = 1;
pub const AGENT_SUBOPTION_REMOTE_ID: u8 = 2;
pub const AGENT_SUBOPTION_SUBSCRIBER_ID: u8 = 6;

const BOOTP_FLAG_VALUES: &[(u16, &str)] = &[(0x8000, "Broadcast")];

const BOOTP_OP_VALUES: &[(u8, &str)] = &[(BOOTPREQUEST, "Request"), (BOOTPREPLY, "Reply")];

/// The options of RFC 1048 and DHCP. The first character of a name gives
/// the format of the data.
///
/// - `i` IPv4 addresses
/// - `p` pairs of IPv4 addresses
/// - `l` unsigned and `L` signed 32-bit numbers
/// - `s` unsigned 16-bit numbers
/// - `b` decimal bytes apart by dots, `x` hexadecimal bytes apart by colons
/// - `a` an ASCII string
/// - `B` a boolean byte
/// - `$` a format of its own
const TAG2STR: &[(u8, &str)] = &[
    (TAG_PAD, " PAD"),
    (TAG_SUBNET_MASK, "iSubnet-Mask"),
    (TAG_TIME_OFFSET, "LTime-Zone"),
    (TAG_GATEWAY, "iDefault-Gateway"),
    (TAG_TIME_SERVER, "iTime-Server"),
    (TAG_NAME_SERVER, "iIEN-Name-Server"),
    (TAG_DOMAIN_SERVER, "iDomain-Name-Server"),
    (TAG_LOG_SERVER, "iLOG"),
    (TAG_COOKIE_SERVER, "iCS"),
    (TAG_LPR_SERVER, "iLPR-Server"),
    (TAG_IMPRESS_SERVER, "iIM"),
    (TAG_RLP_SERVER, "iRL"),
    (TAG_HOSTNAME, "aHostname"),
    (TAG_BOOTSIZE, "sBS"),
    (TAG_END, " END"),
    (TAG_DUMPPATH, "aDP"),
    (TAG_DOMAINNAME, "aDomain-Name"),
    (TAG_SWAP_SERVER, "iSS"),
    (TAG_ROOTPATH, "aRP"),
    (TAG_EXTPATH, "aEP"),
    (TAG_IP_FORWARD, "BIPF"),
    (TAG_NL_SRCRT, "BSRT"),
    (TAG_PFILTERS, "pPF"),
    (TAG_REASS_SIZE, "sRSZ"),
    (TAG_DEF_TTL, "bTTL"),
    (TAG_MTU_TIMEOUT, "lMTU-Timeout"),
    (TAG_MTU_TABLE, "sMTU-Table"),
    (TAG_INT_MTU, "sMTU"),
    (TAG_LOCAL_SUBNETS, "BLSN"),
    (TAG_BROAD_ADDR, "iBR"),
    (TAG_DO_MASK_DISC, "BMD"),
    (TAG_SUPPLY_MASK, "BMS"),
    (TAG_DO_RDISC, "BRouter-Discovery"),
    (TAG_RTR_SOL_ADDR, "iRSA"),
    (TAG_STATIC_ROUTE, "pStatic-Route"),
    (TAG_USE_TRAILERS, "BUT"),
    (TAG_ARP_TIMEOUT, "lAT"),
    (TAG_ETH_ENCAP, "BIE"),
    (TAG_TCP_TTL, "bTT"),
    (TAG_TCP_KEEPALIVE, "lKI"),
    (TAG_KEEPALIVE_GO, "BKG"),
    (TAG_NIS_DOMAIN, "aYD"),
    (TAG_NIS_SERVERS, "iYS"),
    (TAG_NTP_SERVERS, "iNTP"),
    (TAG_VENDOR_OPTS, "bVendor-Option"),
    (TAG_NETBIOS_NS, "iNetbios-Name-Server"),
    (TAG_NETBIOS_DDS, "iWDD"),
    (TAG_NETBIOS_NODE, "$Netbios-Node"),
    (TAG_NETBIOS_SCOPE, "aNetbios-Scope"),
    (TAG_XWIN_FS, "iXFS"),
    (TAG_XWIN_DM, "iXDM"),
    (TAG_NIS_P_DOMAIN, "sN+D"),
    (TAG_NIS_P_SERVERS, "iN+S"),
    (TAG_MOBILE_HOME, "iMH"),
    (TAG_SMTP_SERVER, "iSMTP"),
    (TAG_POP3_SERVER, "iPOP3"),
    (TAG_NNTP_SERVER, "iNNTP"),
    (TAG_WWW_SERVER, "iWWW"),
    (TAG_FINGER_SERVER, "iFG"),
    (TAG_IRC_SERVER, "iIRC"),
    (TAG_STREETTALK_SRVR, "iSTS"),
    (TAG_STREETTALK_STDA, "iSTDA"),
    (TAG_REQUESTED_IP, "iRequested-IP"),
    (TAG_IP_LEASE, "lLease-Time"),
    (TAG_OPT_OVERLOAD, "$OO"),
    (TAG_TFTP_SERVER, "aTFTP"),
    (TAG_BOOTFILENAME, "aBF"),
    (TAG_DHCP_MESSAGE, " DHCP-Message"),
    (TAG_SERVER_ID, "iServer-ID"),
    (TAG_PARM_REQUEST, "bParameter-Request"),
    (TAG_MESSAGE, "aMSG"),
    (TAG_MAX_MSG_SIZE, "sMSZ"),
    (TAG_RENEWAL_TIME, "lRN"),
    (TAG_REBIND_TIME, "lRB"),
    (TAG_VENDOR_CLASS, "aVendor-Class"),
    (TAG_CLIENT_ID, "$Client-ID"),
    (TAG_OPEN_GROUP_UAP, "aUAP"),
    (TAG_AUTO_CONFIGURE, "BAuto-Configure"),
    (TAG_SLP_DA, "bSLP-DA"),
    (TAG_SLP_SCOPE, "bSLP-SCOPE"),
    (TAG_NS_SEARCH, "sNSSEARCH"),
    (TAG_USER_CLASS, "$User-Class"),
    (TAG_IP4_SUBNET_SELECT, "iSUBNET"),
    (TAG_CLASSLESS_STATIC_RT, "$Classless-Static-Route"),
    (TAG_CLASSLESS_STA_RT_MS, "$Classless-Static-Route-Microsoft"),
    (TAG_SZTP_REDIRECT, "$SZTP-Redirect"),
    (TAG_TFTP_SERVER_ADDRESS, "iTFTP-Server-Address"),
    (TAG_SLP_NAMING_AUTH, "aSLP-NA"),
    (TAG_CLIENT_FQDN, "$FQDN"),
    (TAG_AGENT_CIRCUIT, "$Agent-Information"),
    (TAG_AGENT_REMOTE, "bARMT"),
    (TAG_TZ_STRING, "aTZSTR"),
    (TAG_FQDN_OPTION, "bFQDNS"),
    (TAG_AUTH, "bAUTH"),
    (TAG_CLIENT_LAST_TRANSACTION_TIME, "lLast-Transaction-Time"),
    (TAG_ASSOCIATED_IP, "iAssociated-IP"),
    (TAG_CLIENT_ARCH, "sARCH"),
    (TAG_CLIENT_NDI, "bNDI"),
    (TAG_CLIENT_GUID, "bGUID"),
    (TAG_LDAP_URL, "aLDAP"),
    (TAG_TZ_PCODE, "aPOSIX-TZ"),
    (TAG_TZ_TCODE, "aTZ-Name"),
    (TAG_NETINFO_PARENT, "iNI"),
    (TAG_NETINFO_PARENT_TAG, "aNITAG"),
    (TAG_URL, "aURL"),
    (TAG_MUDURL, "aMUD-URL"),
];

/// The kinds of DHCP option overload.
const OO2STR: &[(u8, &str)] = &[(1, "file"), (2, "sname"), (3, "file+sname")];

/// The node types of NetBIOS over TCP/IP.
const NBO2STR: &[(u8, &str)] = &[
    (0x1, "b-node"),
    (0x2, "p-node"),
    (0x4, "m-node"),
    (0x8, "h-node"),
];

/// The ARP hardware types of the Client-ID option.
const ARP2STR: &[(u8, &str)] = &[
    (0x1, "ether"),
    (0x6, "ieee802"),
    (0x7, "arcnet"),
    (0xf, "frelay"),
    (0x17, "strip"),
    (0x18, "ieee1394"),
];

const DHCP_MSG_VALUES: &[(u8, &str)] = &[
    (DHCPDISCOVER, "Discover"),
    (DHCPOFFER, "Offer"),
    (DHCPREQUEST, "Request"),
    (DHCPDECLINE, "Decline"),
    (DHCPACK, "ACK"),
    (DHCPNAK, "NACK"),
    (DHCPRELEASE, "Release"),
    (DHCPINFORM, "Inform"),
    (DHCPLEASEQUERY, "LeaseQuery"),
    (DHCPLEASEUNASSIGNED, "LeaseUnassigned"),
    (DHCPLEASEUNKNOWN, "LeaseUnknown"),
    (DHCPLEASEACTIVE, "LeaseActive"),
];

const AGENT_SUBOPTION_VALUES: &[(u8, &str)] = &[
    (AGENT_SUBOPTION_CIRCUIT_ID, "Circuit-ID"),
    (AGENT_SUBOPTION_REMOTE_ID, "Remote-ID"),
    (AGENT_SUBOPTION_SUBSCRIBER_ID, "Subscriber-ID"),
];

/// A length of an option for the string printers.
fn n32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Prints a BOOTP or DHCP message. print-bootp.c, bootp_print.
pub fn bootp_print(ndo: &mut Netdissect, cp: &[u8], length: u32) -> PrintResult {
    ndo.protocol = "bootp";
    trunc_here(ndo, |ndo| {
        let op = get_u8(cp, BP_OP)?;
        let op_name = tok2str(BOOTP_OP_VALUES, op)
            .map_or_else(|| format!("unknown (0x{op:02x})"), String::from);
        nd_print!(ndo, "BOOTP/DHCP, {op_name}")?;

        let htype = get_u8(cp, BP_HTYPE)?;
        let hlen = get_u8(cp, BP_HLEN)?;
        let ether = htype == 1 && usize::from(hlen) == MAC_ADDR_LEN;
        if ether && op == BOOTPREQUEST {
            nd_print!(ndo, " from {}", get_etheraddr_string(ndo, cp, BP_CHADDR)?)?;
        }
        nd_print!(ndo, ", length {length}")?;
        if ndo.vflag == 0 {
            return Ok(());
        }
        tcheck(cp, BP_SECS, 2)?;

        // The usual hardware is 10Mb Ethernet with addresses of 6 bytes.
        if htype != 1 {
            nd_print!(ndo, ", htype {htype}")?;
        }
        if !ether {
            nd_print!(ndo, ", hlen {hlen}")?;
        }

        // Only the interesting fields are printed.
        let hops = get_u8(cp, BP_HOPS)?;
        if hops != 0 {
            nd_print!(ndo, ", hops {hops}")?;
        }
        let xid = get_be_u32(cp, BP_XID)?;
        if xid != 0 {
            nd_print!(ndo, ", xid 0x{xid:x}")?;
        }
        let secs = get_be_u16(cp, BP_SECS)?;
        if secs != 0 {
            nd_print!(ndo, ", secs {secs}")?;
        }
        let flags = get_be_u16(cp, BP_FLAGS)?;
        let names = bittok2str(BOOTP_FLAG_VALUES, u32::from(flags));
        nd_print!(ndo, ", Flags [{}]", names.as_deref().unwrap_or("none"))?;
        if ndo.vflag > 1 {
            nd_print!(ndo, " (0x{flags:04x})")?;
        }

        for (offset, name) in [
            (BP_CIADDR, "Client-IP"),
            (BP_YIADDR, "Your-IP"),
            (BP_SIADDR, "Server-IP"),
            (BP_GIADDR, "Gateway-IP"),
        ] {
            if get_be_u32(cp, offset)? != 0 {
                nd_print!(ndo, "\n\t  {name} {}", get_ipaddr_string(ndo, cp, offset)?)?;
            }
        }
        if ether {
            let addr = get_etheraddr_string(ndo, cp, BP_CHADDR)?;
            nd_print!(ndo, "\n\t  Client-Ethernet-Address {addr}")?;
        }

        // A name that does not end in its field is cut.
        for (offset, size, name) in [(BP_SNAME, SNAME_LEN, "sname"), (BP_FILE, FILE_LEN, "file")] {
            if get_u8(cp, offset)? != 0 {
                nd_print!(ndo, "\n\t  {name} \"")?;
                let complete = nd_printztn(ndo, cp, offset, size)? != 0;
                nd_print!(ndo, "\"")?;
                if !complete {
                    return Err(Goto::Trunc);
                }
            }
        }

        // The vendor area.
        tcheck(cp, BP_VEND, 4)?;
        let magic = get_bytes(cp, BP_VEND, 4)?;
        if magic == VM_RFC1048 {
            rfc1048_print(ndo, after(cp, BP_VEND))
        } else if magic == VM_CMU {
            cmu_print(ndo, after(cp, BP_VEND))
        } else {
            let ul = get_be_u32(cp, BP_VEND)?;
            if ul != 0 {
                nd_print!(ndo, "\n\t  Vendor-#0x{ul:x}")?;
            }
            Ok(())
        }
    })
}

/// Prints the options of RFC 1048 after the magic cookie, up to the end of
/// the capture. print-bootp.c, rfc1048_print.
fn rfc1048_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<(), Goto> {
    nd_print!(ndo, "\n\t  Vendor-rfc1048 Extensions")?;
    nd_print!(ndo, "\n\t    Magic Cookie 0x{:08x}", get_be_u32(bp, 0)?)?;
    let mut at = 4;
    while ttest_len(bp, at, 1) {
        let tag = get_u8(bp, at)?;
        at += 1;
        if (tag == TAG_PAD || tag == TAG_END) && ndo.vflag < 3 {
            if tag == TAG_END {
                return Ok(());
            }
            continue;
        }
        let entry = tok2str(TAG2STR, tag).unwrap_or("?Unknown");
        let mut chars = entry.chars();
        let mut c = chars.next().unwrap_or('?');
        let name = chars.as_str();

        let mut len = if tag == TAG_PAD || tag == TAG_END {
            0
        } else {
            at += 1;
            usize::from(get_u8(bp, at - 1)?)
        };
        let colon = if len > 0 { ": " } else { "" };
        nd_print!(ndo, "\n\t    {name} ({tag}), length {len}{colon}")?;

        if tag == TAG_PAD && ndo.vflag > 2 {
            let mut ntag = 1;
            while ttest_len(bp, at, 1) && get_u8(bp, at)? == TAG_PAD {
                at += 1;
                ntag += 1;
            }
            if ntag > 1 {
                nd_print!(ndo, ", occurs {ntag}")?;
            }
        }

        tcheck(bp, at, len)?;

        if tag == TAG_DHCP_MESSAGE && len == 1 {
            let kind = get_u8(bp, at)?;
            let name = tok2str(DHCP_MSG_VALUES, kind)
                .map_or_else(|| format!("Unknown ({kind})"), String::from);
            nd_print!(ndo, "{name}")?;
            at += 1;
            continue;
        }

        if tag == TAG_PARM_REQUEST {
            for idx in 0..len {
                let innertag = get_u8(bp, at + idx)?;
                let entry = tok2str(TAG2STR, innertag).unwrap_or("?Unknown");
                let sep = if idx % 4 == 0 { "\n\t      " } else { ", " };
                nd_print!(ndo, "{sep}{} ({innertag})", entry.get(1..).unwrap_or(""))?;
            }
            at += len;
            continue;
        }

        // Unknown options get a format by the size of their data.
        if c == '?' {
            c = if len & 1 != 0 {
                'b'
            } else if len & 2 != 0 {
                's'
            } else {
                'l'
            };
        }
        let mut first = true;
        match c {
            'a' => {
                nd_print!(ndo, "\"")?;
                let complete = nd_printn(ndo, bp, at, n32(len))?;
                nd_print!(ndo, "\"")?;
                if !complete {
                    return Err(Goto::Trunc);
                }
                at += len;
                len = 0;
            }
            'i' | 'l' | 'L' => {
                while len >= 4 {
                    if !first {
                        nd_print!(ndo, ",")?;
                    }
                    match c {
                        'i' => nd_print!(ndo, "{}", get_ipaddr_string(ndo, bp, at)?)?,
                        'L' => nd_print!(ndo, "{}", get_be_u32(bp, at)?.cast_signed())?,
                        _ => nd_print!(ndo, "{}", get_be_u32(bp, at)?)?,
                    }
                    at += 4;
                    len -= 4;
                    first = false;
                }
            }
            'p' => {
                if len < 8 || len % 8 != 0 {
                    let space = if len == 0 { " " } else { "" };
                    nd_print!(ndo, "{space}[length != N x 8 bytes]")?;
                    at += len;
                    len = 0;
                }
                while len >= 8 {
                    if !first {
                        nd_print!(ndo, ",")?;
                    }
                    nd_print!(ndo, "({}:", get_ipaddr_string(ndo, bp, at)?)?;
                    nd_print!(ndo, "{})", get_ipaddr_string(ndo, bp, at + 4)?)?;
                    at += 8;
                    len -= 8;
                    first = false;
                }
            }
            's' => {
                while len >= 2 {
                    if !first {
                        nd_print!(ndo, ",")?;
                    }
                    nd_print!(ndo, "{}", get_be_u16(bp, at)?)?;
                    at += 2;
                    len -= 2;
                    first = false;
                }
            }
            'B' => {
                if len != 1 {
                    nd_print!(ndo, "[length != 1 byte]")?;
                    nd_print_invalid(ndo)?;
                    at += len;
                    len = 0;
                } else {
                    match get_u8(bp, at)? {
                        0 => nd_print!(ndo, "N")?,
                        1 => nd_print!(ndo, "Y")?,
                        value => nd_print!(ndo, "{value}?")?,
                    }
                    at += 1;
                    len = 0;
                }
            }
            '$' => special_print(ndo, bp, tag, &mut at, &mut len)?,
            _ => {
                // Bytes, in hexadecimal for `x`.
                let hex = c == 'x';
                while len > 0 {
                    if !first {
                        nd_print!(ndo, "{}", if hex { ":" } else { "." })?;
                    }
                    let byte = get_u8(bp, at)?;
                    if hex {
                        nd_print!(ndo, "{byte:02x}")?;
                    } else {
                        nd_print!(ndo, "{byte}")?;
                    }
                    at += 1;
                    len -= 1;
                    first = false;
                }
            }
        }
        if len > 0 {
            nd_print!(ndo, "\n\t  trailing data length {len}")?;
            at += len;
        }
    }
    Ok(())
}

/// Prints the data of an option with a format of its own. `at` and `len`
/// are left on the data that is not printed. print-bootp.c, rfc1048_print,
/// the case `$`.
fn special_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tag: u8,
    at: &mut usize,
    len: &mut usize,
) -> Result<(), Goto> {
    match tag {
        TAG_NETBIOS_NODE | TAG_OPT_OVERLOAD => {
            if *len < 1 {
                nd_print!(ndo, "[length < 1 byte]")?;
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let value = get_u8(bp, *at)?;
            *at += 1;
            *len -= 1;
            let table = if tag == TAG_NETBIOS_NODE {
                NBO2STR
            } else {
                OO2STR
            };
            nd_print!(
                ndo,
                "{}",
                tok2str_or_else(table, value, |v| format!("#{v}"))
            )?;
        }
        TAG_CLIENT_FQDN => {
            if *len < 3 {
                nd_print!(ndo, "[length < 3 bytes]")?;
                nd_print_invalid(ndo)?;
                *at += *len;
                *len = 0;
                return Ok(());
            }
            let flags = get_u8(bp, *at)?;
            if flags & 0xf0 != 0 {
                nd_print!(ndo, "[MBZ nibble 0x{:x} != 0] ", flags >> 4)?;
                nd_print_invalid(ndo)?;
            }
            if flags & 0x0f != 0 {
                nd_print!(ndo, "[{}] ", client_fqdn_flags(flags))?;
            }
            let rcode1 = get_u8(bp, *at + 1)?;
            let rcode2 = get_u8(bp, *at + 2)?;
            if rcode1 != 0 || rcode2 != 0 {
                nd_print!(ndo, "{rcode1}/{rcode2} ")?;
            }
            *at += 3;
            *len -= 3;
            quoted_print(ndo, bp, at, len)?;
        }
        TAG_CLIENT_ID => {
            if *len < 1 {
                nd_print!(ndo, "[length < 1 byte]")?;
                nd_print_invalid(ndo)?;
                return Ok(());
            }
            let kind = get_u8(bp, *at)?;
            *at += 1;
            *len -= 1;
            if kind == 0 {
                quoted_print(ndo, bp, at, len)?;
            } else {
                let name = tok2str(ARP2STR, kind)
                    .map_or_else(|| format!("hardware-type {kind},"), String::from);
                nd_print!(ndo, "{name} ")?;
                for i in 0..*len {
                    let sep = if i == 0 { "" } else { ":" };
                    nd_print!(ndo, "{sep}{:02x}", get_u8(bp, *at + i)?)?;
                }
                *at += *len;
                *len = 0;
            }
        }
        TAG_AGENT_CIRCUIT => agent_print(ndo, bp, at, len)?,
        TAG_CLASSLESS_STATIC_RT | TAG_CLASSLESS_STA_RT_MS => classless_print(ndo, bp, at, len)?,
        TAG_USER_CLASS => user_class_print(ndo, bp, at, len)?,
        TAG_SZTP_REDIRECT => {
            // A list of URIs of bootstrap servers, each after its length of
            // 2 bytes. RFC 8572, section 8.3.
            while *len >= 2 {
                let uri_len = usize::from(get_be_u16(bp, *at)?);
                *at += 2;
                *len -= 2;
                nd_print!(ndo, "\n\t\t    length {uri_len}: ")?;
                if *len < uri_len {
                    nd_print!(ndo, "length goes past end of option")?;
                    *at += *len;
                    *len = 0;
                    break;
                }
                nd_print!(ndo, "\"")?;
                nd_printjn(ndo, bp, *at, n32(uri_len))?;
                nd_print!(ndo, "\"")?;
                *len -= uri_len;
                *at += uri_len;
            }
            if *len != 0 {
                nd_print!(ndo, "[length < 2 bytes]")?;
                nd_print_invalid(ndo)?;
            }
        }
        _ => {
            nd_print!(ndo, "[unknown special tag {tag}, size {len}]")?;
            *at += *len;
            *len = 0;
        }
    }
    Ok(())
}

/// Prints the rest of an option as a quoted string.
fn quoted_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    at: &mut usize,
    len: &mut usize,
) -> Result<(), Goto> {
    nd_print!(ndo, "\"")?;
    let complete = nd_printn(ndo, bp, *at, n32(*len))?;
    nd_print!(ndo, "\"")?;
    if !complete {
        return Err(Goto::Trunc);
    }
    *at += *len;
    *len = 0;
    Ok(())
}

/// The suboptions of the relay agent information option, RFC 3046.
fn agent_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    at: &mut usize,
    len: &mut usize,
) -> Result<(), Goto> {
    while *len >= 2 {
        let subopt = get_u8(bp, *at)?;
        let suboptlen = usize::from(get_u8(bp, *at + 1)?);
        *at += 2;
        *len -= 2;
        let name = tok2str(AGENT_SUBOPTION_VALUES, subopt).unwrap_or("Unknown");
        nd_print!(
            ndo,
            "\n\t      {name} SubOption {subopt}, length {suboptlen}: "
        )?;
        if suboptlen > *len {
            nd_print!(ndo, "length goes past end of option")?;
            *at += *len;
            *len = 0;
            break;
        }
        match subopt {
            AGENT_SUBOPTION_CIRCUIT_ID
            | AGENT_SUBOPTION_REMOTE_ID
            | AGENT_SUBOPTION_SUBSCRIBER_ID => {
                if !nd_printn(ndo, bp, *at, n32(suboptlen))? {
                    return Err(Goto::Trunc);
                }
            }
            _ => {
                print_unknown_data(ndo, bp, *at, "\n\t\t", n32(suboptlen))?;
            }
        }
        *len -= suboptlen;
        *at += suboptlen;
    }
    Ok(())
}

/// The routes of the classless static route options, RFC 3442. Each has
/// the width of its mask, the significant bytes of the destination and
/// the router.
fn classless_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    at: &mut usize,
    len: &mut usize,
) -> Result<(), Goto> {
    if *len < 5 {
        nd_print!(ndo, "[length < 5 bytes]")?;
        nd_print_invalid(ndo)?;
        *at += *len;
        *len = 0;
        return Ok(());
    }
    let mut first = true;
    while *len > 0 {
        if !first {
            nd_print!(ndo, ",")?;
        }
        let mask_width = get_u8(bp, *at)?;
        *at += 1;
        *len -= 1;
        if mask_width > 32 {
            nd_print!(ndo, "[Mask width ({mask_width}) > 32]")?;
            nd_print_invalid(ndo)?;
            *at += *len;
            *len = 0;
            break;
        }
        let significant = usize::from(mask_width.div_ceil(8));
        if *len < significant + 4 {
            nd_print!(
                ndo,
                "[Remaining length ({len}) < {} bytes]",
                significant + 4
            )?;
            nd_print_invalid(ndo)?;
            *at += *len;
            *len = 0;
            break;
        }
        nd_print!(ndo, "(")?;
        if mask_width == 0 {
            nd_print!(ndo, "default")?;
        } else {
            for i in 0..significant {
                let sep = if i > 0 { "." } else { "" };
                nd_print!(ndo, "{sep}{}", get_u8(bp, *at)?)?;
                *at += 1;
            }
            for _ in significant..4 {
                nd_print!(ndo, ".0")?;
            }
            nd_print!(ndo, "/{mask_width}")?;
        }
        nd_print!(ndo, ":{})", get_ipaddr_string(ndo, bp, *at)?)?;
        *at += 4;
        *len -= significant + 4;
        first = false;
    }
    Ok(())
}

/// The instances of the user class option, RFC 3004, each after its
/// length.
fn user_class_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    at: &mut usize,
    len: &mut usize,
) -> Result<(), Goto> {
    if *len < 2 {
        nd_print!(ndo, "[length < 2 bytes]")?;
        nd_print_invalid(ndo)?;
        *at += *len;
        *len = 0;
        return Ok(());
    }
    let mut number = 1;
    while *len > 0 {
        let suboptlen = usize::from(get_u8(bp, *at)?);
        *at += 1;
        *len -= 1;
        nd_print!(ndo, "\n\t      instance#{number}: ")?;
        if suboptlen == 0 {
            nd_print!(ndo, "[suboption length == 0]")?;
            nd_print_invalid(ndo)?;
            *at += *len;
            *len = 0;
            break;
        }
        if *len < suboptlen {
            // The original leaves the bracket open.
            nd_print!(ndo, "[length {len} < suboption length {suboptlen}")?;
            nd_print_invalid(ndo)?;
            *at += *len;
            *len = 0;
            break;
        }
        nd_print!(ndo, "\"")?;
        let complete = nd_printn(ndo, bp, *at, n32(suboptlen))?;
        nd_print!(ndo, "\"")?;
        if !complete {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, ", length {suboptlen}")?;
        number += 1;
        *len -= suboptlen;
        *at += suboptlen;
    }
    Ok(())
}

/// Prints the vendor area of CMU. print-bootp.c, cmu_print.
fn cmu_print(ndo: &mut Netdissect, bp: &[u8]) -> Result<(), Goto> {
    // The offsets of the fields of struct cmu_vend.
    const V_FLAGS: usize = 4;
    const V_SMASK: usize = 8;
    const V_DGATE: usize = 12;
    nd_print!(ndo, " vend-cmu")?;

    // Only unknown bits of the flags are printed, and only from the first
    // byte of the field like in the original.
    tcheck(bp, V_FLAGS, 4)?;
    let v_flags = get_u8(bp, V_FLAGS)?;
    if v_flags & !VF_SMASK != 0 {
        nd_print!(ndo, " F:0x{v_flags:x}")?;
    }
    let smask = if v_flags & VF_SMASK != 0 { "SM" } else { "SM*" };
    for (offset, name) in [
        (V_DGATE, "DG"),
        (V_SMASK, smask),
        (16, "NS1"),
        (20, "NS2"),
        (24, "IEN1"),
        (28, "IEN2"),
        (32, "TS1"),
        (36, "TS2"),
    ] {
        tcheck(bp, offset, 4)?;
        if get_be_u32(bp, offset)? != 0 {
            nd_print!(ndo, " {name}:{}", get_ipaddr_string(ndo, bp, offset)?)?;
        }
    }
    Ok(())
}

/// The letters of the flags of the client FQDN option, RFC 4702.
/// print-bootp.c, client_fqdn_flags.
fn client_fqdn_flags(flags: u8) -> String {
    [
        (CLIENT_FQDN_FLAGS_S, 'S'),
        (CLIENT_FQDN_FLAGS_O, 'O'),
        (CLIENT_FQDN_FLAGS_E, 'E'),
        (CLIENT_FQDN_FLAGS_N, 'N'),
    ]
    .iter()
    .filter(|&&(bit, _)| flags & bit != 0)
    .map(|&(_, letter)| letter)
    .collect()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, number, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-bootp.c");
        let mut defines = c_defines(&source);
        // The tags are defined as `((uint8_t) N)`.
        for line in source.lines() {
            let mut words = line.split_whitespace();
            let (Some("#define"), Some(name)) = (words.next(), words.next()) else {
                continue;
            };
            if !name.starts_with("TAG_") {
                continue;
            }
            let (Some("((uint8_t)"), Some(value), None) =
                (words.next(), words.next(), words.next())
            else {
                panic!("{line}");
            };
            let value = value.strip_suffix(')').expect(line);
            defines.insert(name, number(value).expect(line));
        }
        let constants = rust_constants(include_str!("print_bootp.rs"));
        assert_eq!(constants.len(), defines.len());
        for (name, value) in constants {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        let tables = [
            (values(BOOTP_FLAG_VALUES), "bootp_flag_values"),
            (values(BOOTP_OP_VALUES), "bootp_op_values"),
            (values(TAG2STR), "tag2str"),
            (values(OO2STR), "oo2str"),
            (values(NBO2STR), "nbo2str"),
            (values(ARP2STR), "arp2str"),
            (values(DHCP_MSG_VALUES), "dhcp_msg_values"),
            (values(AGENT_SUBOPTION_VALUES), "agent_suboption_values"),
        ];
        for (table, name) in &tables {
            assert_eq!(*table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    /// The output of bootp_print with -n and `vflag`.
    fn print(data: &[u8], vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            let length = u32::try_from(data.len()).expect("a small message");
            if let Err(stop) = bootp_print(&mut ndo, data, length) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// A request from 00:11:22:33:44:55 with the xid 0x12345678 and the
    /// RFC 1048 cookie.
    fn message() -> Vec<u8> {
        let mut data = vec![0; BP_VEND];
        data[BP_OP] = BOOTPREQUEST;
        data[BP_HTYPE] = 1;
        data[BP_HLEN] = 6;
        data[BP_XID..BP_XID + 4].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        data[BP_CHADDR..BP_CHADDR + 6].copy_from_slice(&[0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        data.extend_from_slice(&VM_RFC1048);
        data
    }

    /// The output with `vflag` of 1 or more up to the magic cookie of
    /// `message`, for a message of `length` bytes.
    fn head(length: usize, vflag: u32) -> String {
        let flags = if vflag > 1 { " (0x0000)" } else { "" };
        format!(
            "BOOTP/DHCP, Request from 00:11:22:33:44:55, length {length}, xid 0x12345678, \
             Flags [none]{flags}\n\t  Client-Ethernet-Address 00:11:22:33:44:55\n\t  \
             Vendor-rfc1048 Extensions\n\t    Magic Cookie 0x63825363"
        )
    }

    /// The output with `vflag` of `message` with the options `options`,
    /// after the magic cookie.
    fn options(options: &[u8], vflag: u32) -> String {
        let mut data = message();
        data.extend_from_slice(options);
        let out = print(&data, vflag);
        let head = head(data.len(), vflag);
        out.strip_prefix(&head)
            .unwrap_or_else(|| panic!("{out}"))
            .to_string()
    }

    #[test]
    fn header_without_v() {
        let mut data = message();
        assert_eq!(
            print(&data, 0),
            "BOOTP/DHCP, Request from 00:11:22:33:44:55, length 240"
        );
        data[BP_OP] = BOOTPREPLY;
        assert_eq!(print(&data, 0), "BOOTP/DHCP, Reply, length 240");
        data[BP_OP] = 3;
        assert_eq!(print(&data, 0), "BOOTP/DHCP, unknown (0x03), length 240");
        // The address of other hardware is left out.
        data[BP_OP] = BOOTPREQUEST;
        data[BP_HLEN] = 8;
        assert_eq!(print(&data, 0), "BOOTP/DHCP, Request, length 240");
    }

    #[test]
    fn header_fields() {
        let mut data = message();
        assert_eq!(print(&data, 1), head(240, 1));
        data[BP_HTYPE] = 6;
        data[BP_HOPS] = 2;
        data[BP_XID..BP_XID + 4].copy_from_slice(&[0, 0, 0, 1]);
        data[BP_SECS + 1] = 3;
        data[BP_FLAGS] = 0x80;
        for (offset, byte) in [
            (BP_CIADDR, 1),
            (BP_YIADDR, 2),
            (BP_SIADDR, 3),
            (BP_GIADDR, 4),
        ] {
            data[offset..offset + 4].copy_from_slice(&[10, 0, 0, byte]);
        }
        let vend = "\n\t  Vendor-rfc1048 Extensions\n\t    Magic Cookie 0x63825363";
        assert_eq!(
            print(&data, 2),
            format!(
                "BOOTP/DHCP, Request, length 240, htype 6, hlen 6, hops 2, xid 0x1, secs 3, \
                 Flags [Broadcast] (0x8000)\n\t  Client-IP 10.0.0.1\n\t  Your-IP 10.0.0.2\
                 \n\t  Server-IP 10.0.0.3\n\t  Gateway-IP 10.0.0.4{vend}"
            )
        );
        data[BP_HTYPE] = 1;
        data[BP_HLEN] = 16;
        data[BP_FLAGS] = 0x01;
        assert!(print(&data, 1).starts_with(
            "BOOTP/DHCP, Request, length 240, hlen 16, hops 2, xid 0x1, secs 3, Flags [none]\n"
        ));
    }

    #[test]
    fn server_and_file_names() {
        let mut data = message();
        data[BP_SNAME..BP_SNAME + 3].copy_from_slice(b"srv");
        data[BP_FILE..BP_FILE + 4].copy_from_slice(b"boot");
        let out = print(&data, 1);
        let names = "\n\t  sname \"srv\"\n\t  file \"boot\"\n\t  Vendor";
        assert!(out.contains(names), "{out}");

        // A name without its end in the capture is cut.
        let out = print(&data[..BP_SNAME + 2], 1);
        assert!(out.ends_with("\n\t  sname \"sr\" [|bootp]"), "{out}");
        let out = print(&data[..BP_FILE + 3], 1);
        assert!(out.ends_with("\n\t  file \"boo\" [|bootp]"), "{out}");

        // So is a name that fills its field without a NUL.
        data[BP_SNAME..BP_FILE].fill(b'a');
        let out = print(&data, 1);
        let full = format!("\n\t  sname \"{}\" [|bootp]", "a".repeat(64));
        assert!(out.ends_with(&full), "{out}");
    }

    #[test]
    fn vendor_areas() {
        let mut data = message();
        data[BP_VEND..].copy_from_slice(&[0, 0, 0, 5]);
        let out = print(&data, 1);
        assert!(
            out.ends_with("Address 00:11:22:33:44:55\n\t  Vendor-#0x5"),
            "{out}"
        );
        data[BP_VEND + 3] = 0;
        assert!(print(&data, 1).ends_with("Address 00:11:22:33:44:55"));
        // The vendor area must be there.
        let out = print(&data[..BP_VEND + 3], 1);
        assert!(out.ends_with("Address 00:11:22:33:44:55 [|bootp]"), "{out}");
    }

    #[test]
    fn cmu_vendor_area() {
        let mut data = message();
        data[BP_VEND..].copy_from_slice(&VM_CMU);
        let mut cmu = vec![0; 60];
        cmu[0] = 3;
        cmu[4..8].copy_from_slice(&[255, 0, 0, 0]);
        cmu[8..12].copy_from_slice(&[1, 2, 3, 4]);
        cmu[32..36].copy_from_slice(&[5, 6, 7, 8]);
        data.extend_from_slice(&cmu);
        let out = print(&data, 1);
        assert!(
            out.ends_with(" vend-cmu F:0x3 DG:1.2.3.4 SM:255.0.0.0 TS2:5.6.7.8"),
            "{out}"
        );
        data[BP_VEND + 4] = 0;
        let out = print(&data, 1);
        assert!(
            out.ends_with(" vend-cmu DG:1.2.3.4 SM*:255.0.0.0 TS2:5.6.7.8"),
            "{out}"
        );
        let out = print(&data[..BP_VEND + 20], 1);
        assert!(
            out.ends_with(" vend-cmu DG:1.2.3.4 SM*:255.0.0.0 [|bootp]"),
            "{out}"
        );
        let out = print(&data[..BP_VEND + 7], 1);
        assert!(out.ends_with(" vend-cmu [|bootp]"), "{out}");
    }

    #[test]
    fn numbers_and_addresses() {
        assert_eq!(
            options(&[1, 4, 255, 255, 255, 0, 2, 4, 255, 255, 255, 255], 1),
            "\n\t    Subnet-Mask (1), length 4: 255.255.255.0\
             \n\t    Time-Zone (2), length 4: -1"
        );
        assert_eq!(
            options(&[3, 8, 10, 0, 0, 1, 10, 0, 0, 2, 51, 4, 0, 0, 1, 0], 1),
            "\n\t    Default-Gateway (3), length 8: 10.0.0.1,10.0.0.2\
             \n\t    Lease-Time (51), length 4: 256"
        );
        assert_eq!(
            options(&[26, 4, 5, 220, 0, 1, 23, 1, 64, 43, 3, 1, 2, 3], 1),
            "\n\t    MTU (26), length 4: 1500,1\n\t    TTL (23), length 1: 64\
             \n\t    Vendor-Option (43), length 3: 1.2.3"
        );
        // Data that is too short for one more item is left over.
        assert_eq!(
            options(&[3, 6, 10, 0, 0, 1, 7, 7, 13, 1, 9], 1),
            "\n\t    Default-Gateway (3), length 6: 10.0.0.1\n\t  trailing data length 2\
             \n\t    BS (13), length 1: \n\t  trailing data length 1"
        );
    }

    #[test]
    fn address_pairs() {
        assert_eq!(
            options(&[33, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 8, 8, 8, 8], 1),
            "\n\t    Static-Route (33), length 16: (1.2.3.4:5.6.7.8),(9.9.9.9:8.8.8.8)"
        );
        assert_eq!(
            options(&[21, 0, 21, 4, 1, 2, 3, 4], 1),
            "\n\t    PF (21), length 0 [length != N x 8 bytes]\
             \n\t    PF (21), length 4: [length != N x 8 bytes]"
        );
    }

    #[test]
    fn booleans() {
        assert_eq!(
            options(&[19, 1, 0, 20, 1, 1, 27, 1, 5, 29, 2, 1, 1], 1),
            "\n\t    IPF (19), length 1: N\n\t    SRT (20), length 1: Y\
             \n\t    LSN (27), length 1: 5?\
             \n\t    MD (29), length 2: [length != 1 byte] (invalid)"
        );
    }

    #[test]
    fn strings() {
        assert_eq!(
            options(&[12, 4, b'h', b'o', b's', b't', 15, 0], 1),
            "\n\t    Hostname (12), length 4: \"host\"\n\t    Domain-Name (15), length 0\"\""
        );
    }

    #[test]
    fn dhcp_messages_and_parameter_requests() {
        assert_eq!(
            options(&[53, 1, 3, 53, 1, 99, 53, 2, 3, 1], 1),
            "\n\t    DHCP-Message (53), length 1: Request\
             \n\t    DHCP-Message (53), length 1: Unknown (99)\
             \n\t    DHCP-Message (53), length 2: 3.1"
        );
        assert_eq!(
            options(&[55, 5, 1, 3, 6, 15, 200], 1),
            "\n\t    Parameter-Request (55), length 5: \
             \n\t      Subnet-Mask (1), Default-Gateway (3), Domain-Name-Server (6), \
             Domain-Name (15)\n\t      Unknown (200)"
        );
    }

    #[test]
    fn unknown_options_by_size() {
        assert_eq!(
            options(&[200, 3, 1, 2, 3, 201, 2, 1, 2, 202, 4, 0, 0, 1, 0], 1),
            "\n\t    Unknown (200), length 3: 1.2.3\n\t    Unknown (201), length 2: 258\
             \n\t    Unknown (202), length 4: 256"
        );
    }

    #[test]
    fn pad_and_end() {
        // Without -vvv they end the options without a word.
        assert_eq!(
            options(&[0, 0, 23, 1, 64, 255, 23, 1, 1], 2),
            "\n\t    TTL (23), length 1: 64"
        );
        assert_eq!(
            options(&[0, 0, 0, 23, 1, 64, 0, 255, 23, 1, 1], 3),
            "\n\t    PAD (0), length 0, occurs 3\n\t    TTL (23), length 1: 64\
             \n\t    PAD (0), length 0\n\t    END (255), length 0\
             \n\t    TTL (23), length 1: 1"
        );
    }

    #[test]
    fn cut_options() {
        assert_eq!(
            options(&[12, 10, b'a', b'b'], 1),
            "\n\t    Hostname (12), length 10:  [|bootp]"
        );
        assert_eq!(options(&[12], 1), " [Truncated]");
    }

    #[test]
    fn netbios_nodes_and_overload() {
        assert_eq!(
            options(&[46, 1, 8, 46, 1, 3, 46, 0, 52, 1, 3, 52, 2, 1, 7], 1),
            "\n\t    Netbios-Node (46), length 1: h-node\
             \n\t    Netbios-Node (46), length 1: #3\
             \n\t    Netbios-Node (46), length 0[length < 1 byte] (invalid)\
             \n\t    OO (52), length 1: file+sname\
             \n\t    OO (52), length 2: file\n\t  trailing data length 1"
        );
    }

    #[test]
    fn client_fqdn() {
        assert_eq!(
            options(&[81, 6, 0x31, 0, 255, b'a', b'.', b'b', 81, 3, 0, 0, 0], 1),
            "\n\t    FQDN (81), length 6: [MBZ nibble 0x3 != 0]  (invalid)[S] 0/255 \"a.b\"\
             \n\t    FQDN (81), length 3: \"\""
        );
        assert_eq!(
            options(&[81, 3, 0x0f, 1, 2, 81, 2, 0, 0], 1),
            "\n\t    FQDN (81), length 3: [SOEN] 1/2 \"\"\
             \n\t    FQDN (81), length 2: [length < 3 bytes] (invalid)"
        );
    }

    #[test]
    fn client_ids() {
        assert_eq!(
            options(&[61, 4, 0, b'a', b'b', b'c', 61, 3, 1, 0xaa, 0xbb], 1),
            "\n\t    Client-ID (61), length 4: \"abc\"\
             \n\t    Client-ID (61), length 3: ether aa:bb"
        );
        assert_eq!(
            options(&[61, 2, 99, 0xaa, 61, 0], 1),
            "\n\t    Client-ID (61), length 2: hardware-type 99, aa\
             \n\t    Client-ID (61), length 0[length < 1 byte] (invalid)"
        );
    }

    #[test]
    fn agent_information() {
        assert_eq!(
            options(&[82, 12, 1, 3, b'a', b'b', b'1', 9, 2, 1, 2, 2, 9, b'x'], 1),
            "\n\t    Agent-Information (82), length 12: \
             \n\t      Circuit-ID SubOption 1, length 3: ab1\
             \n\t      Unknown SubOption 9, length 2: \n\t\t0x0000:  0102\
             \n\t      Remote-ID SubOption 2, length 9: length goes past end of option"
        );
        // A single byte is left over.
        assert_eq!(
            options(&[82, 3, 6, 0, 7], 1),
            "\n\t    Agent-Information (82), length 3: \
             \n\t      Subscriber-ID SubOption 6, length 0: \n\t  trailing data length 1"
        );
    }

    #[test]
    fn classless_static_routes() {
        assert_eq!(
            options(
                &[121, 13, 24, 192, 168, 1, 10, 0, 0, 1, 0, 10, 0, 0, 254],
                1
            ),
            "\n\t    Classless-Static-Route (121), length 13: \
             (192.168.1.0/24:10.0.0.1),(default:10.0.0.254)"
        );
        // The bytes of the destination are printed without the mask.
        assert_eq!(
            options(&[249, 7, 9, 10, 255, 1, 2, 3, 4], 1),
            "\n\t    Classless-Static-Route-Microsoft (249), length 7: (10.255.0.0/9:1.2.3.4)"
        );
        assert_eq!(
            options(
                &[
                    121, 5, 33, 1, 2, 3, 4, 121, 5, 16, 10, 1, 1, 2, 121, 4, 0, 1, 2, 3
                ],
                1
            ),
            "\n\t    Classless-Static-Route (121), length 5: [Mask width (33) > 32] (invalid)\
             \n\t    Classless-Static-Route (121), length 5: \
             [Remaining length (4) < 6 bytes] (invalid)\
             \n\t    Classless-Static-Route (121), length 4: [length < 5 bytes] (invalid)"
        );
    }

    #[test]
    fn user_classes() {
        assert_eq!(
            options(&[77, 7, 3, b'a', b'b', b'c', 2, b'x', b'y'], 1),
            "\n\t    User-Class (77), length 7: \
             \n\t      instance#1: \"abc\", length 3\n\t      instance#2: \"xy\", length 2"
        );
        assert_eq!(
            options(&[77, 2, 0, 1, 77, 2, 5, b'a', 77, 1, 1], 1),
            "\n\t    User-Class (77), length 2: \
             \n\t      instance#1: [suboption length == 0] (invalid)\
             \n\t    User-Class (77), length 2: \
             \n\t      instance#1: [length 1 < suboption length 5 (invalid)\
             \n\t    User-Class (77), length 1: [length < 2 bytes] (invalid)"
        );
    }

    #[test]
    fn sztp_redirects() {
        assert_eq!(
            options(&[143, 5, 0, 3, b'a', b'b', b'c', 143, 3, 0, 9, b'a'], 1),
            "\n\t    SZTP-Redirect (143), length 5: \n\t\t    length 3: \"abc\"\
             \n\t    SZTP-Redirect (143), length 3: \
             \n\t\t    length 9: length goes past end of option"
        );
        assert_eq!(
            options(&[143, 4, 0, 1, b'a', 7], 1),
            "\n\t    SZTP-Redirect (143), length 4: \n\t\t    length 1: \"a\"\
             [length < 2 bytes] (invalid)\n\t  trailing data length 1"
        );
    }

    #[test]
    fn client_fqdn_flag_letters() {
        assert_eq!(client_fqdn_flags(0), "");
        assert_eq!(client_fqdn_flags(0x05), "SE");
        assert_eq!(client_fqdn_flags(0xff), "SOEN");
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let mut data = message();
        data[BP_SNAME] = b'x';
        data[BP_FILE] = b'y';
        data.extend_from_slice(&[
            0, 0, 1, 4, 255, 255, 255, 0, 53, 1, 1, 55, 3, 1, 3, 6, 61, 7, 1, 0, 1, 2, 3, 4, 5, 81,
            5, 0x31, 0, 0, b'a', b'b', 82, 6, 1, 1, b'c', 9, 1, 0, 121, 5, 8, 10, 1, 1, 1, 77, 3,
            2, b'u', b'v', 143, 4, 0, 2, b'h', b'i', 33, 8, 1, 2, 3, 4, 5, 6, 7, 8, 19, 1, 1, 200,
            3, 1, 2, 3, 255,
        ]);
        for cut in 0..=data.len() {
            for vflag in 0..4 {
                print(&data[..cut], vflag);
            }
        }
        for at in BP_VEND..data.len() {
            for byte in [0, 1, 2, 5, 0x7f, 0x80, 0xff] {
                let mut bad = data.clone();
                bad[at] = byte;
                print(&bad, 3);
            }
        }
        let mut cmu = message();
        cmu[BP_VEND..].copy_from_slice(&VM_CMU);
        cmu.extend_from_slice(&[0xff; 40]);
        for cut in 0..=cmu.len() {
            print(&cmu[..cut], 1);
        }
    }
}
