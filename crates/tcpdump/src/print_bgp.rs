// Copyright (C) 1999 WIDE Project.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. Neither the name of the project nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
// Extensively modified by Hannes Gredler (hannes@gredler.at) for more
// complete BGP support.
//
// specification: RFC 4271

//! Border Gateway Protocol (BGP), after print-bgp.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{
    get_ip6addr_string, get_ipaddr_string, get_isonsap_string, isonsap_string,
};
use crate::af::{AF_VALUES, AFNUM_INET, AFNUM_INET6, AFNUM_L2VPN, AFNUM_NSAP, AFNUM_VPLS};
use crate::extract::{
    after, get_be_u16, get_be_u24, get_be_u32, get_be_u64, get_bytes, get_u8, ttest_len,
};
use crate::l2vpn::L2VPN_ENCAPS_VALUES;
use crate::netdissect::{
    Goto, Netdissect, PrintResult, Stop, Truncated, nd_print, tcheck, trunc_here,
};
use crate::print_ascii::hex_print;
use crate::util_print::{
    bittok2str, nd_print_invalid, nd_print_trunc, nd_printn_get, print_unknown_data, printf_fixed,
    tok2str,
};

/// The common header of the messages, struct bgp.
pub const BGP_SIZE: usize = 19;
const BGP_LEN: usize = 16;
const BGP_TYPE: usize = 18;
const BGP_MARKER: [u8; 16] = [0xff; 16];

pub const BGP_OPEN: u8 = 1;
pub const BGP_UPDATE: u8 = 2;
pub const BGP_NOTIFICATION: u8 = 3;
pub const BGP_KEEPALIVE: u8 = 4;
pub const BGP_ROUTE_REFRESH: u8 = 5;

const BGP_MSG_VALUES: &[(u8, &str)] = &[
    (BGP_OPEN, "Open"),
    (BGP_UPDATE, "Update"),
    (BGP_NOTIFICATION, "Notification"),
    (BGP_KEEPALIVE, "Keepalive"),
    (BGP_ROUTE_REFRESH, "Route Refresh"),
];

/// struct bgp_open after the common header.
pub const BGP_OPEN_SIZE: usize = 29;
const BGPO_VERSION: usize = 19;
const BGPO_MYAS: usize = 20;
const BGPO_HOLDTIME: usize = 22;
const BGPO_ID: usize = 24;
const BGPO_OPTLEN: usize = 28;

pub const BGP_OPT_SIZE: usize = 2;
pub const BGP_CAP_HEADER_SIZE: usize = 2;

/// struct bgp_notification after the common header.
pub const BGP_NOTIFICATION_SIZE: usize = 21;
const BGPN_MAJOR: usize = 19;
const BGPN_MINOR: usize = 20;

/// struct bgp_route_refresh after the common header.
pub const BGP_ROUTE_REFRESH_SIZE: usize = 23;
const BGP_ROUTE_REFRESH_AFI: usize = 19;
const BGP_ROUTE_REFRESH_SAFI: usize = 22;

pub const BGPTYPE_ORIGIN: u8 = 1;
pub const BGPTYPE_AS_PATH: u8 = 2;
pub const BGPTYPE_NEXT_HOP: u8 = 3;
pub const BGPTYPE_MULTI_EXIT_DISC: u8 = 4;
pub const BGPTYPE_LOCAL_PREF: u8 = 5;
pub const BGPTYPE_ATOMIC_AGGREGATE: u8 = 6;
pub const BGPTYPE_AGGREGATOR: u8 = 7;
pub const BGPTYPE_COMMUNITIES: u8 = 8;
pub const BGPTYPE_ORIGINATOR_ID: u8 = 9;
pub const BGPTYPE_CLUSTER_LIST: u8 = 10;
pub const BGPTYPE_DPA: u8 = 11;
pub const BGPTYPE_ADVERTISERS: u8 = 12;
pub const BGPTYPE_RCID_PATH: u8 = 13;
pub const BGPTYPE_MP_REACH_NLRI: u8 = 14;
pub const BGPTYPE_MP_UNREACH_NLRI: u8 = 15;
pub const BGPTYPE_EXTD_COMMUNITIES: u8 = 16;
pub const BGPTYPE_AS4_PATH: u8 = 17;
pub const BGPTYPE_AGGREGATOR4: u8 = 18;
pub const BGPTYPE_PMSI_TUNNEL: u8 = 22;
pub const BGPTYPE_TUNNEL_ENCAP: u8 = 23;
pub const BGPTYPE_TRAFFIC_ENG: u8 = 24;
pub const BGPTYPE_IPV6_EXTD_COMMUNITIES: u8 = 25;
pub const BGPTYPE_AIGP: u8 = 26;
pub const BGPTYPE_PE_DISTINGUISHER_LABEL: u8 = 27;
pub const BGPTYPE_ENTROPY_LABEL: u8 = 28;
pub const BGPTYPE_LARGE_COMMUNITY: u8 = 32;
pub const BGPTYPE_ATTR_SET: u8 = 128;

const BGP_ATTR_VALUES: &[(u8, &str)] = &[
    (BGPTYPE_ORIGIN, "Origin"),
    (BGPTYPE_AS_PATH, "AS Path"),
    (BGPTYPE_AS4_PATH, "AS4 Path"),
    (BGPTYPE_NEXT_HOP, "Next Hop"),
    (BGPTYPE_MULTI_EXIT_DISC, "Multi Exit Discriminator"),
    (BGPTYPE_LOCAL_PREF, "Local Preference"),
    (BGPTYPE_ATOMIC_AGGREGATE, "Atomic Aggregate"),
    (BGPTYPE_AGGREGATOR, "Aggregator"),
    (BGPTYPE_AGGREGATOR4, "Aggregator4"),
    (BGPTYPE_COMMUNITIES, "Community"),
    (BGPTYPE_ORIGINATOR_ID, "Originator ID"),
    (BGPTYPE_CLUSTER_LIST, "Cluster List"),
    (BGPTYPE_DPA, "DPA"),
    (BGPTYPE_ADVERTISERS, "Advertisers"),
    (BGPTYPE_RCID_PATH, "RCID Path / Cluster ID"),
    (BGPTYPE_MP_REACH_NLRI, "Multi-Protocol Reach NLRI"),
    (BGPTYPE_MP_UNREACH_NLRI, "Multi-Protocol Unreach NLRI"),
    (BGPTYPE_EXTD_COMMUNITIES, "Extended Community"),
    (BGPTYPE_PMSI_TUNNEL, "PMSI Tunnel"),
    (BGPTYPE_TUNNEL_ENCAP, "Tunnel Encapsulation"),
    (BGPTYPE_TRAFFIC_ENG, "Traffic Engineering"),
    (BGPTYPE_IPV6_EXTD_COMMUNITIES, "IPv6 Extended Community"),
    (BGPTYPE_AIGP, "Accumulated IGP Metric"),
    (BGPTYPE_PE_DISTINGUISHER_LABEL, "PE Distinguisher Label"),
    (BGPTYPE_ENTROPY_LABEL, "Entropy Label"),
    (BGPTYPE_LARGE_COMMUNITY, "Large Community"),
    (BGPTYPE_ATTR_SET, "Attribute Set"),
    (255, "Reserved for development"),
];

pub const BGP_AS_SET: u8 = 1;
pub const BGP_AS_SEQUENCE: u8 = 2;
pub const BGP_CONFED_AS_SEQUENCE: u8 = 3;
pub const BGP_CONFED_AS_SET: u8 = 4;

const BGP_AS_PATH_SEGMENT_OPEN_VALUES: &[(u8, &str)] = &[
    (BGP_AS_SEQUENCE, ""),
    (BGP_AS_SET, "{ "),
    (BGP_CONFED_AS_SEQUENCE, "( "),
    (BGP_CONFED_AS_SET, "({ "),
];

const BGP_AS_PATH_SEGMENT_CLOSE_VALUES: &[(u8, &str)] = &[
    (BGP_AS_SEQUENCE, ""),
    (BGP_AS_SET, "}"),
    (BGP_CONFED_AS_SEQUENCE, ")"),
    (BGP_CONFED_AS_SET, "})"),
];

pub const BGP_OPT_AUTH: u8 = 1;
pub const BGP_OPT_CAP: u8 = 2;

const BGP_OPT_VALUES: &[(u8, &str)] = &[
    (BGP_OPT_AUTH, "Authentication Information"),
    (BGP_OPT_CAP, "Capabilities Advertisement"),
];

pub const BGP_CAPCODE_MP: u8 = 1;
pub const BGP_CAPCODE_RR: u8 = 2;
pub const BGP_CAPCODE_ORF: u8 = 3;
pub const BGP_CAPCODE_MR: u8 = 4;
pub const BGP_CAPCODE_EXT_NH: u8 = 5;
pub const BGP_CAPCODE_ML: u8 = 8;
pub const BGP_CAPCODE_RESTART: u8 = 64;
pub const BGP_CAPCODE_AS_NEW: u8 = 65;
pub const BGP_CAPCODE_DYN_CAP: u8 = 67;
pub const BGP_CAPCODE_MULTISESS: u8 = 68;
pub const BGP_CAPCODE_ADD_PATH: u8 = 69;
pub const BGP_CAPCODE_ENH_RR: u8 = 70;
pub const BGP_CAPCODE_LLGR: u8 = 71;
pub const BGP_CAPCODE_RR_CISCO: u8 = 128;

const BGP_CAPCODE_VALUES: &[(u8, &str)] = &[
    (BGP_CAPCODE_MP, "Multiprotocol Extensions"),
    (BGP_CAPCODE_RR, "Route Refresh"),
    (BGP_CAPCODE_ORF, "Cooperative Route Filtering"),
    (BGP_CAPCODE_MR, "Multiple Routes to a Destination"),
    (BGP_CAPCODE_EXT_NH, "Extended Next Hop Encoding"),
    (BGP_CAPCODE_ML, "Multiple Labels"),
    (BGP_CAPCODE_RESTART, "Graceful Restart"),
    (BGP_CAPCODE_AS_NEW, "32-Bit AS Number"),
    (BGP_CAPCODE_DYN_CAP, "Dynamic Capability"),
    (BGP_CAPCODE_MULTISESS, "Multisession BGP"),
    (BGP_CAPCODE_ADD_PATH, "Multiple Paths"),
    (BGP_CAPCODE_ENH_RR, "Enhanced Route Refresh"),
    (BGP_CAPCODE_LLGR, "Long-lived Graceful Restart"),
    (BGP_CAPCODE_RR_CISCO, "Route Refresh (Cisco)"),
];

pub const BGP_NOTIFY_MAJOR_MSG: u8 = 1;
pub const BGP_NOTIFY_MAJOR_OPEN: u8 = 2;
pub const BGP_NOTIFY_MAJOR_UPDATE: u8 = 3;
pub const BGP_NOTIFY_MAJOR_HOLDTIME: u8 = 4;
pub const BGP_NOTIFY_MAJOR_FSM: u8 = 5;
pub const BGP_NOTIFY_MAJOR_CEASE: u8 = 6;
pub const BGP_NOTIFY_MAJOR_CAP: u8 = 7;

const BGP_NOTIFY_MAJOR_VALUES: &[(u8, &str)] = &[
    (BGP_NOTIFY_MAJOR_MSG, "Message Header Error"),
    (BGP_NOTIFY_MAJOR_OPEN, "OPEN Message Error"),
    (BGP_NOTIFY_MAJOR_UPDATE, "UPDATE Message Error"),
    (BGP_NOTIFY_MAJOR_HOLDTIME, "Hold Timer Expired"),
    (BGP_NOTIFY_MAJOR_FSM, "Finite State Machine Error"),
    (BGP_NOTIFY_MAJOR_CEASE, "Cease"),
    (BGP_NOTIFY_MAJOR_CAP, "Capability Message Error"),
];

pub const BGP_NOTIFY_MINOR_CEASE_MAXPRFX: u8 = 1;
pub const BGP_NOTIFY_MINOR_CEASE_SHUT: u8 = 2;
pub const BGP_NOTIFY_MINOR_CEASE_RESET: u8 = 4;

const BGP_NOTIFY_MINOR_CEASE_VALUES: &[(u8, &str)] = &[
    (
        BGP_NOTIFY_MINOR_CEASE_MAXPRFX,
        "Maximum Number of Prefixes Reached",
    ),
    (BGP_NOTIFY_MINOR_CEASE_SHUT, "Administrative Shutdown"),
    (3, "Peer Unconfigured"),
    (BGP_NOTIFY_MINOR_CEASE_RESET, "Administrative Reset"),
    (5, "Connection Rejected"),
    (6, "Other Configuration Change"),
    (7, "Connection Collision Resolution"),
];

const BGP_NOTIFY_MINOR_MSG_VALUES: &[(u8, &str)] = &[
    (1, "Connection Not Synchronized"),
    (2, "Bad Message Length"),
    (3, "Bad Message Type"),
];

const BGP_NOTIFY_MINOR_OPEN_VALUES: &[(u8, &str)] = &[
    (1, "Unsupported Version Number"),
    (2, "Bad Peer AS"),
    (3, "Bad BGP Identifier"),
    (4, "Unsupported Optional Parameter"),
    (5, "Authentication Failure"),
    (6, "Unacceptable Hold Time"),
    (7, "Capability Message Error"),
];

const BGP_NOTIFY_MINOR_UPDATE_VALUES: &[(u8, &str)] = &[
    (1, "Malformed Attribute List"),
    (2, "Unrecognized Well-known Attribute"),
    (3, "Missing Well-known Attribute"),
    (4, "Attribute Flags Error"),
    (5, "Attribute Length Error"),
    (6, "Invalid ORIGIN Attribute"),
    (7, "AS Routing Loop"),
    (8, "Invalid NEXT_HOP Attribute"),
    (9, "Optional Attribute Error"),
    (10, "Invalid Network Field"),
    (11, "Malformed AS_PATH"),
];

const BGP_NOTIFY_MINOR_FSM_VALUES: &[(u8, &str)] = &[
    (0, "Unspecified Error"),
    (1, "In OpenSent State"),
    (2, "In OpenConfirm State"),
    (3, "In Established State"),
];

const BGP_NOTIFY_MINOR_CAP_VALUES: &[(u8, &str)] = &[
    (1, "Invalid Action Value"),
    (2, "Invalid Capability Length"),
    (3, "Malformed Capability Value"),
    (4, "Unsupported Capability Code"),
];

const BGP_ORIGIN_VALUES: &[(u8, &str)] = &[(0, "IGP"), (1, "EGP"), (2, "Incomplete")];

pub const SAFNUM_RES: u8 = 0;
pub const SAFNUM_UNICAST: u8 = 1;
pub const SAFNUM_MULTICAST: u8 = 2;
pub const SAFNUM_UNIMULTICAST: u8 = 3;
pub const SAFNUM_LABUNICAST: u8 = 4;
pub const SAFNUM_MULTICAST_VPN: u8 = 5;
pub const SAFNUM_TUNNEL: u8 = 64;
pub const SAFNUM_VPLS: u8 = 65;
pub const SAFNUM_MDT: u8 = 66;
pub const SAFNUM_EVPN: u8 = 70;
pub const SAFNUM_VPNUNICAST: u8 = 128;
pub const SAFNUM_VPNMULTICAST: u8 = 129;
pub const SAFNUM_VPNUNIMULTICAST: u8 = 130;
pub const SAFNUM_RT_ROUTING_INFO: u8 = 132;

const BGP_SAFI_VALUES: &[(u8, &str)] = &[
    (SAFNUM_RES, "Reserved"),
    (SAFNUM_UNICAST, "Unicast"),
    (SAFNUM_MULTICAST, "Multicast"),
    (SAFNUM_UNIMULTICAST, "Unicast+Multicast"),
    (SAFNUM_LABUNICAST, "labeled Unicast"),
    (SAFNUM_TUNNEL, "Tunnel"),
    (SAFNUM_VPLS, "VPLS"),
    (SAFNUM_MDT, "MDT"),
    (SAFNUM_EVPN, "EVPN"),
    (SAFNUM_VPNUNICAST, "labeled VPN Unicast"),
    (SAFNUM_VPNMULTICAST, "labeled VPN Multicast"),
    (SAFNUM_VPNUNIMULTICAST, "labeled VPN Unicast+Multicast"),
    (SAFNUM_RT_ROUTING_INFO, "Route Target Routing Information"),
    (SAFNUM_MULTICAST_VPN, "Multicast VPN"),
];

pub const BGP_COMMUNITY_NO_EXPORT: u32 = 0xffffff01;
pub const BGP_COMMUNITY_NO_ADVERT: u32 = 0xffffff02;
pub const BGP_COMMUNITY_NO_EXPORT_SUBCONFED: u32 = 0xffffff03;

const BGP_ADD_PATH_RECVSEND: &[(u8, &str)] = &[(1, "Receive"), (2, "Send"), (3, "Both")];

/// The size of the AFI and SAFI of an MP_UNREACH_NLRI, which alone are an
/// End-of-RIB marker.
pub const BGP_MP_NLRI_MINSIZE: usize = 3;
pub const BGP_VPN_RD_LEN: usize = 8;

pub const BGP_EXT_COM_RT_0: u16 = 0x0002;
pub const BGP_EXT_COM_RT_1: u16 = 0x0102;
pub const BGP_EXT_COM_RT_2: u16 = 0x0202;

pub const BGP_PMSI_TUNNEL_RSVP_P2MP: u8 = 1;
pub const BGP_PMSI_TUNNEL_LDP_P2MP: u8 = 2;
pub const BGP_PMSI_TUNNEL_PIM_SSM: u8 = 3;
pub const BGP_PMSI_TUNNEL_PIM_SM: u8 = 4;
pub const BGP_PMSI_TUNNEL_PIM_BIDIR: u8 = 5;
pub const BGP_PMSI_TUNNEL_INGRESS: u8 = 6;
pub const BGP_PMSI_TUNNEL_LDP_MP2MP: u8 = 7;
pub const BGP_AIGP_TLV: u8 = 1;
pub const BGP_EXT_COM_RO_0: u16 = 0x0003;
pub const BGP_EXT_COM_RO_1: u16 = 0x0103;
pub const BGP_EXT_COM_RO_2: u16 = 0x0203;
pub const BGP_EXT_COM_LINKBAND: u16 = 0x4004;
pub const BGP_EXT_COM_VPN_ORIGIN: u16 = 0x0005;
pub const BGP_EXT_COM_VPN_ORIGIN2: u16 = 0x0105;
pub const BGP_EXT_COM_VPN_ORIGIN3: u16 = 0x0205;
pub const BGP_EXT_COM_VPN_ORIGIN4: u16 = 0x8005;
pub const BGP_EXT_COM_OSPF_RTYPE: u16 = 0x0306;
pub const BGP_EXT_COM_OSPF_RTYPE2: u16 = 0x8000;
pub const BGP_EXT_COM_ENCAP: u16 = 0x030c;
pub const BGP_EXT_COM_OSPF_RID: u16 = 0x0107;
pub const BGP_EXT_COM_OSPF_RID2: u16 = 0x8001;
pub const BGP_EXT_COM_L2INFO: u16 = 0x800a;
pub const BGP_EXT_COM_SOURCE_AS: u16 = 0x0009;
pub const BGP_EXT_COM_VRF_RT_IMP: u16 = 0x010b;
pub const BGP_EXT_COM_EIGRP_GEN: u16 = 0x8800;
pub const BGP_EXT_COM_EIGRP_METRIC_AS_DELAY: u16 = 0x8801;
pub const BGP_EXT_COM_EIGRP_METRIC_REL_NH_BW: u16 = 0x8802;
pub const BGP_EXT_COM_EIGRP_METRIC_LOAD_MTU: u16 = 0x8803;
pub const BGP_EXT_COM_EIGRP_EXT_REMAS_REMID: u16 = 0x8804;
pub const BGP_EXT_COM_EIGRP_EXT_REMPROTO_REMMETRIC: u16 = 0x8805;
pub const BGP_ENCAP_TUNNEL_L2TPV3_IP: u16 = 1;
pub const BGP_ENCAP_TUNNEL_GRE: u16 = 2;
pub const BGP_ENCAP_TUNNEL_TRANSMIT: u16 = 3;
pub const BGP_ENCAP_TUNNEL_IPSEC: u16 = 4;
pub const BGP_ENCAP_TUNNEL_IP_IPSEC: u16 = 5;
pub const BGP_ENCAP_TUNNEL_MPLS_IP: u16 = 6;
pub const BGP_ENCAP_TUNNEL_IP_IP: u16 = 7;
pub const BGP_ENCAP_TUNNEL_VXLAN: u16 = 8;
pub const BGP_ENCAP_TUNNEL_NVGRE: u16 = 9;
pub const BGP_ENCAP_TUNNEL_MPLS: u16 = 10;
pub const BGP_ENCAP_TUNNEL_MPLS_GRE: u16 = 11;
pub const BGP_ENCAP_TUNNEL_VXLAN_GPE: u16 = 12;
pub const BGP_ENCAP_TUNNEL_MPLS_UDP: u16 = 13;
pub const BGP_ENCAP_TUNNEL_IPV6: u16 = 14;
pub const BGP_ENCAP_TUNNEL_SR_TE: u16 = 15;
pub const BGP_ENCAP_TUNNEL_BARE: u16 = 16;
pub const BGP_ENCAP_TUNNEL_SR: u16 = 17;
pub const BGP_OSPF_RTYPE_RTR: u8 = 1;
pub const BGP_OSPF_RTYPE_NET: u8 = 2;
pub const BGP_OSPF_RTYPE_SUM: u8 = 3;
pub const BGP_OSPF_RTYPE_EXT: u8 = 5;
pub const BGP_OSPF_RTYPE_NSSA: u8 = 7;
pub const BGP_OSPF_RTYPE_SHAM: u8 = 129;
pub const BGP_OSPF_RTYPE_METRIC_TYPE: u8 = 0x1;
pub const BGP_EXT_COM_L2VPN_RT_0: u16 = 0x000a;
pub const BGP_EXT_COM_L2VPN_RT_1: u16 = 0xf10a;

/// The tunnel types of a PMSI tunnel attribute, RFC 6514. print-bgp.c,
/// bgp_pmsi_tunnel_values.
pub const BGP_PMSI_TUNNEL_VALUES: &[(u8, &str)] = &[
    (BGP_PMSI_TUNNEL_RSVP_P2MP, "RSVP-TE P2MP LSP"),
    (BGP_PMSI_TUNNEL_LDP_P2MP, "LDP P2MP LSP"),
    (BGP_PMSI_TUNNEL_PIM_SSM, "PIM-SSM Tree"),
    (BGP_PMSI_TUNNEL_PIM_SM, "PIM-SM Tree"),
    (BGP_PMSI_TUNNEL_PIM_BIDIR, "PIM-Bidir Tree"),
    (BGP_PMSI_TUNNEL_INGRESS, "Ingress Replication"),
    (BGP_PMSI_TUNNEL_LDP_MP2MP, "LDP MP2MP LSP"),
];

/// The flags of a PMSI tunnel attribute. print-bgp.c,
/// bgp_pmsi_flag_values.
pub const BGP_PMSI_FLAG_VALUES: &[(u8, &str)] = &[(0x01, "Leaf Information required")];

/// The TLV types of an AIGP attribute, RFC 7311. print-bgp.c,
/// bgp_aigp_values.
pub const BGP_AIGP_VALUES: &[(u8, &str)] = &[(BGP_AIGP_TLV, "AIGP")];

/// The flags in the type of an extended community. print-bgp.c,
/// bgp_extd_comm_flag_values.
pub const BGP_EXTD_COMM_FLAG_VALUES: &[(u16, &str)] =
    &[(0x8000, "vendor-specific"), (0x4000, "non-transitive")];

/// The types of extended communities, RFC 4360. print-bgp.c,
/// bgp_extd_comm_subtype_values.
pub const BGP_EXTD_COMM_SUBTYPE_VALUES: &[(u16, &str)] = &[
    (BGP_EXT_COM_RT_0, "target"),
    (BGP_EXT_COM_RT_1, "target"),
    (BGP_EXT_COM_RT_2, "target"),
    (BGP_EXT_COM_RO_0, "origin"),
    (BGP_EXT_COM_RO_1, "origin"),
    (BGP_EXT_COM_RO_2, "origin"),
    (BGP_EXT_COM_LINKBAND, "link-BW"),
    (BGP_EXT_COM_VPN_ORIGIN, "ospf-domain"),
    (BGP_EXT_COM_VPN_ORIGIN2, "ospf-domain"),
    (BGP_EXT_COM_VPN_ORIGIN3, "ospf-domain"),
    (BGP_EXT_COM_VPN_ORIGIN4, "ospf-domain"),
    (BGP_EXT_COM_OSPF_RTYPE, "ospf-route-type"),
    (BGP_EXT_COM_OSPF_RTYPE2, "ospf-route-type"),
    (BGP_EXT_COM_ENCAP, "encapsulation"),
    (BGP_EXT_COM_OSPF_RID, "ospf-router-id"),
    (BGP_EXT_COM_OSPF_RID2, "ospf-router-id"),
    (BGP_EXT_COM_L2INFO, "layer2-info"),
    (BGP_EXT_COM_EIGRP_GEN, "eigrp-general-route (flag, tag)"),
    (
        BGP_EXT_COM_EIGRP_METRIC_AS_DELAY,
        "eigrp-route-metric (AS, delay)",
    ),
    (
        BGP_EXT_COM_EIGRP_METRIC_REL_NH_BW,
        "eigrp-route-metric (reliability, nexthop, bandwidth)",
    ),
    (
        BGP_EXT_COM_EIGRP_METRIC_LOAD_MTU,
        "eigrp-route-metric (load, MTU)",
    ),
    (
        BGP_EXT_COM_EIGRP_EXT_REMAS_REMID,
        "eigrp-external-route (remote-AS, remote-ID)",
    ),
    (
        BGP_EXT_COM_EIGRP_EXT_REMPROTO_REMMETRIC,
        "eigrp-external-route (remote-proto, remote-metric)",
    ),
    (BGP_EXT_COM_SOURCE_AS, "source-AS"),
    (BGP_EXT_COM_VRF_RT_IMP, "vrf-route-import"),
    (BGP_EXT_COM_L2VPN_RT_0, "l2vpn-id"),
    (BGP_EXT_COM_L2VPN_RT_1, "l2vpn-id"),
];

/// The tunnel types of an encapsulation extended community, RFC 5512. print-bgp.c,
/// bgp_extd_comm_encap_tunnel_values.
pub const BGP_EXTD_COMM_ENCAP_TUNNEL_VALUES: &[(u16, &str)] = &[
    (BGP_ENCAP_TUNNEL_L2TPV3_IP, "L2TPv3 over IP"),
    (BGP_ENCAP_TUNNEL_GRE, "GRE"),
    (BGP_ENCAP_TUNNEL_TRANSMIT, "Transmit Tunnel"),
    (BGP_ENCAP_TUNNEL_IPSEC, "IPsec"),
    (BGP_ENCAP_TUNNEL_IP_IPSEC, "IP in IP with IPsec"),
    (BGP_ENCAP_TUNNEL_MPLS_IP, "MPLS in IP with IPsec"),
    (BGP_ENCAP_TUNNEL_IP_IP, "IP in IP"),
    (BGP_ENCAP_TUNNEL_VXLAN, "VXLAN"),
    (BGP_ENCAP_TUNNEL_NVGRE, "NVGRE"),
    (BGP_ENCAP_TUNNEL_MPLS, "MPLS"),
    (BGP_ENCAP_TUNNEL_MPLS_GRE, "MPLS in GRE"),
    (BGP_ENCAP_TUNNEL_VXLAN_GPE, "VXLAN GPE"),
    (BGP_ENCAP_TUNNEL_MPLS_UDP, "MPLS in UDP"),
    (BGP_ENCAP_TUNNEL_IPV6, "IPv6"),
    (BGP_ENCAP_TUNNEL_SR_TE, "SR TE"),
    (BGP_ENCAP_TUNNEL_BARE, "Bare"),
    (BGP_ENCAP_TUNNEL_SR, "SR"),
];

/// The OSPF route types of an extended community. print-bgp.c,
/// bgp_extd_comm_ospf_rtype_values.
pub const BGP_EXTD_COMM_OSPF_RTYPE_VALUES: &[(u8, &str)] = &[
    (BGP_OSPF_RTYPE_RTR, "Router"),
    (BGP_OSPF_RTYPE_NET, "Network"),
    (BGP_OSPF_RTYPE_SUM, "Summary"),
    (BGP_OSPF_RTYPE_EXT, "External"),
    (BGP_OSPF_RTYPE_NSSA, "NSSA External"),
    (BGP_OSPF_RTYPE_SHAM, "MPLS-VPN Sham"),
];

/// The length of a multicast distribution tree route, without its length.
pub const MDT_VPN_NLRI_LEN: usize = 16;

pub const BGP_MULTICAST_VPN_ROUTE_TYPE_INTRA_AS_I_PMSI: u8 = 1;
pub const BGP_MULTICAST_VPN_ROUTE_TYPE_INTER_AS_I_PMSI: u8 = 2;
pub const BGP_MULTICAST_VPN_ROUTE_TYPE_S_PMSI: u8 = 3;
pub const BGP_MULTICAST_VPN_ROUTE_TYPE_INTRA_AS_SEG_LEAF: u8 = 4;
pub const BGP_MULTICAST_VPN_ROUTE_TYPE_SOURCE_ACTIVE: u8 = 5;
pub const BGP_MULTICAST_VPN_ROUTE_TYPE_SHARED_TREE_JOIN: u8 = 6;
pub const BGP_MULTICAST_VPN_ROUTE_TYPE_SOURCE_TREE_JOIN: u8 = 7;

const BGP_MULTICAST_VPN_ROUTE_TYPE_VALUES: &[(u8, &str)] = &[
    (
        BGP_MULTICAST_VPN_ROUTE_TYPE_INTRA_AS_I_PMSI,
        "Intra-AS I-PMSI",
    ),
    (
        BGP_MULTICAST_VPN_ROUTE_TYPE_INTER_AS_I_PMSI,
        "Inter-AS I-PMSI",
    ),
    (BGP_MULTICAST_VPN_ROUTE_TYPE_S_PMSI, "S-PMSI"),
    (
        BGP_MULTICAST_VPN_ROUTE_TYPE_INTRA_AS_SEG_LEAF,
        "Intra-AS Segment-Leaf",
    ),
    (BGP_MULTICAST_VPN_ROUTE_TYPE_SOURCE_ACTIVE, "Source-Active"),
    (
        BGP_MULTICAST_VPN_ROUTE_TYPE_SHARED_TREE_JOIN,
        "Shared Tree Join",
    ),
    (
        BGP_MULTICAST_VPN_ROUTE_TYPE_SOURCE_TREE_JOIN,
        "Source Tree Join",
    ),
];

/// The deepest attribute set that the printer goes into, from the check
/// in bgp_attr_print.
const ATTR_SET_MAX_LEVEL: u32 = 10;

/// An AS number as text, with -b in the dotted notation of RFC 5396 when it
/// does not fit 16 bits. print-bgp.c, as_printf.
fn as_printf(ndo: &Netdissect, asnum: u32) -> String {
    if ndo.bflag == 0 || asnum <= 0xffff {
        asnum.to_string()
    } else {
        format!("{}.{}", asnum >> 16, asnum & 0xffff)
    }
}

/// An address family and a subsequent one with their names, as all the
/// messages print them.
fn afi_safi(afi: u16, safi: u8) -> String {
    format!(
        "AFI {} ({afi}), SAFI {} ({safi})",
        tok2str(AF_VALUES, afi).unwrap_or("Unknown"),
        tok2str(BGP_SAFI_VALUES, safi).unwrap_or("Unknown"),
    )
}

/// The outcome of the decoders of prefixes, which the original gives as a
/// length or a negative number.
#[derive(Debug, PartialEq)]
pub(crate) enum Decoded {
    /// The prefix as text and the number of bytes it takes.
    Prefix(String, usize),
    /// -1, a prefix length out of range.
    Illegal,
    /// -2, the item ends before the prefix.
    Short,
}

/// An IPv4 prefix of at most `itemlen` bytes, its length in bits first.
/// The bits after the length are cleared. print-bgp.c, decode_prefix4.
pub(crate) fn decode_prefix4(ndo: &Netdissect, pptr: &[u8], itemlen: u32) -> Result<Decoded, Stop> {
    if itemlen < 1 {
        return Ok(Decoded::Short);
    }
    let plen = u32::from(get_u8(pptr, 0)?);
    if plen > 32 {
        return Ok(Decoded::Illegal);
    }
    if itemlen - 1 < plen.div_ceil(8) {
        return Ok(Decoded::Short);
    }
    let addr = prefix_bytes::<4>(pptr, 1, plen)?;
    let text = format!("{}/{plen}", get_ipaddr_string(ndo, &addr, 0)?);
    Ok(Decoded::Prefix(text, 1 + prefix_len(plen)))
}

/// The number of bytes of a prefix of `plen` bits.
fn prefix_len(plen: u32) -> usize {
    plen.div_ceil(8) as usize
}

/// The bytes of a prefix of `plen` bits at `offset`, in an address of `N`
/// bytes with the bits after the prefix cleared, as all the decoders of
/// prefixes copy them.
pub(crate) fn prefix_bytes<const N: usize>(
    pptr: &[u8],
    offset: usize,
    plen: u32,
) -> Result<[u8; N], Truncated> {
    let bytes = prefix_len(plen);
    let mut addr = [0u8; N];
    for (to, &from) in addr.iter_mut().zip(get_bytes(pptr, offset, bytes)?) {
        *to = from;
    }
    if !plen.is_multiple_of(8)
        && let Some(last) = bytes.checked_sub(1).and_then(|i| addr.get_mut(i))
    {
        *last &= (0xff00u32 >> (plen % 8)) as u8;
    }
    Ok(addr)
}

/// The label after the prefix length of a labeled prefix, which takes the
/// high 20 bits of 3 bytes, and whether it ends the stack. Only one label
/// is read.
fn label(pptr: &[u8]) -> Result<String, Truncated> {
    let label = get_be_u24(pptr, 1)? >> 4;
    let bottom = if get_u8(pptr, 3)? & 1 == 0 {
        "(BOGUS: Bottom of Stack NOT set!)"
    } else {
        "(bottom)"
    };
    Ok(format!("label:{label} {bottom}"))
}

/// An IPv4 prefix with a label of RFC 3107, whose length counts the 24
/// bits of the label. print-bgp.c, decode_labeled_prefix4.
fn decode_labeled_prefix4(ndo: &Netdissect, pptr: &[u8], itemlen: u32) -> Result<Decoded, Goto> {
    tcheck(pptr, 0, 4)?;
    if itemlen < 4 {
        return Ok(Decoded::Short);
    }
    let Some(plen) = u32::from(get_u8(pptr, 0)?).checked_sub(24) else {
        return Ok(Decoded::Illegal);
    };
    if plen > 32 {
        return Ok(Decoded::Illegal);
    }
    if itemlen - 4 < plen.div_ceil(8) {
        return Ok(Decoded::Short);
    }
    let addr = prefix_bytes::<4>(pptr, 4, plen)?;
    let text = format!(
        "{}/{plen}, {}",
        get_ipaddr_string(ndo, &addr, 0)?,
        label(pptr)?
    );
    Ok(Decoded::Prefix(text, 4 + prefix_len(plen)))
}

/// An IPv4 or IPv6 address of `addr_length` bits. print-bgp.c,
/// bgp_vpn_ip_print.
fn bgp_vpn_ip_print(ndo: &Netdissect, pptr: &[u8], addr_length: u32) -> Result<String, Truncated> {
    match addr_length {
        32 => get_ipaddr_string(ndo, pptr, 0),
        128 => get_ip6addr_string(ndo, pptr, 0),
        _ => Ok(format!("bogus address length {addr_length}")),
    }
}

/// Adds the source and the group of a multicast route to `buf`, each with
/// its length in bits first, and returns the bytes they take. A cut
/// address ends the entry. print-bgp.c, bgp_vpn_sg_print.
fn bgp_vpn_sg_print(ndo: &Netdissect, pptr: &[u8], buf: &mut String) -> Result<u32, Truncated> {
    let mut total_length = 0;
    let mut offset = 0;
    for name in ["Source", "Group"] {
        let addr_length = get_u8(pptr, offset)?;
        offset += 1;
        let bytes = usize::from(addr_length >> 3);
        if !ttest_len(pptr, offset, bytes) {
            break;
        }
        total_length += u32::from(addr_length >> 3) + 1;
        if addr_length != 0 {
            let addr = bgp_vpn_ip_print(ndo, after(pptr, offset), addr_length.into())?;
            buf.push_str(&format!(", {name} {addr}"));
            offset += bytes;
        }
    }
    Ok(total_length)
}

/// A route distinguisher of RFC 4364. print-bgp.c, bgp_vpn_rd_print.
pub fn bgp_vpn_rd_print(ndo: &Netdissect, pptr: &[u8]) -> Result<String, Truncated> {
    let byte = |offset| get_u8(pptr, offset);
    Ok(match get_be_u16(pptr, 0)? {
        // An AS number of 2 bytes and a number.
        0 => format!(
            "{}:{} (= {}.{}.{}.{})",
            get_be_u16(pptr, 2)?,
            get_be_u32(pptr, 4)?,
            byte(4)?,
            byte(5)?,
            byte(6)?,
            byte(7)?
        ),
        // An IPv4 address and a number.
        1 => format!(
            "{}.{}.{}.{}:{}",
            byte(2)?,
            byte(3)?,
            byte(4)?,
            byte(5)?,
            get_be_u16(pptr, 6)?
        ),
        // An AS number of 4 bytes and a number.
        2 => format!(
            "{}:{} ({}.{}.{}.{}:{})",
            as_printf(ndo, get_be_u32(pptr, 2)?),
            get_be_u16(pptr, 6)?,
            byte(2)?,
            byte(3)?,
            byte(4)?,
            byte(5)?,
            get_be_u16(pptr, 6)?
        ),
        _ => "unknown RD format".to_string(),
    })
}

/// A route target prefix of RFC 4684, with the route target in 8 bytes
/// whose bits after `plen` are clear. print-bgp.c, bgp_rt_prefix_print.
fn bgp_rt_prefix_print(ndo: &Netdissect, route_target: [u8; 8], plen: u32) -> String {
    if plen == 0 {
        return "route-target: 0:0/0".to_string();
    }
    let octet_count = prefix_len(plen);
    let mut hex = String::new();
    for (i, b) in route_target.iter().take(octet_count).enumerate() {
        hex.push_str(&format!("{b:02x}"));
        if i % 2 == 1 && i + 1 < octet_count {
            hex.push(' ');
        }
    }
    if plen < 16 {
        // Too short for the whole type of the extended community.
        return format!("route-target: partial-type: ({hex}/{plen})");
    }
    let [t0, t1, a, b, c, d, e, f] = route_target;
    match u16::from_be_bytes([t0, t1]) {
        BGP_EXT_COM_RT_0 => format!(
            "route-target: {}:{}/{plen} ({hex})",
            u16::from_be_bytes([a, b]),
            u32::from_be_bytes([c, d, e, f])
        ),
        BGP_EXT_COM_RT_1 => format!(
            "route-target: {a}.{b}.{c}.{d}:{}/{plen} ({hex})",
            u16::from_be_bytes([e, f])
        ),
        BGP_EXT_COM_RT_2 => format!(
            "route-target: {}:{}/{plen} ({hex})",
            as_printf(ndo, u32::from_be_bytes([a, b, c, d])),
            u16::from_be_bytes([e, f])
        ),
        ec_type => format!("route target: unknown-type({ec_type:04x}) ({hex}/{plen})"),
    }
}

/// Prints the route target membership of RFC 4684 and returns the bytes
/// it takes, or None for an illegal length. print-bgp.c,
/// decode_rt_routing_info.
fn decode_rt_routing_info(ndo: &mut Netdissect, pptr: &[u8]) -> Result<Option<usize>, Stop> {
    // The valid lengths are 0 and 32 to 96, the origin AS and a route
    // target of up to 64 bits.
    let plen = u32::from(get_u8(pptr, 0)?);
    if plen == 0 {
        nd_print!(ndo, "\n\t      default route target")?;
        return Ok(Some(1));
    }
    let Some(plen) = plen.checked_sub(32) else {
        nd_print!(ndo, "\n\t      (illegal prefix length)")?;
        return Ok(None);
    };
    // The original reads the origin AS before it checks the upper limit, so
    // a cut packet is truncated even when the length is too long.
    let origin = as_printf(ndo, get_be_u32(pptr, 1)?);
    if plen > 64 {
        nd_print!(ndo, "\n\t      (illegal prefix length)")?;
        return Ok(None);
    }
    let route_target = prefix_bytes::<8>(pptr, 5, plen)?;
    let text = bgp_rt_prefix_print(ndo, route_target, plen);
    nd_print!(ndo, "\n\t      origin AS: {origin}, {text}")?;
    Ok(Some(5 + prefix_len(plen)))
}

/// An IPv4 prefix with a label and a route distinguisher, whose length
/// counts both. print-bgp.c, decode_labeled_vpn_prefix4.
fn decode_labeled_vpn_prefix4(ndo: &Netdissect, pptr: &[u8]) -> Result<Decoded, Stop> {
    let plen = match u32::from(get_u8(pptr, 0)?).checked_sub(24 + 64) {
        Some(plen) if plen <= 32 => plen,
        _ => return Ok(Decoded::Illegal),
    };
    let addr = prefix_bytes::<4>(pptr, 12, plen)?;
    let text = format!(
        "RD: {}, {}/{plen}, {}",
        bgp_vpn_rd_print(ndo, after(pptr, 4))?,
        get_ipaddr_string(ndo, &addr, 0)?,
        label(pptr)?
    );
    Ok(Decoded::Prefix(text, 12 + prefix_len(plen)))
}

/// A multicast distribution tree route, a route distinguisher, an IPv4
/// address and a group. print-bgp.c, decode_mdt_vpn_nlri.
fn decode_mdt_vpn_nlri(ndo: &Netdissect, pptr: &[u8]) -> Result<Decoded, Goto> {
    if usize::from(get_u8(pptr, 0)?) != MDT_VPN_NLRI_LEN * 8 {
        return Ok(Decoded::Illegal);
    }
    tcheck(pptr, 1, 8)?;
    let text = format!(
        "RD: {}, VPN IP Address: {}, MC Group Address: {}",
        bgp_vpn_rd_print(ndo, after(pptr, 1))?,
        get_ipaddr_string(ndo, pptr, 9)?,
        get_ipaddr_string(ndo, pptr, 13)?
    );
    Ok(Decoded::Prefix(text, MDT_VPN_NLRI_LEN + 1))
}

/// A multicast VPN route of RFC 6514 and the bytes it takes. A few types
/// print only the type. print-bgp.c, decode_multicast_vpn.
fn decode_multicast_vpn(ndo: &Netdissect, pptr: &[u8]) -> Result<(String, usize), Goto> {
    let route_type = get_u8(pptr, 0)?;
    let route_length = get_u8(pptr, 1)?;
    let mut buf = format!(
        "Route-Type: {} ({route_type}), length: {route_length}",
        tok2str(BGP_MULTICAST_VPN_ROUTE_TYPE_VALUES, route_type).unwrap_or("Unknown")
    );
    // The route distinguisher follows the type and the length.
    let rd = after(pptr, 2);
    let after_rd = after(rd, BGP_VPN_RD_LEN);
    match route_type {
        BGP_MULTICAST_VPN_ROUTE_TYPE_INTRA_AS_I_PMSI => {
            tcheck(rd, 0, BGP_VPN_RD_LEN)?;
            let Some(addr_length) = usize::from(route_length).checked_sub(BGP_VPN_RD_LEN) else {
                return Err(Goto::Trunc);
            };
            buf.push_str(&format!(
                ", RD: {}, Originator {}",
                bgp_vpn_rd_print(ndo, rd)?,
                bgp_vpn_ip_print(ndo, after_rd, (addr_length << 3) as u32)?
            ));
        }
        BGP_MULTICAST_VPN_ROUTE_TYPE_INTER_AS_I_PMSI => {
            tcheck(rd, 0, BGP_VPN_RD_LEN + 4)?;
            buf.push_str(&format!(
                ", RD: {}, Source-AS {}",
                bgp_vpn_rd_print(ndo, rd)?,
                as_printf(ndo, get_be_u32(after_rd, 0)?)
            ));
        }
        BGP_MULTICAST_VPN_ROUTE_TYPE_S_PMSI => {
            tcheck(rd, 0, BGP_VPN_RD_LEN)?;
            buf.push_str(&format!(", RD: {}", bgp_vpn_rd_print(ndo, rd)?));
            let sg_length = bgp_vpn_sg_print(ndo, after_rd, &mut buf)?;
            // The originator is read where the source starts, as in the
            // original.
            let addr_length = u32::from(route_length).wrapping_sub(sg_length);
            tcheck(after_rd, 0, addr_length as usize)?;
            let originator = bgp_vpn_ip_print(ndo, after_rd, addr_length << 3)?;
            buf.push_str(&format!(", Originator {originator}"));
        }
        BGP_MULTICAST_VPN_ROUTE_TYPE_SOURCE_ACTIVE => {
            tcheck(rd, 0, BGP_VPN_RD_LEN)?;
            buf.push_str(&format!(", RD: {}", bgp_vpn_rd_print(ndo, rd)?));
            bgp_vpn_sg_print(ndo, after_rd, &mut buf)?;
        }
        BGP_MULTICAST_VPN_ROUTE_TYPE_SHARED_TREE_JOIN
        | BGP_MULTICAST_VPN_ROUTE_TYPE_SOURCE_TREE_JOIN => {
            tcheck(rd, 0, BGP_VPN_RD_LEN + 4)?;
            buf.push_str(&format!(
                ", RD: {}, Source-AS {}",
                bgp_vpn_rd_print(ndo, rd)?,
                as_printf(ndo, get_be_u32(after_rd, 0)?)
            ));
            bgp_vpn_sg_print(ndo, after(after_rd, 4), &mut buf)?;
        }
        _ => {}
    }
    Ok((buf, usize::from(route_length) + 2))
}

/// The buffer of 512 bytes that the original prints a route into with
/// snprintf. The text is cut at the end of the buffer, and after that
/// nothing more is added. print-bgp.c, UPDATE_BUF_BUFLEN.
struct RouteBuf {
    text: String,
    left: usize,
}

impl RouteBuf {
    fn new() -> Self {
        RouteBuf {
            text: String::new(),
            left: 512,
        }
    }

    fn is_full(&self) -> bool {
        self.left == 0
    }

    fn push(&mut self, s: &str) {
        if self.is_full() {
            return;
        }
        let keep = s.len().min(self.left - 1);
        self.text.push_str(s.get(..keep).unwrap_or(s));
        self.left = self.left.saturating_sub(s.len());
    }
}

/// A layer 2 VPN route, the form of auto-discovery with 12 bytes or the
/// old form with a label block and TLVs, and the bytes it takes.
/// print-bgp.c, decode_labeled_vpn_l2.
fn decode_labeled_vpn_l2(ndo: &Netdissect, pptr: &[u8]) -> Result<(String, usize), Goto> {
    let plen = get_be_u16(pptr, 0)?;
    let advance = usize::from(plen) + 2;
    let mut buf = RouteBuf::new();
    if plen == 12 {
        tcheck(pptr, 2, 12)?;
        buf.push(&format!(
            "RD: {}, BGPNH: {}",
            bgp_vpn_rd_print(ndo, after(pptr, 2))?,
            get_ipaddr_string(ndo, pptr, 10)?
        ));
        return Ok((buf.text, advance));
    }
    if plen <= 17 {
        return Err(Goto::Trunc);
    }
    tcheck(pptr, 2, 15)?;
    buf.push(&format!(
        "RD: {}, CE-ID: {}, Label-Block Offset: {}, Label Base {}",
        bgp_vpn_rd_print(ndo, after(pptr, 2))?,
        get_be_u16(pptr, 10)?,
        get_be_u16(pptr, 12)?,
        get_be_u24(pptr, 14)? >> 4
    ));
    let mut tptr = 17;
    let mut tlen = u32::from(plen) - 15;
    // As in the original, the length left leaves out the type and the
    // length of each TLV, and the value of an unknown TLV is not skipped.
    while tlen != 0 {
        if tlen < 3 {
            buf.push("\n\t\tran past the end");
            return Ok((buf.text, advance));
        }
        let tlv_type = get_u8(pptr, tptr)?;
        let tlv_len = get_be_u16(pptr, tptr + 1)?;
        let mut ttlv_len = u32::from(tlv_len).div_ceil(8);
        tptr += 3;
        if tlv_type == 1 {
            buf.push(&format!(
                "\n\t\tcircuit status vector ({tlv_type}) length: {tlv_len}: 0x"
            ));
            while ttlv_len != 0 {
                if tlen < 1 {
                    buf.push(" (ran past the end)");
                    return Ok((buf.text, advance));
                }
                tcheck(pptr, tptr, 1)?;
                // The bytes stop moving on when the buffer is full.
                if !buf.is_full() {
                    buf.push(&format!("{:02x}", get_u8(pptr, tptr)?));
                    tptr += 1;
                }
                ttlv_len -= 1;
                tlen -= 1;
            }
        } else {
            buf.push(&format!("\n\t\tunknown TLV #{tlv_type}, length: {tlv_len}"));
            if tlen < ttlv_len {
                buf.push(" (ran past the end)");
                return Ok((buf.text, advance));
            }
            tlen -= ttlv_len;
        }
    }
    Ok((buf.text, advance))
}

/// An IPv6 prefix of at most `itemlen` bytes. print-bgp.c,
/// decode_prefix6.
pub(crate) fn decode_prefix6(ndo: &Netdissect, pptr: &[u8], itemlen: u32) -> Result<Decoded, Stop> {
    if itemlen < 1 {
        return Ok(Decoded::Short);
    }
    let plen = u32::from(get_u8(pptr, 0)?);
    if plen > 128 {
        return Ok(Decoded::Illegal);
    }
    if itemlen - 1 < plen.div_ceil(8) {
        return Ok(Decoded::Short);
    }
    let addr = prefix_bytes::<16>(pptr, 1, plen)?;
    let text = format!("{}/{plen}", get_ip6addr_string(ndo, &addr, 0)?);
    Ok(Decoded::Prefix(text, 1 + prefix_len(plen)))
}

/// An IPv6 prefix with a label. Unlike the IPv4 one, the item length is
/// checked only for the label. print-bgp.c, decode_labeled_prefix6.
fn decode_labeled_prefix6(ndo: &Netdissect, pptr: &[u8], itemlen: u32) -> Result<Decoded, Goto> {
    tcheck(pptr, 0, 4)?;
    if itemlen < 4 {
        return Ok(Decoded::Short);
    }
    let plen = match u32::from(get_u8(pptr, 0)?).checked_sub(24) {
        Some(plen) if plen <= 128 => plen,
        _ => return Ok(Decoded::Illegal),
    };
    let addr = prefix_bytes::<16>(pptr, 4, plen)?;
    let text = format!(
        "{}/{plen}, {}",
        get_ip6addr_string(ndo, &addr, 0)?,
        label(pptr)?
    );
    Ok(Decoded::Prefix(text, 4 + prefix_len(plen)))
}

/// An IPv6 prefix with a label and a route distinguisher. print-bgp.c,
/// decode_labeled_vpn_prefix6.
fn decode_labeled_vpn_prefix6(ndo: &Netdissect, pptr: &[u8]) -> Result<Decoded, Stop> {
    let plen = match u32::from(get_u8(pptr, 0)?).checked_sub(24 + 64) {
        Some(plen) if plen <= 128 => plen,
        _ => return Ok(Decoded::Illegal),
    };
    let addr = prefix_bytes::<16>(pptr, 12, plen)?;
    let text = format!(
        "RD: {}, {}/{plen}, {}",
        bgp_vpn_rd_print(ndo, after(pptr, 4))?,
        get_ip6addr_string(ndo, &addr, 0)?,
        label(pptr)?
    );
    Ok(Decoded::Prefix(text, 12 + prefix_len(plen)))
}

/// The bytes of an NSAP prefix of `plen` bits.
fn nsap_prefix(pptr: &[u8], offset: usize, plen: u32) -> Result<String, Truncated> {
    let addr = prefix_bytes::<19>(pptr, offset, plen)?;
    Ok(isonsap_string(
        addr.get(..prefix_len(plen)).unwrap_or_default(),
    ))
}

/// An NSAP prefix. The original reads the address 4 bytes after the
/// length and counts 1 byte for the length. print-bgp.c,
/// decode_clnp_prefix.
fn decode_clnp_prefix(pptr: &[u8]) -> Result<Decoded, Stop> {
    let plen = u32::from(get_u8(pptr, 0)?);
    if plen > 152 {
        return Ok(Decoded::Illegal);
    }
    let text = format!("{}/{plen}", nsap_prefix(pptr, 4, plen)?);
    Ok(Decoded::Prefix(text, 1 + prefix_len(plen)))
}

/// An NSAP prefix with a label and a route distinguisher. print-bgp.c,
/// decode_labeled_vpn_clnp_prefix.
fn decode_labeled_vpn_clnp_prefix(ndo: &Netdissect, pptr: &[u8]) -> Result<Decoded, Stop> {
    let plen = match u32::from(get_u8(pptr, 0)?).checked_sub(24 + 64) {
        Some(plen) if plen <= 152 => plen,
        _ => return Ok(Decoded::Illegal),
    };
    let text = format!(
        "RD: {}, {}/{plen}, {}",
        bgp_vpn_rd_print(ndo, after(pptr, 4))?,
        nsap_prefix(pptr, 12, plen)?,
        label(pptr)?
    );
    Ok(Decoded::Prefix(text, 12 + prefix_len(plen)))
}

/// Whether the routes of `length` bytes have a path identifier of RFC 7911
/// before each prefix. Only the capability in the OPEN message tells, so
/// the original guesses from prefixes that make sense with the identifiers
/// and not without. print-bgp.c, check_add_path.
fn check_add_path(pptr: &[u8], length: u32, max_prefix_length: u8) -> bool {
    if length < 5 {
        return false;
    }
    let length = length as usize;
    // The prefixes after identifiers of 4 bytes.
    let mut offset = 0;
    while offset < length {
        offset += 4;
        // Like the original, quit at the end of the captured data.
        let Some(&prefix_length) = pptr.get(offset) else {
            break;
        };
        if prefix_length > max_prefix_length {
            return false;
        }
        offset += 1 + usize::from(prefix_length).div_ceil(8);
    }
    if offset > length {
        return false;
    }
    // Plain prefixes, where a zero length after the first one makes no
    // sense.
    let mut offset = 0;
    while offset < length {
        let Some(&prefix_length) = pptr.get(offset) else {
            break;
        };
        if prefix_length < 1 || prefix_length > max_prefix_length {
            return true;
        }
        offset += 1 + usize::from(prefix_length).div_ceil(8);
    }
    offset > length
}

/// The size of the AS numbers of an AS path, 4 for an AS4 path, and 2 when
/// the segments add up to the length with numbers of 2 bytes. Speakers
/// with and without 4-byte AS numbers use the same type of attribute.
/// print-bgp.c, bgp_attr_get_as_size.
fn bgp_attr_get_as_size(atype: u8, pptr: &[u8], len: u32) -> Result<usize, Stop> {
    if atype == BGPTYPE_AS4_PATH {
        return Ok(4);
    }
    let len = len as usize;
    let mut tptr = 0;
    while tptr < len {
        let segment = get_u8(pptr, tptr)?;
        if !(BGP_AS_SET..=BGP_CONFED_AS_SET).contains(&segment) {
            return Ok(4);
        }
        tptr += 2 + usize::from(get_u8(pptr, tptr + 1)?) * 2;
    }
    Ok(if tptr == len { 2 } else { 4 })
}

/// The size of the length of an attribute, 2 with the extended length
/// flag. print-bgp.c, bgp_attr_lenlen.
fn bgp_attr_lenlen(flags: u8) -> usize {
    if flags & 0x10 != 0 { 2 } else { 1 }
}

/// The length of an attribute. print-bgp.c, bgp_attr_len.
fn bgp_attr_len(flags: u8, p: &[u8], offset: usize) -> Result<u32, Stop> {
    Ok(if flags & 0x10 != 0 {
        u32::from(get_be_u16(p, offset)?)
    } else {
        u32::from(get_u8(p, offset)?)
    })
}

/// Whether the routes of an address family and a subsequent one have a
/// decoder. print-bgp.c, bgp_mp_af_print.
fn mp_af_supported(af: u16, safi: u8) -> bool {
    matches!(
        (af, safi),
        (
            AFNUM_INET,
            SAFNUM_UNICAST
                | SAFNUM_MULTICAST
                | SAFNUM_UNIMULTICAST
                | SAFNUM_LABUNICAST
                | SAFNUM_RT_ROUTING_INFO
                | SAFNUM_VPNUNICAST
                | SAFNUM_VPNMULTICAST
                | SAFNUM_VPNUNIMULTICAST
                | SAFNUM_MULTICAST_VPN
                | SAFNUM_MDT
        ) | (
            AFNUM_INET6 | AFNUM_NSAP,
            SAFNUM_UNICAST
                | SAFNUM_MULTICAST
                | SAFNUM_UNIMULTICAST
                | SAFNUM_VPNUNICAST
                | SAFNUM_VPNMULTICAST
                | SAFNUM_VPNUNIMULTICAST
        ) | (AFNUM_INET6, SAFNUM_LABUNICAST)
            | (
                AFNUM_L2VPN,
                SAFNUM_VPNUNICAST | SAFNUM_VPNMULTICAST | SAFNUM_VPNUNIMULTICAST
            )
            | (AFNUM_VPLS, SAFNUM_VPLS)
    )
}

/// Prints the AFI and the SAFI of a multiprotocol attribute of `tlen`
/// bytes and returns them, or None after a dump of the attribute when
/// they have no decoder. print-bgp.c, bgp_mp_af_print.
fn bgp_mp_af_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    tlen: u32,
) -> Result<Option<(u16, u8)>, Goto> {
    let af = get_be_u16(pptr, 0)?;
    let safi = get_u8(pptr, 2)?;
    nd_print!(
        ndo,
        "\n\t    AFI: {} ({af}), {}SAFI: {} ({safi})",
        tok2str(AF_VALUES, af).unwrap_or("Unknown AFI"),
        // 128 is well known by now.
        if safi > 128 { "vendor specific " } else { "" },
        tok2str(BGP_SAFI_VALUES, safi).unwrap_or("Unknown SAFI")
    )?;
    if mp_af_supported(af, safi) {
        return Ok(Some((af, safi)));
    }
    tcheck(pptr, 0, tlen as usize)?;
    nd_print!(ndo, "\n\t    no AFI {af} / SAFI {safi} decoder")?;
    if ndo.vflag <= 1 {
        print_unknown_data(ndo, pptr, 0, "\n\t    ", tlen)?;
    }
    Ok(None)
}

/// Prints a route the decoder returned and the bytes it takes, or None
/// for an illegal length or a short item.
fn nlri_decoded(
    ndo: &mut Netdissect,
    decoded: Decoded,
    illegal: &str,
) -> Result<Option<usize>, Stop> {
    match decoded {
        Decoded::Prefix(text, advance) => {
            nd_print!(ndo, "\n\t      {text}")?;
            Ok(Some(advance))
        }
        Decoded::Illegal => {
            nd_print!(ndo, "\n\t    {illegal}")?;
            Ok(None)
        }
        Decoded::Short => Ok(None),
    }
}

/// Prints an IPv4 or IPv6 prefix, with a path identifier before it when
/// `add_path` is set, and returns the bytes it takes. A short item ends
/// the attribute as cut, and an illegal one with an identifier still
/// moves on by the 4 bytes of the identifier less 1. print-bgp.c,
/// bgp_nlri_print.
fn nlri_prefix_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    len: u32,
    add_path: bool,
    decode: fn(&Netdissect, &[u8], u32) -> Result<Decoded, Stop>,
) -> Result<Option<usize>, Goto> {
    let path_id = if add_path {
        Some(get_be_u32(pptr, 0)?)
    } else {
        None
    };
    let prefix = after(pptr, if add_path { 4 } else { 0 });
    let advance: i64 = match decode(ndo, prefix, len)? {
        Decoded::Prefix(text, advance) => {
            nd_print!(ndo, "\n\t      {text}")?;
            advance as i64
        }
        Decoded::Illegal => {
            nd_print!(ndo, "\n\t    (illegal prefix length)")?;
            -1
        }
        Decoded::Short => return Err(Goto::Trunc),
    };
    let Some(path_id) = path_id else {
        return Ok(usize::try_from(advance).ok());
    };
    nd_print!(ndo, "   Path Id: {path_id}")?;
    Ok(usize::try_from(advance + 4).ok())
}

/// Prints one route of an address family and a subsequent one and returns
/// the bytes it takes, or None when the routes stop. Like the original,
/// the decoders get the length of the whole attribute. print-bgp.c,
/// bgp_nlri_print.
fn bgp_nlri_print(
    ndo: &mut Netdissect,
    af: u16,
    safi: u8,
    pptr: &[u8],
    len: u32,
    add_path4: bool,
    add_path6: bool,
) -> Result<Option<usize>, Goto> {
    const ILLEGAL: &str = "(illegal prefix length)";
    let vpn = |safi| {
        matches!(
            safi,
            SAFNUM_VPNUNICAST | SAFNUM_VPNMULTICAST | SAFNUM_VPNUNIMULTICAST
        )
    };
    let unicast = |safi| {
        matches!(
            safi,
            SAFNUM_UNICAST | SAFNUM_MULTICAST | SAFNUM_UNIMULTICAST
        )
    };
    let decoded = match (af, safi) {
        (AFNUM_INET, safi) if unicast(safi) => {
            return nlri_prefix_print(ndo, pptr, len, add_path4, decode_prefix4);
        }
        (AFNUM_INET6, safi) if unicast(safi) => {
            return nlri_prefix_print(ndo, pptr, len, add_path6, decode_prefix6);
        }
        (AFNUM_INET, SAFNUM_LABUNICAST) => decode_labeled_prefix4(ndo, pptr, len)?,
        (AFNUM_INET6, SAFNUM_LABUNICAST) => decode_labeled_prefix6(ndo, pptr, len)?,
        (AFNUM_INET, safi) if vpn(safi) => decode_labeled_vpn_prefix4(ndo, pptr)?,
        (AFNUM_INET6, safi) if vpn(safi) => decode_labeled_vpn_prefix6(ndo, pptr)?,
        (AFNUM_INET, SAFNUM_RT_ROUTING_INFO) => return Ok(decode_rt_routing_info(ndo, pptr)?),
        (AFNUM_INET | AFNUM_INET6, SAFNUM_MULTICAST_VPN) => {
            let (text, advance) = decode_multicast_vpn(ndo, pptr)?;
            Decoded::Prefix(text, advance)
        }
        (AFNUM_INET, SAFNUM_MDT) => decode_mdt_vpn_nlri(ndo, pptr)?,
        (AFNUM_VPLS, SAFNUM_VPLS)
        | (AFNUM_L2VPN, SAFNUM_VPNUNICAST | SAFNUM_VPNMULTICAST | SAFNUM_VPNUNIMULTICAST) => {
            let (text, advance) = decode_labeled_vpn_l2(ndo, pptr)?;
            Decoded::Prefix(text, advance)
        }
        (AFNUM_NSAP, safi) if unicast(safi) => decode_clnp_prefix(pptr)?,
        (AFNUM_NSAP, safi) if vpn(safi) => decode_labeled_vpn_clnp_prefix(ndo, pptr)?,
        _ => {
            // bgp_mp_af_print leaves out the others.
            nd_print!(ndo, "\n\t    ERROR: no AFI {af} / SAFI {safi} decoder")?;
            return Ok(None);
        }
    };
    Ok(nlri_decoded(ndo, decoded, ILLEGAL)?)
}

/// Prints the routes from `tptr` to the end of a multiprotocol attribute
/// of `len` bytes. print-bgp.c, bgp_attr_print.
fn mp_nlri_print(
    ndo: &mut Netdissect,
    (af, safi): (u16, u8),
    pptr: &[u8],
    mut tptr: usize,
    len: u32,
) -> Result<(), Goto> {
    let rest = len.wrapping_sub(tptr as u32);
    let add_path4 = check_add_path(after(pptr, tptr), rest, 32);
    let add_path6 = check_add_path(after(pptr, tptr), rest, 128);
    while tptr < len as usize {
        let routes = after(pptr, tptr);
        match bgp_nlri_print(ndo, af, safi, routes, len, add_path4, add_path6)? {
            Some(advance) => tptr += advance,
            None => break,
        }
    }
    Ok(())
}

/// Prints a next hop of `size` bytes, or "invalid len" when fewer are
/// left, and returns the bytes it takes. print-bgp.c, bgp_attr_print.
fn nexthop_print(
    ndo: &mut Netdissect,
    tnhlen: u32,
    size: u32,
    text: impl FnOnce(&Netdissect) -> Result<String, Truncated>,
) -> Result<u32, Stop> {
    if tnhlen < size {
        nd_print!(ndo, "invalid len")?;
        return Ok(tnhlen);
    }
    let text = text(ndo)?;
    nd_print!(ndo, "{text}")?;
    Ok(size)
}

/// Prints the next hops of a multiprotocol attribute, which take
/// `tnhlen` bytes at the start of `pptr`. Returns false when the original
/// leaves the attribute after an unknown family. print-bgp.c,
/// bgp_attr_print.
fn nexthops_print(
    ndo: &mut Netdissect,
    (af, safi): (u16, u8),
    pptr: &[u8],
    tnhlen: u32,
) -> Result<bool, Goto> {
    let vpn = matches!(
        safi,
        SAFNUM_VPNUNICAST | SAFNUM_VPNMULTICAST | SAFNUM_VPNUNIMULTICAST
    );
    let ipv4 = |ndo: &Netdissect, p: &[u8]| get_ipaddr_string(ndo, p, 0);
    let ipv6 = |ndo: &Netdissect, p: &[u8]| get_ip6addr_string(ndo, p, 0);
    let rd_len = BGP_VPN_RD_LEN as u32;
    let mut tptr = 0;
    let mut tnhlen = tnhlen;
    let mut nnh = 0;
    while tnhlen != 0 {
        if nnh > 0 {
            nd_print!(ndo, ", ")?;
        }
        nnh += 1;
        let p = after(pptr, tptr);
        let used = match (af, safi) {
            (
                AFNUM_INET,
                SAFNUM_UNICAST
                | SAFNUM_MULTICAST
                | SAFNUM_UNIMULTICAST
                | SAFNUM_LABUNICAST
                | SAFNUM_RT_ROUTING_INFO
                | SAFNUM_MULTICAST_VPN
                | SAFNUM_MDT,
            )
            | (AFNUM_VPLS, SAFNUM_VPLS) => nexthop_print(ndo, tnhlen, 4, |ndo| ipv4(ndo, p))?,
            (AFNUM_L2VPN, _) if vpn => nexthop_print(ndo, tnhlen, 4, |ndo| ipv4(ndo, p))?,
            (AFNUM_INET, _) if vpn => nexthop_print(ndo, tnhlen, 4 + rd_len, |ndo| {
                Ok(format!(
                    "RD: {}, {}",
                    bgp_vpn_rd_print(ndo, p)?,
                    ipv4(ndo, after(p, 8))?
                ))
            })?,
            (
                AFNUM_INET6,
                SAFNUM_UNICAST | SAFNUM_MULTICAST | SAFNUM_UNIMULTICAST | SAFNUM_LABUNICAST,
            ) => nexthop_print(ndo, tnhlen, 16, |ndo| ipv6(ndo, p))?,
            (AFNUM_INET6, _) if vpn => nexthop_print(ndo, tnhlen, 16 + rd_len, |ndo| {
                Ok(format!(
                    "RD: {}, {}",
                    bgp_vpn_rd_print(ndo, p)?,
                    ipv6(ndo, after(p, 8))?
                ))
            })?,
            (AFNUM_NSAP, SAFNUM_UNICAST | SAFNUM_MULTICAST | SAFNUM_UNIMULTICAST) => {
                let nsap = get_isonsap_string(p, 0, tnhlen as usize)?;
                nd_print!(ndo, "{nsap}")?;
                tnhlen
            }
            (AFNUM_NSAP, _) if vpn => {
                if tnhlen < rd_len + 1 {
                    nd_print!(ndo, "invalid len")?;
                } else {
                    tcheck(p, 0, tnhlen as usize)?;
                    let rd = bgp_vpn_rd_print(ndo, p)?;
                    let nsap = get_isonsap_string(p, BGP_VPN_RD_LEN, (tnhlen - rd_len) as usize)?;
                    nd_print!(ndo, "RD: {rd}, {nsap}")?;
                    // An IPv4 address mapped as in RFC 986 or an IPv6 one
                    // mapped as in RFC 1888.
                    if get_be_u32(p, BGP_VPN_RD_LEN)? == 0x47000601 {
                        nd_print!(ndo, " = {}", get_ipaddr_string(ndo, p, BGP_VPN_RD_LEN + 4)?)?;
                    } else if get_be_u24(p, BGP_VPN_RD_LEN)? == 0x350000 {
                        nd_print!(
                            ndo,
                            " = {}",
                            get_ip6addr_string(ndo, p, BGP_VPN_RD_LEN + 3)?
                        )?;
                    }
                }
                tnhlen
            }
            _ => {
                // bgp_mp_af_print leaves out the others.
                nd_print!(ndo, "ERROR: no AFI {af}/SAFI {safi} nexthop decoder")?;
                return Ok(false);
            }
        };
        tptr += used as usize;
        tnhlen -= used;
    }
    Ok(true)
}

/// The value of an MP_REACH_NLRI attribute of `len` bytes, the family,
/// the next hops, the SNPAs of RFC 2858 and the routes. print-bgp.c,
/// bgp_attr_print.
fn mp_reach_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    tcheck(pptr, 0, 3)?;
    if len < 3 {
        return Err(Goto::Trunc);
    }
    let Some(family) = bgp_mp_af_print(ndo, pptr, len)? else {
        return Ok(());
    };
    let mut tptr = 3;
    let mut tlen = len - 3;

    tcheck(pptr, tptr, 1)?;
    if tlen < 1 {
        return Err(Goto::Trunc);
    }
    let nhlen = get_u8(pptr, tptr)?;
    tptr += 1;
    tlen -= 1;
    if nhlen != 0 {
        let nhlen = u32::from(nhlen);
        if tlen < nhlen {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, "\n\t    nexthop: ")?;
        if !nexthops_print(ndo, family, after(pptr, tptr), nhlen)? {
            return Ok(());
        }
        tptr += nhlen as usize;
        tlen -= nhlen;
    }
    nd_print!(ndo, ", nh-length: {nhlen}")?;

    // Reserved in RFC 4760.
    if tlen < 1 {
        return Err(Goto::Trunc);
    }
    let snpa = get_u8(pptr, tptr)?;
    tptr += 1;
    tlen -= 1;
    if snpa == 0 {
        nd_print!(ndo, ", no SNPA")?;
    } else {
        nd_print!(ndo, "\n\t    {snpa} SNPA")?;
        for _ in 0..snpa {
            if tlen < 1 {
                return Err(Goto::Trunc);
            }
            let snpalen = get_u8(pptr, tptr)?;
            nd_print!(ndo, "\n\t      {snpalen} bytes")?;
            tptr += 1;
            tlen -= 1;
            let snpalen = u32::from(snpalen);
            if tlen < snpalen {
                return Err(Goto::Trunc);
            }
            tcheck(pptr, tptr, snpalen as usize)?;
            tptr += snpalen as usize;
            tlen -= snpalen;
        }
    }
    mp_nlri_print(ndo, family, pptr, tptr, len)
}

/// The value of an MP_UNREACH_NLRI attribute of `len` bytes. Without
/// routes it is the End-of-RIB marker of RFC 4724. print-bgp.c,
/// bgp_attr_print.
fn mp_unreach_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    tcheck(pptr, 0, BGP_MP_NLRI_MINSIZE)?;
    let Some(family) = bgp_mp_af_print(ndo, pptr, len)? else {
        return Ok(());
    };
    if len as usize == BGP_MP_NLRI_MINSIZE {
        nd_print!(ndo, "\n\t      End-of-Rib Marker (empty NLRI)")?;
    }
    mp_nlri_print(ndo, family, pptr, BGP_MP_NLRI_MINSIZE, len)
}

/// Prints the value of an extended community of RFC 4360, the 6 bytes
/// after its type. print-bgp.c, bgp_extended_community_print.
fn bgp_extended_community_print(ndo: &mut Netdissect, pptr: &[u8]) -> PrintResult {
    match get_be_u16(pptr, 0)? {
        BGP_EXT_COM_RT_0 | BGP_EXT_COM_RO_0 | BGP_EXT_COM_L2VPN_RT_0 => {
            let asn = get_be_u16(pptr, 2)?;
            let number = get_be_u32(pptr, 4)?;
            let ip = get_ipaddr_string(ndo, pptr, 4)?;
            nd_print!(ndo, "{asn}:{number} (= {ip})")
        }
        BGP_EXT_COM_RT_1 | BGP_EXT_COM_RO_1 | BGP_EXT_COM_L2VPN_RT_1 | BGP_EXT_COM_VRF_RT_IMP => {
            let ip = get_ipaddr_string(ndo, pptr, 2)?;
            nd_print!(ndo, "{ip}:{}", get_be_u16(pptr, 6)?)
        }
        BGP_EXT_COM_RT_2 | BGP_EXT_COM_RO_2 => {
            let asn = as_printf(ndo, get_be_u32(pptr, 2)?);
            nd_print!(ndo, "{asn}:{}", get_be_u16(pptr, 6)?)
        }
        BGP_EXT_COM_LINKBAND => {
            // The original reads the bytes as a float and computes in
            // single precision.
            let bw = f32::from_bits(get_be_u32(pptr, 4)?) * 8.0 / 1_000_000.0;
            nd_print!(ndo, "bandwidth: {} Mbps", printf_fixed(f64::from(bw), 3))
        }
        BGP_EXT_COM_VPN_ORIGIN
        | BGP_EXT_COM_VPN_ORIGIN2
        | BGP_EXT_COM_VPN_ORIGIN3
        | BGP_EXT_COM_VPN_ORIGIN4
        | BGP_EXT_COM_OSPF_RID
        | BGP_EXT_COM_OSPF_RID2 => {
            let ip = get_ipaddr_string(ndo, pptr, 2)?;
            nd_print!(ndo, "{ip}")
        }
        BGP_EXT_COM_OSPF_RTYPE | BGP_EXT_COM_OSPF_RTYPE2 => {
            let area = get_ipaddr_string(ndo, pptr, 2)?;
            let rtype = get_u8(pptr, 6)?;
            let options = get_u8(pptr, 7)?;
            let rtype_name = tok2str(BGP_EXTD_COMM_OSPF_RTYPE_VALUES, rtype)
                .map_or_else(|| format!("unknown (0x{rtype:02x})"), str::to_owned);
            nd_print!(
                ndo,
                "area:{area}, router-type:{rtype_name}, metric-type:{}{}",
                if options & BGP_OSPF_RTYPE_METRIC_TYPE != 0 {
                    "E2"
                } else {
                    ""
                },
                if rtype == BGP_OSPF_RTYPE_EXT || rtype == BGP_OSPF_RTYPE_NSSA {
                    "E1"
                } else {
                    ""
                }
            )
        }
        BGP_EXT_COM_L2INFO => {
            let encaps = tok2str(L2VPN_ENCAPS_VALUES, get_u8(pptr, 2)?).unwrap_or("unknown encaps");
            let flags = get_u8(pptr, 3)?;
            let mtu = get_be_u16(pptr, 4)?;
            nd_print!(ndo, "{encaps} Control Flags [0x{flags:02x}]:MTU {mtu}")
        }
        BGP_EXT_COM_SOURCE_AS => nd_print!(ndo, "AS {}", get_be_u16(pptr, 2)?),
        BGP_EXT_COM_ENCAP => {
            let tunnel = tok2str(BGP_EXTD_COMM_ENCAP_TUNNEL_VALUES, get_be_u16(pptr, 6)?);
            nd_print!(ndo, "Tunnel type: {}", tunnel.unwrap_or("unknown encaps"))
        }
        _ => {
            let hex: String = get_bytes(pptr, 2, 6)?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            nd_print!(ndo, "{hex}")
        }
    }
}

/// The value of an EXTD_COMMUNITIES attribute, `len` bytes in communities
/// of 8. print-bgp.c, bgp_attr_print.
fn extd_communities_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    let mut tptr = 0;
    let mut tlen = len;
    // The original also checks that 2 and then 8 bytes are left, which
    // they always are with a length that 8 divides.
    while tlen != 0 {
        tcheck(pptr, tptr, 2)?;
        let extd_comm = get_be_u16(pptr, tptr)?;
        let name = tok2str(BGP_EXTD_COMM_SUBTYPE_VALUES, extd_comm)
            .unwrap_or("unknown extd community typecode");
        let flags = bittok2str(BGP_EXTD_COMM_FLAG_VALUES, extd_comm.into());
        nd_print!(
            ndo,
            "\n\t    {name} (0x{extd_comm:04x}), Flags [{}]",
            flags.as_deref().unwrap_or("none")
        )?;
        tcheck(pptr, tptr, 8)?;
        nd_print!(ndo, ": ")?;
        bgp_extended_community_print(ndo, after(pptr, tptr))?;
        tlen -= 8;
        tptr += 8;
    }
    Ok(())
}

/// The value of a PMSI_TUNNEL attribute of `len` bytes, RFC 6514.
/// print-bgp.c, bgp_attr_print.
fn pmsi_tunnel_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    tcheck(pptr, 0, 5)?;
    if len < 5 {
        return Err(Goto::Trunc);
    }
    let flags = get_u8(pptr, 0)?;
    let tunnel_type = get_u8(pptr, 1)?;
    let flag_names = bittok2str(BGP_PMSI_FLAG_VALUES, flags.into());
    nd_print!(
        ndo,
        "\n\t    Tunnel-type {} ({tunnel_type}), Flags [{}], MPLS Label {}",
        tok2str(BGP_PMSI_TUNNEL_VALUES, tunnel_type).unwrap_or("Unknown"),
        flag_names.as_deref().unwrap_or("none"),
        get_be_u24(pptr, 2)? >> 4
    )?;
    let tptr = after(pptr, 5);
    let tlen = len - 5;
    match tunnel_type {
        BGP_PMSI_TUNNEL_PIM_SM | BGP_PMSI_TUNNEL_PIM_BIDIR => {
            let sender = get_ipaddr_string(ndo, tptr, 0)?;
            let group = get_ipaddr_string(ndo, tptr, 4)?;
            nd_print!(ndo, "\n\t      Sender {sender}, P-Group {group}")?;
        }
        BGP_PMSI_TUNNEL_PIM_SSM => {
            let root = get_ipaddr_string(ndo, tptr, 0)?;
            let group = get_ipaddr_string(ndo, tptr, 4)?;
            nd_print!(ndo, "\n\t      Root-Node {root}, P-Group {group}")?;
        }
        BGP_PMSI_TUNNEL_INGRESS => {
            let endpoint = get_ipaddr_string(ndo, tptr, 0)?;
            nd_print!(ndo, "\n\t      Tunnel-Endpoint {endpoint}")?;
        }
        BGP_PMSI_TUNNEL_LDP_P2MP | BGP_PMSI_TUNNEL_LDP_MP2MP => {
            let root = get_ipaddr_string(ndo, tptr, 0)?;
            let lsp_id = get_be_u32(tptr, 4)?;
            nd_print!(ndo, "\n\t      Root-Node {root}, LSP-ID 0x{lsp_id:08x}")?;
        }
        BGP_PMSI_TUNNEL_RSVP_P2MP => {
            let tunnel_id = get_ipaddr_string(ndo, tptr, 0)?;
            let p2mp_id = get_be_u32(tptr, 4)?;
            nd_print!(
                ndo,
                "\n\t      Extended-Tunnel-ID {tunnel_id}, P2MP-ID 0x{p2mp_id:08x}"
            )?;
        }
        _ => {
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, tptr, 0, "\n\t      ", tlen)?;
            }
        }
    }
    Ok(())
}

/// The TLVs of an AIGP attribute of `len` bytes, RFC 7311. A TLV that is
/// too short ends the attribute as cut. print-bgp.c, bgp_attr_print.
fn aigp_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    let mut tptr = 0;
    let mut tlen = len;
    while tlen >= 3 {
        let tlv_type = get_u8(pptr, tptr)?;
        let length = get_be_u16(pptr, tptr + 1)?;
        tptr += 3;
        tlen -= 3;
        let name = tok2str(BGP_AIGP_VALUES, tlv_type).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t    {name} TLV ({tlv_type}), length {length}")?;
        // The length counts the header of the TLV.
        let Some(length) = length.checked_sub(3).map(u32::from) else {
            return Err(Goto::Trunc);
        };
        if tlen < length {
            return Err(Goto::Trunc);
        }
        if tlv_type == BGP_AIGP_TLV {
            if length < 8 {
                return Err(Goto::Trunc);
            }
            nd_print!(ndo, ", metric {}", get_be_u64(pptr, tptr)?)?;
        } else if ndo.vflag <= 1 {
            print_unknown_data(ndo, pptr, tptr, "\n\t      ", length)?;
        }
        tptr += length as usize;
        tlen -= length;
    }
    Ok(())
}

/// Prints the flags of an attribute as letters, and the low bits in
/// hexadecimal. print-bgp.c, bgp_update_print and bgp_attr_print.
fn attr_flags_print(ndo: &mut Netdissect, aflags: u8) -> PrintResult {
    let letter = |bit: u8, letter: &'static str| if aflags & bit != 0 { letter } else { "" };
    nd_print!(
        ndo,
        ", Flags [{}{}{}{}",
        letter(0x80, "O"),
        letter(0x40, "T"),
        letter(0x20, "P"),
        letter(0x10, "E")
    )?;
    if aflags & 0xf != 0 {
        nd_print!(ndo, "+{:x}", aflags & 0xf)?;
    }
    nd_print!(ndo, "]")
}

/// Prints the value of a path attribute of `len` bytes, nested `level`
/// deep in attribute sets. Returns false where the original returns 0 for
/// a cut attribute, and the caller marks the cut. print-bgp.c,
/// bgp_attr_print.
fn bgp_attr_print(
    ndo: &mut Netdissect,
    atype: u8,
    pptr: &[u8],
    len: u32,
    level: u32,
) -> Result<bool, Stop> {
    match attr_print(ndo, atype, pptr, len, level) {
        Ok(()) => Ok(true),
        Err(Goto::Trunc) => Ok(false),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The body of `bgp_attr_print`.
fn attr_print(
    ndo: &mut Netdissect,
    atype: u8,
    pptr: &[u8],
    len: u32,
    level: u32,
) -> Result<(), Goto> {
    // The value of a few types uses up `len`, so the dump at the end
    // leaves them out.
    let mut len = len;
    let invalid = |ndo: &mut Netdissect| nd_print!(ndo, "invalid len");
    match atype {
        BGPTYPE_ORIGIN => {
            if len != 1 {
                invalid(ndo)?;
            } else {
                let origin = get_u8(pptr, 0)?;
                let name = tok2str(BGP_ORIGIN_VALUES, origin).unwrap_or("Unknown Origin Typecode");
                nd_print!(ndo, "{name}")?;
            }
        }
        BGPTYPE_AS4_PATH | BGPTYPE_AS_PATH => {
            if !len.is_multiple_of(2) {
                invalid(ndo)?;
            } else if len == 0 {
                nd_print!(ndo, "empty")?;
            } else {
                as_path_print(ndo, atype, pptr, len)?;
            }
        }
        BGPTYPE_NEXT_HOP | BGPTYPE_ORIGINATOR_ID => {
            if len != 4 {
                invalid(ndo)?;
            } else {
                nd_print!(ndo, "{}", get_ipaddr_string(ndo, pptr, 0)?)?;
            }
        }
        BGPTYPE_MULTI_EXIT_DISC | BGPTYPE_LOCAL_PREF => {
            if len != 4 {
                invalid(ndo)?;
            } else {
                nd_print!(ndo, "{}", get_be_u32(pptr, 0)?)?;
            }
        }
        BGPTYPE_ATOMIC_AGGREGATE => {
            if len != 0 {
                invalid(ndo)?;
            }
        }
        BGPTYPE_AGGREGATOR => {
            // The AS number has 2 or 4 bytes.
            if len != 6 && len != 8 {
                invalid(ndo)?;
            } else {
                tcheck(pptr, 0, len as usize)?;
                let (asnum, origin) = if len == 6 {
                    (u32::from(get_be_u16(pptr, 0)?), 2)
                } else {
                    (get_be_u32(pptr, 0)?, 4)
                };
                let origin = get_ipaddr_string(ndo, pptr, origin)?;
                nd_print!(ndo, " AS #{}, origin {origin}", as_printf(ndo, asnum))?;
            }
        }
        BGPTYPE_AGGREGATOR4 => {
            if len != 8 {
                invalid(ndo)?;
            } else {
                let asnum = as_printf(ndo, get_be_u32(pptr, 0)?);
                let origin = get_ipaddr_string(ndo, pptr, 4)?;
                nd_print!(ndo, " AS #{asnum}, origin {origin}")?;
            }
        }
        BGPTYPE_COMMUNITIES => {
            if !len.is_multiple_of(4) {
                invalid(ndo)?;
            } else {
                communities_print(ndo, pptr, len)?;
            }
        }
        BGPTYPE_CLUSTER_LIST => {
            if !len.is_multiple_of(4) {
                invalid(ndo)?;
            } else {
                let mut tptr = 0;
                let mut tlen = len;
                while tlen != 0 {
                    let id = get_ipaddr_string(ndo, pptr, tptr)?;
                    nd_print!(ndo, "{id}{}", if tlen > 4 { ", " } else { "" })?;
                    tlen -= 4;
                    tptr += 4;
                }
            }
        }
        BGPTYPE_MP_REACH_NLRI => mp_reach_print(ndo, pptr, len)?,
        BGPTYPE_MP_UNREACH_NLRI => mp_unreach_print(ndo, pptr, len)?,
        BGPTYPE_EXTD_COMMUNITIES => {
            if !len.is_multiple_of(8) {
                invalid(ndo)?;
            } else {
                extd_communities_print(ndo, pptr, len)?;
            }
        }
        BGPTYPE_PMSI_TUNNEL => pmsi_tunnel_print(ndo, pptr, len)?,
        BGPTYPE_AIGP => aigp_print(ndo, pptr, len)?,
        BGPTYPE_ATTR_SET => {
            tcheck(pptr, 0, 4)?;
            if len < 4 {
                return Err(Goto::Trunc);
            }
            let origin = as_printf(ndo, get_be_u32(pptr, 0)?);
            nd_print!(ndo, "\n\t    Origin AS: {origin}")?;
            len -= 4;
            attr_set_print(ndo, after(pptr, 4), &mut len, level)?;
        }
        BGPTYPE_LARGE_COMMUNITY => {
            if len == 0 || !len.is_multiple_of(12) {
                invalid(ndo)?;
            } else {
                nd_print!(ndo, "\n\t    ")?;
                let mut tptr = 0;
                while len != 0 {
                    nd_print!(
                        ndo,
                        "{}:{}:{}{}",
                        get_be_u32(pptr, tptr)?,
                        get_be_u32(pptr, tptr + 4)?,
                        get_be_u32(pptr, tptr + 8)?,
                        if len > 12 { ", " } else { "" }
                    )?;
                    tptr += 12;
                    len -= 12;
                }
            }
        }
        _ => {
            tcheck(pptr, 0, len as usize)?;
            nd_print!(ndo, "\n\t    no Attribute {atype} decoder")?;
            if ndo.vflag <= 1 {
                print_unknown_data(ndo, pptr, 0, "\n\t    ", len)?;
            }
        }
    }
    // Attributes of no length are left out.
    if ndo.vflag > 1 && len != 0 {
        tcheck(pptr, 0, len as usize)?;
        print_unknown_data(ndo, pptr, 0, "\n\t    ", len)?;
    }
    Ok(())
}

/// Prints the segments of an AS path, which may go past the attribute in
/// the original. print-bgp.c, bgp_attr_print.
fn as_path_print(ndo: &mut Netdissect, atype: u8, pptr: &[u8], len: u32) -> Result<(), Goto> {
    let as_size = bgp_attr_get_as_size(atype, pptr, len)?;
    let mut tptr = 0;
    while tptr < len as usize {
        let segment = get_u8(pptr, tptr)?;
        let open = tok2str(BGP_AS_PATH_SEGMENT_OPEN_VALUES, segment).unwrap_or("?");
        nd_print!(ndo, "{open}")?;
        let count = usize::from(get_u8(pptr, tptr + 1)?);
        for i in (0..count * as_size).step_by(as_size) {
            tcheck(pptr, tptr + 2 + i, as_size)?;
            let asnum = if as_size == 2 {
                u32::from(get_be_u16(pptr, tptr + 2 + i)?)
            } else {
                get_be_u32(pptr, tptr + 2 + i)?
            };
            nd_print!(ndo, "{} ", as_printf(ndo, asnum))?;
        }
        let close = tok2str(BGP_AS_PATH_SEGMENT_CLOSE_VALUES, segment).unwrap_or("?");
        nd_print!(ndo, "{close}")?;
        tptr += 2 + count * as_size;
    }
    Ok(())
}

/// Prints communities of 4 bytes each. print-bgp.c, bgp_attr_print.
fn communities_print(ndo: &mut Netdissect, pptr: &[u8], len: u32) -> Result<(), Goto> {
    let mut tptr = 0;
    let mut tlen = len;
    while tlen != 0 {
        tcheck(pptr, tptr, 4)?;
        let comm = get_be_u32(pptr, tptr)?;
        match comm {
            BGP_COMMUNITY_NO_EXPORT => nd_print!(ndo, " NO_EXPORT")?,
            BGP_COMMUNITY_NO_ADVERT => nd_print!(ndo, " NO_ADVERTISE")?,
            BGP_COMMUNITY_NO_EXPORT_SUBCONFED => nd_print!(ndo, " NO_EXPORT_SUBCONFED")?,
            _ => nd_print!(
                ndo,
                "{}:{}{}",
                comm >> 16,
                comm & 0xffff,
                if tlen > 4 { ", " } else { "" }
            )?,
        }
        tlen -= 4;
        tptr += 4;
    }
    Ok(())
}

/// Prints the attributes inside an attribute set of RFC 6368 and leaves
/// in `len` what an attribute that does not fit leaves over.
/// print-bgp.c, bgp_attr_print.
fn attr_set_print(
    ndo: &mut Netdissect,
    pptr: &[u8],
    len: &mut u32,
    level: u32,
) -> Result<(), Goto> {
    let mut tptr = 0;
    while *len != 0 {
        tcheck(pptr, tptr, 2)?;
        if *len < 2 {
            nd_print!(ndo, " [path attr too short]")?;
            break;
        }
        let aflags = get_u8(pptr, tptr)?;
        let atype = get_u8(pptr, tptr + 1)?;
        tptr += 2;
        *len -= 2;
        let alenlen = bgp_attr_lenlen(aflags);
        tcheck(pptr, tptr, alenlen)?;
        if (*len as usize) < alenlen {
            nd_print!(ndo, " [path attr too short]")?;
            break;
        }
        let alen = bgp_attr_len(aflags, pptr, tptr)?;
        tptr += alenlen;
        *len -= alenlen as u32;
        let name = tok2str(BGP_ATTR_VALUES, atype).unwrap_or("Unknown Attribute");
        nd_print!(ndo, "\n\t      {name} ({atype}), length: {alen}")?;
        if aflags != 0 {
            attr_flags_print(ndo, aflags)?;
        }
        nd_print!(ndo, ": ")?;
        if *len < alen {
            nd_print!(ndo, " [path attr too short]")?;
            break;
        }
        // The encoding allows any depth, the original stops at a limit.
        if level == ATTR_SET_MAX_LEVEL {
            nd_print!(ndo, "(too many nested levels, not recursing)")?;
        } else if !bgp_attr_print(ndo, atype, after(pptr, tptr), alen, level + 1)? {
            return Err(Goto::Trunc);
        }
        tptr += alen as usize;
        *len -= alen;
    }
    Ok(())
}

/// Prints the capabilities of `caps_len` bytes in an OPEN message.
/// print-bgp.c, bgp_capabilities_print.
fn bgp_capabilities_print(ndo: &mut Netdissect, opt: &[u8], caps_len: usize) -> Result<(), Goto> {
    let mut i = 0;
    while i < caps_len {
        tcheck(opt, i, BGP_CAP_HEADER_SIZE)?;
        let cap_type = get_u8(opt, i)?;
        let cap_len = usize::from(get_u8(opt, i + 1)?);
        let name = tok2str(BGP_CAPCODE_VALUES, cap_type).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t      {name} ({cap_type}), length: {cap_len}")?;
        tcheck(opt, i + 2, cap_len)?;
        let cap = after(opt, i + 2);
        let af = |offset: usize| -> Result<String, Stop> {
            Ok(afi_safi(get_be_u16(cap, offset)?, get_u8(cap, offset + 2)?))
        };
        match cap_type {
            BGP_CAPCODE_MP => {
                // AFI, a reserved byte and SAFI.
                if cap_len < 4 {
                    return Ok(nd_print!(ndo, " (too short, < 4)")?);
                }
                let text = afi_safi(get_be_u16(cap, 0)?, get_u8(cap, 3)?);
                nd_print!(ndo, "\n\t\t{text}")?;
            }
            BGP_CAPCODE_ML => {
                for offset in (0..cap_len / 4).map(|n| n * 4) {
                    let count = get_u8(cap, offset + 3)?;
                    nd_print!(ndo, "\n\t\t{}, Count: {count}", af(offset)?)?;
                }
            }
            BGP_CAPCODE_RESTART => {
                // Restart flags of 4 bits and the restart time of 12 bits.
                if cap_len < 2 {
                    return Ok(nd_print!(ndo, " (too short, < 2)")?);
                }
                let flags = if get_u8(cap, 0)? & 0x80 != 0 {
                    "R"
                } else {
                    "none"
                };
                let time = get_be_u16(cap, 0)? & 0xfff;
                nd_print!(ndo, "\n\t\tRestart Flags: [{flags}], Restart Time {time}s")?;
                for offset in (0..(cap_len - 2) / 4).map(|n| 2 + n * 4) {
                    let text = af(offset)?;
                    let preserved = get_u8(cap, offset + 3)? & 0x80 != 0;
                    nd_print!(
                        ndo,
                        "\n\t\t  {text}, Forwarding state preserved: {}",
                        if preserved { "yes" } else { "no" }
                    )?;
                }
            }
            BGP_CAPCODE_RR | BGP_CAPCODE_LLGR | BGP_CAPCODE_RR_CISCO => {}
            BGP_CAPCODE_AS_NEW => {
                if cap_len < 4 {
                    return Ok(nd_print!(ndo, " (too short, < 4)")?);
                }
                let asnum = as_printf(ndo, get_be_u32(cap, 0)?);
                nd_print!(ndo, "\n\t\t 4 Byte AS {asnum}")?;
            }
            BGP_CAPCODE_ADD_PATH => {
                if cap_len == 0 {
                    nd_print!(ndo, " (bogus)")?;
                } else {
                    let mut offset = 0;
                    while offset != cap_len {
                        if cap_len - offset < 4 {
                            nd_print_invalid(ndo)?;
                            break;
                        }
                        let text = af(offset)?;
                        let recvsend = get_u8(cap, offset + 3)?;
                        let recvsend = tok2str(BGP_ADD_PATH_RECVSEND, recvsend)
                            .map_or_else(|| format!("Bogus (0x{recvsend:02x})"), str::to_string);
                        nd_print!(ndo, "\n\t\t{text}, Send/Receive: {recvsend}")?;
                        offset += 4;
                    }
                }
            }
            _ => {
                nd_print!(ndo, "\n\t\tno decoder for Capability {cap_type}")?;
                if ndo.vflag <= 1 {
                    print_unknown_data(ndo, cap, 0, "\n\t\t", cap_len as u32)?;
                }
            }
        }
        if ndo.vflag > 1 && cap_len != 0 {
            print_unknown_data(ndo, cap, 0, "\n\t\t", cap_len as u32)?;
        }
        i += BGP_CAP_HEADER_SIZE + cap_len;
    }
    Ok(())
}

/// Prints an OPEN message of `length` bytes. print-bgp.c, bgp_open_print.
fn bgp_open_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_OPEN_SIZE)?;
    let Some(length) = (length as usize).checked_sub(BGP_OPEN_SIZE) else {
        return Err(Goto::Trunc);
    };
    nd_print!(ndo, "\n\t  Version {}, ", get_u8(dat, BGPO_VERSION)?)?;
    let myas = as_printf(ndo, u32::from(get_be_u16(dat, BGPO_MYAS)?));
    nd_print!(ndo, "my AS {myas}, ")?;
    nd_print!(ndo, "Holdtime {}s, ", get_be_u16(dat, BGPO_HOLDTIME)?)?;
    nd_print!(ndo, "ID {}", get_ipaddr_string(ndo, dat, BGPO_ID)?)?;
    let optslen = usize::from(get_u8(dat, BGPO_OPTLEN)?);
    nd_print!(ndo, "\n\t  Optional parameters, length: {optslen}")?;

    let opt = after(dat, BGP_OPEN_SIZE);
    let mut i = 0;
    while i < optslen {
        tcheck(opt, i, BGP_OPT_SIZE)?;
        if length < BGP_OPT_SIZE + i {
            return Err(Goto::Trunc);
        }
        let opt_type = get_u8(opt, i)?;
        let opt_len = get_u8(opt, i + 1)?;
        if BGP_OPT_SIZE + i + usize::from(opt_len) > optslen {
            nd_print!(
                ndo,
                "\n\t     Option {opt_type}, length: {opt_len}, goes past the end of the options"
            )?;
            break;
        }
        let name = tok2str(BGP_OPT_VALUES, opt_type).unwrap_or("Unknown");
        nd_print!(ndo, "\n\t    Option {name} ({opt_type}), length: {opt_len}")?;
        if opt_type == BGP_OPT_CAP {
            // The capabilities mark their own cut and go on with the next
            // option.
            let caps = after(opt, BGP_OPT_SIZE + i);
            trunc_here(ndo, |ndo| bgp_capabilities_print(ndo, caps, opt_len.into()))?;
        } else {
            nd_print!(ndo, "\n\t      no decoder for option {opt_type}")?;
        }
        i += BGP_OPT_SIZE + usize::from(opt_len);
    }
    Ok(())
}

/// Prints the prefixes of withdrawn or updated routes, each one with a
/// path identifier first when `add_path`. Returns where the routes end,
/// and `None` after an illegal prefix length. print-bgp.c,
/// bgp_update_print.
fn bgp_update_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_SIZE)?;
    let Some(mut length) = length.checked_sub(BGP_SIZE as u32) else {
        return Err(Goto::Trunc);
    };
    let mut p = BGP_SIZE;

    // Unfeasible routes.
    tcheck(dat, p, 2)?;
    if length < 2 {
        return Err(Goto::Trunc);
    }
    let mut withdrawn_routes_len = u32::from(get_be_u16(dat, p)?);
    p += 2;
    length -= 2;
    if withdrawn_routes_len > 1 {
        // Without the NLRI of the route, IPv4 and IPv6 look the same, and
        // the original decodes IPv4.
        tcheck(dat, p, withdrawn_routes_len as usize)?;
        if length < withdrawn_routes_len {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, "\n\t  Withdrawn routes:")?;
        let add_path = check_add_path(after(dat, p), withdrawn_routes_len, 32);
        while withdrawn_routes_len != 0 {
            let mut path_id = 0;
            if add_path {
                if withdrawn_routes_len < 4 {
                    p += withdrawn_routes_len as usize;
                    length -= withdrawn_routes_len;
                    break;
                }
                path_id = get_be_u32(dat, p)?;
                p += 4;
                length -= 4;
                withdrawn_routes_len -= 4;
            }
            match decode_prefix4(ndo, after(dat, p), withdrawn_routes_len)? {
                Decoded::Illegal => {
                    nd_print!(ndo, "\n\t    (illegal prefix length)")?;
                    break;
                }
                Decoded::Short => return Err(Goto::Trunc),
                Decoded::Prefix(text, wpfx) => {
                    nd_print!(ndo, "\n\t    {text}")?;
                    if add_path {
                        nd_print!(ndo, "   Path Id: {path_id}")?;
                    }
                    p += wpfx;
                    length -= wpfx as u32;
                    withdrawn_routes_len -= wpfx as u32;
                }
            }
        }
    } else {
        tcheck(dat, p, withdrawn_routes_len as usize)?;
        if length < withdrawn_routes_len {
            return Err(Goto::Trunc);
        }
        p += withdrawn_routes_len as usize;
        length -= withdrawn_routes_len;
    }

    tcheck(dat, p, 2)?;
    if length < 2 {
        return Err(Goto::Trunc);
    }
    let mut len = u32::from(get_be_u16(dat, p)?);
    p += 2;
    length -= 2;

    if withdrawn_routes_len == 0 && len == 0 && length == 0 {
        // No withdrawn routes, no path attributes, no NLRI.
        return Ok(nd_print!(ndo, "\n\t  End-of-Rib Marker (empty NLRI)")?);
    }

    // The path attributes must not go past the end of the message.
    if len != 0 && length < len {
        return Err(Goto::Trunc);
    }
    while len != 0 {
        tcheck(dat, p, 2)?;
        if length < 2 {
            return Err(Goto::Trunc);
        }
        if len < 2 {
            nd_print!(ndo, "\n\t  [path attrs too short]")?;
            p += len as usize;
            length -= len;
            break;
        }
        let aflags = get_u8(dat, p)?;
        let atype = get_u8(dat, p + 1)?;
        p += 2;
        len -= 2;
        length -= 2;
        let alenlen = bgp_attr_lenlen(aflags);
        tcheck(dat, p, alenlen)?;
        if (length as usize) < alenlen {
            return Err(Goto::Trunc);
        }
        if (len as usize) < alenlen {
            nd_print!(ndo, "\n\t  [path attrs too short]")?;
            p += len as usize;
            length -= len;
            break;
        }
        let alen = bgp_attr_len(aflags, dat, p)?;
        p += alenlen;
        len -= alenlen as u32;
        length -= alenlen as u32;

        let name = tok2str(BGP_ATTR_VALUES, atype).unwrap_or("Unknown Attribute");
        nd_print!(ndo, "\n\t  {name} ({atype}), length: {alen}")?;
        if aflags != 0 {
            attr_flags_print(ndo, aflags)?;
            nd_print!(ndo, ": ")?;
        }
        if len < alen {
            nd_print!(ndo, " [path attrs too short]")?;
            p += len as usize;
            length -= len;
            break;
        }
        if length < alen || !bgp_attr_print(ndo, atype, after(dat, p), alen, 0)? {
            return Err(Goto::Trunc);
        }
        p += alen as usize;
        len -= alen;
        length -= alen;
    }

    if length != 0 {
        let add_path = check_add_path(after(dat, p), length, 32);
        nd_print!(ndo, "\n\t  Updated routes:")?;
        while length != 0 {
            let mut path_id = 0;
            if add_path {
                tcheck(dat, p, 4)?;
                if length < 4 {
                    return Err(Goto::Trunc);
                }
                path_id = get_be_u32(dat, p)?;
                p += 4;
                length -= 4;
            }
            match decode_prefix4(ndo, after(dat, p), length)? {
                Decoded::Illegal => {
                    nd_print!(ndo, "\n\t    (illegal prefix length)")?;
                    break;
                }
                Decoded::Short => return Err(Goto::Trunc),
                Decoded::Prefix(text, i) => {
                    nd_print!(ndo, "\n\t    {text}")?;
                    if add_path {
                        nd_print!(ndo, "   Path Id: {path_id}")?;
                    }
                    p += i;
                    length -= i as u32;
                }
            }
        }
    }
    Ok(())
}

/// Prints a NOTIFICATION message of `length` bytes. print-bgp.c,
/// bgp_notification_print.
fn bgp_notification_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_NOTIFICATION_SIZE)?;
    if (length as usize) < BGP_NOTIFICATION_SIZE {
        return Ok(());
    }
    let major = get_u8(dat, BGPN_MAJOR)?;
    let minor = get_u8(dat, BGPN_MINOR)?;
    let name = tok2str(BGP_NOTIFY_MAJOR_VALUES, major).unwrap_or("Unknown Error");
    nd_print!(ndo, ", {name} ({major})")?;

    // Two of the subcodes have no comma in the original.
    let (sep, table) = match major {
        BGP_NOTIFY_MAJOR_MSG => (",", BGP_NOTIFY_MINOR_MSG_VALUES),
        BGP_NOTIFY_MAJOR_OPEN => (",", BGP_NOTIFY_MINOR_OPEN_VALUES),
        BGP_NOTIFY_MAJOR_UPDATE => (",", BGP_NOTIFY_MINOR_UPDATE_VALUES),
        BGP_NOTIFY_MAJOR_FSM => ("", BGP_NOTIFY_MINOR_FSM_VALUES),
        BGP_NOTIFY_MAJOR_CAP => ("", BGP_NOTIFY_MINOR_CAP_VALUES),
        BGP_NOTIFY_MAJOR_CEASE => (",", BGP_NOTIFY_MINOR_CEASE_VALUES),
        _ => return Ok(()),
    };
    let name = tok2str(table, minor).unwrap_or("Unknown");
    nd_print!(ndo, "{sep} subcode {name} ({minor})")?;
    if major != BGP_NOTIFY_MAJOR_CEASE {
        return Ok(());
    }

    // RFC 4486 has an optional AFI, SAFI and the maximum number of
    // prefixes for its subcode.
    let tptr = BGP_NOTIFICATION_SIZE;
    if minor == BGP_NOTIFY_MINOR_CEASE_MAXPRFX && length as usize >= BGP_NOTIFICATION_SIZE + 7 {
        let text = afi_safi(get_be_u16(dat, tptr)?, get_u8(dat, tptr + 2)?);
        let max = get_be_u32(dat, tptr + 3)?;
        nd_print!(ndo, ", {text}, Max Prefixes: {max}")?;
    }
    // RFC 9003 has a message for people with the shutdown and the reset.
    if (minor == BGP_NOTIFY_MINOR_CEASE_SHUT || minor == BGP_NOTIFY_MINOR_CEASE_RESET)
        && length as usize > BGP_NOTIFICATION_SIZE
    {
        let shutdown_comm_length = get_u8(dat, tptr)?;
        // An 8-bit variable in the original, which a message of 255 bytes
        // takes back to 0.
        let mut remainder_offset: u8 = 0;
        if u32::from(shutdown_comm_length) > length - (BGP_NOTIFICATION_SIZE as u32 + 1) {
            nd_print!(ndo, ", invalid Shutdown Communication length")?;
        } else if shutdown_comm_length == 0 {
            nd_print!(ndo, ", empty Shutdown Communication")?;
            remainder_offset = 1;
        } else {
            nd_print!(
                ndo,
                ", Shutdown Communication (length: {shutdown_comm_length}): \""
            )?;
            nd_printn_get(ndo, dat, tptr + 1, shutdown_comm_length.into())?;
            nd_print!(ndo, "\"")?;
            remainder_offset = shutdown_comm_length.wrapping_add(1);
        }
        // Trailing data as a dump.
        let rest = length - (u32::from(remainder_offset) + BGP_NOTIFICATION_SIZE as u32);
        if rest > 0 {
            nd_print!(ndo, ", Data: (length: {rest})")?;
            let data = after(dat, tptr + usize::from(remainder_offset));
            hex_print(ndo, "\n\t\t", data, rest)?;
        }
    }
    Ok(())
}

/// Prints a ROUTE-REFRESH message of `length` bytes. print-bgp.c,
/// bgp_route_refresh_print.
fn bgp_route_refresh_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<(), Goto> {
    tcheck(dat, 0, BGP_ROUTE_REFRESH_SIZE)?;
    if (length as usize) < BGP_ROUTE_REFRESH_SIZE {
        return Ok(());
    }
    let afi = get_be_u16(dat, BGP_ROUTE_REFRESH_AFI)?;
    let safi = get_u8(dat, BGP_ROUTE_REFRESH_SAFI)?;
    nd_print!(ndo, "\n\t  {}", afi_safi(afi, safi))?;
    if ndo.vflag > 1 {
        tcheck(dat, 0, length as usize)?;
        print_unknown_data(ndo, dat, 0, "\n\t  ", length)?;
    }
    Ok(())
}

/// Prints a message of `length` bytes. Returns false after a cut header,
/// which ends the printing of the segment. print-bgp.c, bgp_pdu_print.
fn bgp_pdu_print(ndo: &mut Netdissect, dat: &[u8], length: u32) -> Result<bool, Stop> {
    if !ttest_len(dat, 0, BGP_SIZE) {
        nd_print_trunc(ndo)?;
        return Ok(false);
    }
    let bgp_type = get_u8(dat, BGP_TYPE)?;
    let name = tok2str(BGP_MSG_VALUES, bgp_type).unwrap_or("Unknown");
    nd_print!(ndo, "\n\t{name} Message ({bgp_type}), length: {length}")?;
    match bgp_type {
        BGP_OPEN => trunc_here(ndo, |ndo| bgp_open_print(ndo, dat, length))?,
        BGP_UPDATE => trunc_here(ndo, |ndo| bgp_update_print(ndo, dat, length))?,
        BGP_NOTIFICATION => trunc_here(ndo, |ndo| bgp_notification_print(ndo, dat, length))?,
        BGP_KEEPALIVE => {}
        BGP_ROUTE_REFRESH => trunc_here(ndo, |ndo| bgp_route_refresh_print(ndo, dat, length))?,
        _ => {
            if !ttest_len(dat, 0, length as usize) {
                nd_print_trunc(ndo)?;
                return Ok(false);
            }
            nd_print!(ndo, "\n\t  no Message {bgp_type} decoder")?;
            print_unknown_data(ndo, dat, 0, "\n\t  ", length)?;
        }
    }
    Ok(true)
}

/// Prints the BGP messages of a TCP segment with -v, each one found by its
/// marker. Bytes before a marker show as a cut. print-bgp.c, bgp_print.
pub fn bgp_print(ndo: &mut Netdissect, dat: &[u8], _length: u32) -> PrintResult {
    ndo.protocol = "bgp";
    nd_print!(ndo, ": BGP")?;
    if ndo.vflag < 1 {
        return Ok(());
    }
    let mut p = 0;
    let mut start = 0;
    while p < dat.len() {
        if get_u8(dat, p)? != 0xff {
            p += 1;
            continue;
        }
        let Ok(marker) = get_bytes(dat, p, BGP_MARKER.len()) else {
            break;
        };
        if marker != BGP_MARKER {
            p += 1;
            continue;
        }

        // A BGP header.
        let bgp = after(dat, p);
        if !ttest_len(bgp, 0, BGP_SIZE) {
            return nd_print_trunc(ndo);
        }
        if start != p {
            nd_print_trunc(ndo)?;
        }
        let hlen = get_be_u16(bgp, BGP_LEN)?;
        if usize::from(hlen) < BGP_SIZE {
            nd_print!(ndo, "\nmessage length {hlen} < {BGP_SIZE}")?;
            nd_print_invalid(ndo)?;
            break;
        }
        if ttest_len(bgp, 0, hlen.into()) {
            if !bgp_pdu_print(ndo, bgp, hlen.into())? {
                return Ok(());
            }
            p += usize::from(hlen);
            start = p;
        } else {
            let bgp_type = get_u8(bgp, BGP_TYPE)?;
            let name = tok2str(BGP_MSG_VALUES, bgp_type).unwrap_or("Unknown Message Type");
            nd_print!(ndo, "\n[|BGP {name}]")?;
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_table_values, read, rust_constants, values};

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-bgp.c");
        let defines = c_defines(&source);
        for (name, value) in rust_constants(include_str!("print_bgp.rs")) {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        for (table, name) in [
            (values(BGP_MSG_VALUES), "bgp_msg_values"),
            (values(BGP_ATTR_VALUES), "bgp_attr_values"),
            (
                values(BGP_AS_PATH_SEGMENT_OPEN_VALUES),
                "bgp_as_path_segment_open_values",
            ),
            (
                values(BGP_AS_PATH_SEGMENT_CLOSE_VALUES),
                "bgp_as_path_segment_close_values",
            ),
            (values(BGP_OPT_VALUES), "bgp_opt_values"),
            (values(BGP_CAPCODE_VALUES), "bgp_capcode_values"),
            (values(BGP_NOTIFY_MAJOR_VALUES), "bgp_notify_major_values"),
            (
                values(BGP_NOTIFY_MINOR_CEASE_VALUES),
                "bgp_notify_minor_cease_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_MSG_VALUES),
                "bgp_notify_minor_msg_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_OPEN_VALUES),
                "bgp_notify_minor_open_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_UPDATE_VALUES),
                "bgp_notify_minor_update_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_FSM_VALUES),
                "bgp_notify_minor_fsm_values",
            ),
            (
                values(BGP_NOTIFY_MINOR_CAP_VALUES),
                "bgp_notify_minor_cap_values",
            ),
            (values(BGP_ORIGIN_VALUES), "bgp_origin_values"),
            (values(BGP_SAFI_VALUES), "bgp_safi_values"),
            (values(BGP_ADD_PATH_RECVSEND), "bgp_add_path_recvsend"),
            (
                values(BGP_MULTICAST_VPN_ROUTE_TYPE_VALUES),
                "bgp_multicast_vpn_route_type_values",
            ),
            (values(BGP_PMSI_TUNNEL_VALUES), "bgp_pmsi_tunnel_values"),
            (values(BGP_PMSI_FLAG_VALUES), "bgp_pmsi_flag_values"),
            (values(BGP_AIGP_VALUES), "bgp_aigp_values"),
            (
                values(BGP_EXTD_COMM_FLAG_VALUES),
                "bgp_extd_comm_flag_values",
            ),
            (
                values(BGP_EXTD_COMM_SUBTYPE_VALUES),
                "bgp_extd_comm_subtype_values",
            ),
            (
                values(BGP_EXTD_COMM_ENCAP_TUNNEL_VALUES),
                "bgp_extd_comm_encap_tunnel_values",
            ),
            (
                values(BGP_EXTD_COMM_OSPF_RTYPE_VALUES),
                "bgp_extd_comm_ospf_rtype_values",
            ),
        ] {
            assert_eq!(table, c_table_values(&source, name, &defines), "{name}");
        }
    }

    /// The output of bgp_print with -n and the given -v and -b.
    fn bgp(bp: &[u8], vflag: u32, bflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            ndo.bflag = bflag;
            if let Err(Stop::Truncated) = bgp_print(&mut ndo, bp, bp.len() as u32) {
                nd_print_trunc(&mut ndo).expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// A message with the header.
    fn message(bgp_type: u8, body: &[u8]) -> Vec<u8> {
        let mut bp = BGP_MARKER.to_vec();
        bp.extend_from_slice(&((BGP_SIZE + body.len()) as u16).to_be_bytes());
        bp.push(bgp_type);
        bp.extend_from_slice(body);
        bp
    }

    /// An UPDATE message with withdrawn routes, attributes and routes.
    fn update(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
        let mut body = (withdrawn.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(withdrawn);
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend_from_slice(attrs);
        body.extend_from_slice(nlri);
        message(BGP_UPDATE, &body)
    }

    #[test]
    fn keepalive_and_the_level_of_detail() {
        let bp = message(BGP_KEEPALIVE, &[]);
        assert_eq!(bgp(&bp, 0, 0), ": BGP");
        assert_eq!(bgp(&bp, 1, 0), ": BGP\n\tKeepalive Message (4), length: 19");
    }

    #[test]
    fn markers_in_the_segment() {
        // Bytes before a marker are a cut message.
        let mut bp = vec![1, 0xff, 2];
        bp.extend(message(BGP_KEEPALIVE, &[]));
        assert_eq!(
            bgp(&bp, 1, 0),
            ": BGP [|bgp]\n\tKeepalive Message (4), length: 19"
        );
        let mut bp = message(BGP_KEEPALIVE, &[]);
        bp[17] = 18;
        assert_eq!(bgp(&bp, 1, 0), ": BGP\nmessage length 18 < 19 (invalid)");
        bp[17] = 40;
        assert_eq!(bgp(&bp, 1, 0), ": BGP\n[|BGP Keepalive]");
        assert_eq!(bgp(&bp[..18], 1, 0), ": BGP [|bgp]");
        let bp = message(9, &[0xab]);
        assert_eq!(
            bgp(&bp, 1, 0),
            ": BGP\n\tUnknown Message (9), length: 20\n\t  no Message 9 decoder\
             \n\t  0x0000:  ffff ffff ffff ffff ffff ffff ffff ffff\n\t  0x0010:  0014 09ab"
        );
    }

    #[test]
    fn update_with_attributes() {
        // bgp-large-community.out.
        let attrs = [
            &[0x40, BGPTYPE_ORIGIN, 1, 0][..],
            &[0x40, BGPTYPE_AS_PATH, 6, BGP_AS_SEQUENCE, 1, 0, 1, 0, 0],
            &[0x40, BGPTYPE_NEXT_HOP, 4, 192, 0, 2, 2],
            &[
                0xc0,
                BGPTYPE_LARGE_COMMUNITY,
                24,
                0,
                0,
                0xff,
                0xff,
                0,
                0,
                0,
                1,
                0,
                0,
                0,
                1,
            ],
            &[0xff; 12],
        ]
        .concat();
        let bp = update(&[], &attrs, &[32, 203, 0, 113, 16]);
        let expected = ": BGP\n\tUpdate Message (2), length: 75\
            \n\t  Origin (1), length: 1, Flags [T]: IGP\
            \n\t  AS Path (2), length: 6, Flags [T]: 65536 \
            \n\t  Next Hop (3), length: 4, Flags [T]: 192.0.2.2\
            \n\t  Large Community (32), length: 24, Flags [OT]: \
            \n\t    65535:1:1, 4294967295:4294967295:4294967295\
            \n\t  Updated routes:\n\t    203.0.113.16/32";
        assert_eq!(bgp(&bp, 1, 0), expected);
        // -b prints the AS number with a dot.
        assert!(bgp(&bp, 1, 1).contains("Flags [T]: 1.0 \n"));
        assert_eq!(
            bgp(&update(&[], &[], &[]), 1, 0),
            ": BGP\n\tUpdate Message (2), length: 23\n\t  End-of-Rib Marker (empty NLRI)"
        );
    }

    #[test]
    fn as_paths_of_two_and_four_bytes() {
        // A set and a sequence of 2-byte numbers add up to the length.
        let attrs = [
            0x40,
            BGPTYPE_AS_PATH,
            8,
            BGP_AS_SET,
            1,
            0,
            1,
            BGP_AS_SEQUENCE,
            1,
            0,
            2,
        ];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [T]: { 1 }2 "), "{text}");
        let attrs = [0x40, BGPTYPE_AS4_PATH, 6, BGP_CONFED_AS_SET, 1, 0, 0, 0, 7];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [T]: ({ 7 })"), "{text}");
        let attrs = [0x40, BGPTYPE_AS_PATH, 3, 0, 0, 0];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [T]: invalid len"), "{text}");
    }

    #[test]
    fn withdrawn_routes_with_path_identifiers() {
        // bgp-addpath.out. The original prints the end of the RIB after
        // the routes too, since it counts the withdrawn length down.
        let withdrawn = [0, 0, 0, 20, 24, 8, 2, 0, 0, 0, 0, 21, 24, 8, 2, 1];
        assert!(check_add_path(&withdrawn, 16, 32));
        assert_eq!(
            bgp(&update(&withdrawn, &[], &[]), 1, 0),
            ": BGP\n\tUpdate Message (2), length: 39\n\t  Withdrawn routes:\
             \n\t    8.2.0.0/24   Path Id: 20\n\t    8.2.1.0/24   Path Id: 21\
             \n\t  End-of-Rib Marker (empty NLRI)"
        );
        assert!(!check_add_path(&[24, 8, 2, 0, 24, 8, 2, 1], 8, 32));
        // Too short for path identifiers.
        let text = bgp(&update(&[], &[], &[40, 1]), 1, 0);
        assert!(
            text.ends_with("Updated routes:\n\t    (illegal prefix length)"),
            "{text}"
        );
    }

    #[test]
    fn prefixes_are_masked() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        assert_eq!(
            decode_prefix4(&ndo, &[20, 10, 255, 255], 4).expect("decoded"),
            Decoded::Prefix("10.255.240.0/20".to_string(), 4)
        );
        assert_eq!(
            decode_prefix4(&ndo, &[33], 5).expect("decoded"),
            Decoded::Illegal
        );
        assert_eq!(
            decode_prefix4(&ndo, &[24, 1, 2, 3], 2).expect("decoded"),
            Decoded::Short
        );
        assert_eq!(
            decode_prefix4(&ndo, &[], 0).expect("decoded"),
            Decoded::Short
        );
        assert!(decode_prefix4(&ndo, &[24, 1], 4).is_err());
    }

    #[test]
    fn attribute_sets_and_unknown_attributes() {
        let attrs = [
            &[0xc0, BGPTYPE_ATTR_SET, 8, 0, 0, 0xfd, 0xe8][..],
            &[0x40, BGPTYPE_ORIGIN, 1, 2],
            &[0x8f, 99, 2, 0xab, 0xcd],
        ]
        .concat();
        assert_eq!(
            bgp(&update(&[], &attrs, &[]), 1, 0),
            ": BGP\n\tUpdate Message (2), length: 39\
             \n\t  Attribute Set (128), length: 8, Flags [OT]: \
             \n\t    Origin AS: 65000\
             \n\t      Origin (1), length: 1, Flags [T]: Incomplete\
             \n\t  Unknown Attribute (99), length: 2, Flags [O+f]: \
             \n\t    no Attribute 99 decoder\n\t    0x0000:  abcd"
        );
        // Each level of nesting adds an attribute set.
        let mut inner = vec![0x40, BGPTYPE_ORIGIN, 1, 0];
        for _ in 0..=ATTR_SET_MAX_LEVEL {
            let mut set = vec![0xc0, BGPTYPE_ATTR_SET, (inner.len() + 4) as u8, 0, 0, 0, 1];
            set.extend(inner);
            inner = set;
        }
        let text = bgp(&update(&[], &inner, &[]), 1, 0);
        assert!(
            text.ends_with(": (too many nested levels, not recursing)"),
            "{text}"
        );
    }

    #[test]
    fn communities() {
        let attrs = [
            0xc0,
            BGPTYPE_COMMUNITIES,
            12,
            0,
            1,
            0,
            2,
            0xff,
            0xff,
            0xff,
            0x01,
            0,
            3,
            0,
            4,
        ];
        let text = bgp(&update(&[], &attrs, &[]), 1, 0);
        assert!(text.ends_with("Flags [OT]: 1:2,  NO_EXPORT3:4"), "{text}");
    }

    #[test]
    fn open_with_capabilities() {
        let caps = [
            &[BGP_CAPCODE_MP, 4, 0, 1, 0, 1][..],
            &[BGP_CAPCODE_AS_NEW, 4, 0, 1, 0, 0],
            &[BGP_CAPCODE_ADD_PATH, 4, 0, 1, 1, 5],
            &[BGP_CAPCODE_RESTART, 6, 0x80, 0x78, 0, 1, 1, 0x80],
        ]
        .concat();
        let mut body = vec![4, 0x5b, 0xa0, 0, 180, 0, 0, 1, 1];
        body.push(caps.len() as u8 + 2);
        body.extend([BGP_OPT_CAP, caps.len() as u8]);
        body.extend(caps);
        assert_eq!(
            bgp(&message(BGP_OPEN, &body), 1, 1),
            ": BGP\n\tOpen Message (1), length: 57\
             \n\t  Version 4, my AS 23456, Holdtime 180s, ID 0.0.1.1\
             \n\t  Optional parameters, length: 28\
             \n\t    Option Capabilities Advertisement (2), length: 26\
             \n\t      Multiprotocol Extensions (1), length: 4\
             \n\t\tAFI IPv4 (1), SAFI Unicast (1)\
             \n\t      32-Bit AS Number (65), length: 4\n\t\t 4 Byte AS 1.0\
             \n\t      Multiple Paths (69), length: 4\
             \n\t\tAFI IPv4 (1), SAFI Unicast (1), Send/Receive: Bogus (0x05)\
             \n\t      Graceful Restart (64), length: 6\
             \n\t\tRestart Flags: [R], Restart Time 120s\
             \n\t\t  AFI IPv4 (1), SAFI Unicast (1), Forwarding state preserved: yes"
        );
    }

    #[test]
    fn notifications() {
        let text = bgp(&message(BGP_NOTIFICATION, &[5, 1]), 1, 0);
        assert!(
            text.ends_with(", Finite State Machine Error (5) subcode In OpenSent State (1)"),
            "{text}"
        );
        // bgp-shutdown-communication.out, with trailing data.
        let body = [&[6, 2, 4][..], b"test", &[0xab, 0xcd]].concat();
        assert_eq!(
            bgp(&message(BGP_NOTIFICATION, &body), 1, 0),
            ": BGP\n\tNotification Message (3), length: 28, Cease (6), subcode \
             Administrative Shutdown (2), Shutdown Communication (length: 4): \"test\", \
             Data: (length: 2)\n\t\t0x0000:  abcd"
        );
        let body = [&[6, 4, 200][..], b"test"].concat();
        let text = bgp(&message(BGP_NOTIFICATION, &body), 1, 0);
        assert!(
            text.ends_with(
                "invalid Shutdown Communication length, Data: (length: 5)\
                 \n\t\t0x0000:  c874 6573 74"
            ),
            "{text}"
        );
        let body = [6, 1, 0, 1, 1, 0, 0, 0, 100];
        let text = bgp(&message(BGP_NOTIFICATION, &body), 1, 0);
        assert!(
            text.ends_with("(1), AFI IPv4 (1), SAFI Unicast (1), Max Prefixes: 100"),
            "{text}"
        );
    }

    #[test]
    fn route_refresh() {
        let bp = message(BGP_ROUTE_REFRESH, &[0, 2, 0, 128]);
        assert_eq!(
            bgp(&bp, 1, 0),
            ": BGP\n\tRoute Refresh Message (5), length: 23\
             \n\t  AFI IPv6 (2), SAFI labeled VPN Unicast (128)"
        );
        assert_eq!(
            bgp(&message(BGP_ROUTE_REFRESH, &[0, 2]), 1, 0),
            ": BGP\n\tRoute Refresh Message (5), length: 21 [|bgp]"
        );
    }

    /// A Netdissect for the decoders that only read the flags.
    fn with_flags<T>(bflag: u32, f: impl FnOnce(&Netdissect) -> T) -> T {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        ndo.bflag = bflag;
        f(&ndo)
    }

    #[test]
    fn route_distinguishers() {
        let rd = |bflag, bytes: &[u8]| with_flags(bflag, |ndo| bgp_vpn_rd_print(ndo, bytes));
        assert_eq!(
            rd(0, &[0, 0, 0, 100, 0, 0, 0, 1]).unwrap(),
            "100:1 (= 0.0.0.1)"
        );
        assert_eq!(rd(0, &[0, 1, 192, 0, 2, 1, 0, 7]).unwrap(), "192.0.2.1:7");
        assert_eq!(
            rd(0, &[0, 2, 0, 1, 0, 2, 0, 9]).unwrap(),
            "65538:9 (0.1.0.2:9)"
        );
        assert_eq!(
            rd(1, &[0, 2, 0, 1, 0, 2, 0, 9]).unwrap(),
            "1.2:9 (0.1.0.2:9)"
        );
        assert_eq!(rd(0, &[0, 3]).unwrap(), "unknown RD format");
        assert!(rd(0, &[0, 0, 0, 100]).is_err());
    }

    #[test]
    fn route_target_prefixes() {
        let rt = |bytes: [u8; 8], plen| with_flags(0, |ndo| bgp_rt_prefix_print(ndo, bytes, plen));
        assert_eq!(rt([0; 8], 0), "route-target: 0:0/0");
        assert_eq!(
            rt([0x12, 0, 0, 0, 0, 0, 0, 0], 8),
            "route-target: partial-type: (12/8)"
        );
        assert_eq!(
            rt([0, 2, 0, 100, 0, 0, 0, 5], 64),
            "route-target: 100:5/64 (0002 0064 0000 0005)"
        );
        assert_eq!(
            rt([1, 2, 192, 0, 2, 1, 0, 7], 64),
            "route-target: 192.0.2.1:7/64 (0102 c000 0201 0007)"
        );
        assert_eq!(
            rt([9, 0x99, 0, 0, 0, 0, 0, 0], 16),
            "route target: unknown-type(0999) (0999/16)"
        );
    }

    #[test]
    fn route_target_prefix_lengths() {
        // The text and the advance, or None when the packet is cut.
        let info = |bytes: &[u8]| {
            let mut out = Vec::new();
            let result = decode_rt_routing_info(&mut Netdissect::new(&mut out), bytes);
            let advance = match result {
                Ok(advance) => Some(advance),
                Err(Stop::Truncated) => None,
                Err(_) => panic!("not a truncation"),
            };
            (String::from_utf8(out).expect("text"), advance)
        };
        let illegal = "\n\t      (illegal prefix length)".to_string();
        // Below 32 the length is illegal before the origin AS is read,
        // above 96 only after it.
        assert_eq!(info(&[31]), (illegal.clone(), Some(None)));
        assert_eq!(info(&[97, 0, 0, 0, 1]), (illegal, Some(None)));
        assert_eq!(info(&[97, 0, 0, 0]), (String::new(), None));
        assert_eq!(
            info(&[32, 0, 0, 0, 1]),
            (
                "\n\t      origin AS: 1, route-target: 0:0/0".to_string(),
                Some(Some(5))
            )
        );
    }

    #[test]
    fn nsap_addresses() {
        assert_eq!(isonsap_string(&[0x49, 0, 1, 2, 3]), "49.0001.0203");
        assert_eq!(isonsap_string(&[]), "isonsap_string: illegal length");
        assert_eq!(isonsap_string(&[0; 21]), "isonsap_string: illegal length");
    }

    #[test]
    fn layer2_vpn_routes() {
        let l2 = |bytes: &[u8]| with_flags(0, |ndo| decode_labeled_vpn_l2(ndo, bytes));
        let rd = [0, 0, 0, 100, 0, 0, 0, 1];
        let ad = [&[0, 12][..], &rd, &[10, 0, 0, 1]].concat();
        let (text, advance) = l2(&ad).unwrap();
        assert_eq!(text, "RD: 100:1 (= 0.0.0.1), BGPNH: 10.0.0.1");
        assert_eq!(advance, 14);
        assert!(matches!(l2(&[0, 13]), Err(Goto::Trunc)));

        // The value of the unknown TLV 7 is read as the next TLV, and the
        // length left does not count the headers of the TLVs.
        let old = [
            &[0, 19][..],
            &rd,
            &[0, 5, 0, 1, 0, 1, 1],
            &[7, 0, 8],
            &[1, 0, 16, 0xab, 0xcd],
        ]
        .concat();
        let (text, advance) = l2(&old).unwrap();
        assert_eq!(
            text,
            "RD: 100:1 (= 0.0.0.1), CE-ID: 5, Label-Block Offset: 1, Label Base 16\
             \n\t\tunknown TLV #7, length: 8\
             \n\t\tcircuit status vector (1) length: 16: 0xabcd\
             \n\t\tran past the end"
        );
        assert_eq!(advance, 21);
    }

    #[test]
    fn route_buffer_is_cut_like_snprintf() {
        let mut buf = RouteBuf::new();
        buf.push(&"a".repeat(510));
        assert!(!buf.is_full());
        buf.push("bcd");
        assert!(buf.is_full());
        buf.push("e");
        assert_eq!(buf.text.len(), 511);
        assert!(buf.text.ends_with("ab"));
    }

    #[test]
    fn multicast_vpn_routes() {
        let mvpn = |bytes: &[u8]| with_flags(0, |ndo| decode_multicast_vpn(ndo, bytes));
        let rd = [0, 0, 0, 100, 0, 0, 0, 1];
        let intra = [&[1, 12][..], &rd, &[10, 0, 0, 1]].concat();
        assert_eq!(
            mvpn(&intra).unwrap(),
            (
                "Route-Type: Intra-AS I-PMSI (1), length: 12, RD: 100:1 (= 0.0.0.1), \
                 Originator 10.0.0.1"
                    .to_string(),
                14
            )
        );
        let join = [
            &[7, 22][..],
            &rd,
            &[0, 0, 0, 1],
            &[32, 10, 0, 0, 2, 32, 232, 1, 1, 1],
        ]
        .concat();
        assert_eq!(
            mvpn(&join).unwrap().0,
            "Route-Type: Source Tree Join (7), length: 22, RD: 100:1 (= 0.0.0.1), \
             Source-AS 1, Source 10.0.0.2, Group 232.1.1.1"
        );
        // The originator of an S-PMSI route is read where the source
        // starts.
        let s_pmsi = [&[3, 6][..], &rd, &[0, 0, 4, 10, 0, 0, 3]].concat();
        assert_eq!(
            mvpn(&s_pmsi).unwrap().0,
            "Route-Type: S-PMSI (3), length: 6, RD: 100:1 (= 0.0.0.1), \
             Originator 0.0.4.10"
        );
        assert!(matches!(
            mvpn(&[1, 7, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(Goto::Trunc)
        ));
        assert_eq!(
            mvpn(&[9, 0]).unwrap(),
            ("Route-Type: Unknown (9), length: 0".to_string(), 2)
        );
    }

    /// The output of bgp_attr_print with -n for `len` bytes of an attribute
    /// in `value`, with ` [cut]` where the attribute is cut and the reason
    /// where the whole packet stops.
    fn attr(atype: u8, value: &[u8], len: u32, vflag: u32) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = vflag;
            match bgp_attr_print(&mut ndo, atype, value, len, 0) {
                Ok(true) => {}
                Ok(false) => nd_print!(ndo, " [cut]").expect("printed"),
                Err(stop) => nd_print!(ndo, " [{stop:?}]").expect("printed"),
            }
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn extended_communities() {
        let value = [
            &[0x00, 0x02, 0, 100, 192, 0, 2, 1][..],
            &[0x01, 0x02, 192, 0, 2, 1, 0, 7],
            &[0x02, 0x02, 0, 1, 0, 0, 0, 5],
            // 1000000.0 in single precision.
            &[0x40, 0x04, 0, 0, 0x49, 0x74, 0x24, 0x00],
            &[0x03, 0x06, 0, 0, 0, 1, BGP_OSPF_RTYPE_EXT, 1],
            &[0x03, 0x06, 0, 0, 0, 1, 9, 0],
            &[0x80, 0x0a, 4, 1, 0x05, 0xdc, 0, 0],
            &[0x03, 0x0c, 0, 0, 0, 0, 0, 8],
            &[0x00, 0x09, 0xfd, 0xe8, 0, 0, 0, 0],
            &[0x00, 0xff, 1, 2, 3, 4, 5, 6],
        ]
        .concat();
        assert_eq!(
            attr(BGPTYPE_EXTD_COMMUNITIES, &value, value.len() as u32, 1),
            "\n\t    target (0x0002), Flags [none]: 100:3221225985 (= 192.0.2.1)\
             \n\t    target (0x0102), Flags [none]: 192.0.2.1:7\
             \n\t    target (0x0202), Flags [none]: 65536:5\
             \n\t    link-BW (0x4004), Flags [non-transitive]: bandwidth: 8.000 Mbps\
             \n\t    ospf-route-type (0x0306), Flags [none]: area:0.0.0.1, router-type:External, metric-type:E2E1\
             \n\t    ospf-route-type (0x0306), Flags [none]: area:0.0.0.1, router-type:unknown (0x09), metric-type:\
             \n\t    layer2-info (0x800a), Flags [vendor-specific]: Ethernet (VLAN) Tagged Mode Control Flags [0x01]:MTU 1500\
             \n\t    encapsulation (0x030c), Flags [none]: Tunnel type: VXLAN\
             \n\t    source-AS (0x0009), Flags [none]: AS 65000\
             \n\t    unknown extd community typecode (0x00ff), Flags [none]: 010203040506"
        );
        assert_eq!(attr(BGPTYPE_EXTD_COMMUNITIES, &[0; 7], 7, 1), "invalid len");
        assert_eq!(
            attr(BGPTYPE_EXTD_COMMUNITIES, &value[..5], 8, 1),
            "\n\t    target (0x0002), Flags [none] [cut]"
        );
    }

    #[test]
    fn pmsi_tunnels() {
        let pim_sm = [
            1,
            BGP_PMSI_TUNNEL_PIM_SM,
            0,
            6,
            0x41,
            192,
            0,
            2,
            1,
            232,
            0,
            0,
            1,
        ];
        assert_eq!(
            attr(BGPTYPE_PMSI_TUNNEL, &pim_sm, 13, 1),
            "\n\t    Tunnel-type PIM-SM Tree (4), Flags [Leaf Information required], MPLS Label 100\
             \n\t      Sender 192.0.2.1, P-Group 232.0.0.1"
        );
        let ldp = [
            0,
            BGP_PMSI_TUNNEL_LDP_P2MP,
            0,
            0,
            0x10,
            192,
            0,
            2,
            1,
            0,
            0,
            0,
            42,
        ];
        assert_eq!(
            attr(BGPTYPE_PMSI_TUNNEL, &ldp, 13, 1),
            "\n\t    Tunnel-type LDP P2MP LSP (2), Flags [none], MPLS Label 1\
             \n\t      Root-Node 192.0.2.1, LSP-ID 0x0000002a"
        );
        let unknown = [0, 9, 0, 0, 0, 0xab, 0xcd];
        assert_eq!(
            attr(BGPTYPE_PMSI_TUNNEL, &unknown, 7, 1),
            "\n\t    Tunnel-type Unknown (9), Flags [none], MPLS Label 0\n\t      0x0000:  abcd"
        );
        assert_eq!(attr(BGPTYPE_PMSI_TUNNEL, &unknown, 4, 1), " [cut]");
        assert_eq!(attr(BGPTYPE_PMSI_TUNNEL, &unknown[..4], 7, 1), " [cut]");
        // A cut address stops the packet, like the GET macros of the original.
        assert_eq!(
            attr(BGPTYPE_PMSI_TUNNEL, &pim_sm[..11], 13, 1),
            "\n\t    Tunnel-type PIM-SM Tree (4), Flags [Leaf Information required], MPLS Label 100 [Truncated]"
        );
    }

    #[test]
    fn aigp_tlvs() {
        let metric = [1, 0, 11, 0, 0, 0, 0, 0, 0, 1, 0];
        // Fewer than 3 bytes after the TLVs are left out.
        let value = [&metric[..], &[2, 0, 5, 0xab, 0xcd], &[0xff, 0xff]].concat();
        assert_eq!(
            attr(BGPTYPE_AIGP, &value, value.len() as u32, 1),
            "\n\t    AIGP TLV (1), length 11, metric 256\
             \n\t    Unknown TLV (2), length 5\n\t      0x0000:  abcd"
        );
        assert_eq!(
            attr(BGPTYPE_AIGP, &[1, 0, 2], 3, 1),
            "\n\t    AIGP TLV (1), length 2 [cut]"
        );
        assert_eq!(
            attr(BGPTYPE_AIGP, &metric, 10, 1),
            "\n\t    AIGP TLV (1), length 11 [cut]"
        );
        let short = [1, 0, 10, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            attr(BGPTYPE_AIGP, &short, 10, 1),
            "\n\t    AIGP TLV (1), length 10 [cut]"
        );
    }

    #[test]
    fn multiprotocol_attributes() {
        let eor = update(&[], &[0x80, BGPTYPE_MP_UNREACH_NLRI, 3, 0, 1, 1], &[]);
        assert_eq!(
            bgp(&eor, 1, 0),
            ": BGP\n\tUpdate Message (2), length: 29\
             \n\t  Multi-Protocol Unreach NLRI (15), length: 3, Flags [O]: \
             \n\t    AFI: IPv4 (1), SAFI: Unicast (1)\
             \n\t      End-of-Rib Marker (empty NLRI)"
        );

        let reach = [
            &[0x80, BGPTYPE_MP_REACH_NLRI, 17, 0, 2, 1, 3, 1, 2, 3, 0][..],
            &[64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0],
        ]
        .concat();
        assert_eq!(
            bgp(&update(&[], &reach, &[]), 1, 0),
            ": BGP\n\tUpdate Message (2), length: 43\
             \n\t  Multi-Protocol Reach NLRI (14), length: 17, Flags [O]: \
             \n\t    AFI: IPv6 (2), SAFI: Unicast (1)\
             \n\t    nexthop: invalid len, nh-length: 3, no SNPA\
             \n\t      2001:db8::/64"
        );

        // An unknown family is dumped up to -v.
        let unknown = update(&[], &[0x80, BGPTYPE_MP_REACH_NLRI, 4, 0, 1, 99, 0], &[]);
        assert_eq!(
            bgp(&unknown, 1, 0),
            ": BGP\n\tUpdate Message (2), length: 30\
             \n\t  Multi-Protocol Reach NLRI (14), length: 4, Flags [O]: \
             \n\t    AFI: IPv4 (1), SAFI: Unknown SAFI (99)\
             \n\t    no AFI 1 / SAFI 99 decoder\
             \n\t    0x0000:  0001 6300"
        );
    }
}
