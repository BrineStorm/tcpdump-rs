// Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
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

//! ISAKMP with the payloads of IKEv1, and the UDP encapsulation of RFC 3948,
//! after print-isakmp.c.
//!
//! The printers of payloads work on offsets into the message, which starts
//! at the ISAKMP header and ends at the end of the captured data, the
//! `ndo_snapend` of the original. An offset may point past that end, like a
//! pointer of the original that is never read.

#![deny(clippy::indexing_slicing)]
// The names of the original, such as IKEv1_MAJOR_VERSION.
#![allow(non_upper_case_globals)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_array, get_be_u16, get_be_u32, get_bytes, get_u8};
use crate::ipproto::netdb_protoname;
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, nd_print, tcheck};
use crate::print_esp::{esp_decodesecret_print, esp_decrypt_buffer_by_ikev2_print, esp_print};
use crate::util_print::{ascii_or_dot, fn_print_char, nd_print_trunc};

pub const ISAKMP_VERS_MAJOR: u8 = 0xf0;
pub const ISAKMP_VERS_MAJOR_SHIFT: u8 = 4;
pub const ISAKMP_VERS_MINOR: u8 = 0x0f;
pub const ISAKMP_VERS_MINOR_SHIFT: u8 = 0;

pub const ISAKMP_NPTYPE_NONE: u8 = 0;
pub const ISAKMP_NPTYPE_SA: u8 = 1;
pub const ISAKMP_NPTYPE_P: u8 = 2;
pub const ISAKMP_NPTYPE_T: u8 = 3;
pub const ISAKMP_NPTYPE_KE: u8 = 4;
pub const ISAKMP_NPTYPE_ID: u8 = 5;
pub const ISAKMP_NPTYPE_CERT: u8 = 6;
pub const ISAKMP_NPTYPE_CR: u8 = 7;
pub const ISAKMP_NPTYPE_HASH: u8 = 8;
pub const ISAKMP_NPTYPE_SIG: u8 = 9;
pub const ISAKMP_NPTYPE_NONCE: u8 = 10;
pub const ISAKMP_NPTYPE_N: u8 = 11;
pub const ISAKMP_NPTYPE_D: u8 = 12;
pub const ISAKMP_NPTYPE_VID: u8 = 13;
pub const ISAKMP_NPTYPE_v2E: u8 = 46;

pub const IKEv1_MAJOR_VERSION: u8 = 1;
pub const IKEv2_MAJOR_VERSION: u8 = 2;

pub const ISAKMP_FLAG_E: u8 = 0x01;
pub const ISAKMP_FLAG_C: u8 = 0x02;
/// A flag that the printer shows only as a pair of empty brackets.
pub const ISAKMP_FLAG_extra: u8 = 0x04;
/// The initiator flag of IKEv2, `1 << 3` in the original.
const ISAKMP_FLAG_I: u8 = 1 << 3;
/// The version flag of IKEv2, `1 << 4` in the original.
const ISAKMP_FLAG_V: u8 = 1 << 4;
/// The response flag of IKEv2, `1 << 5` in the original.
const ISAKMP_FLAG_R: u8 = 1 << 5;

pub const IPSEC_DOI: u32 = 1;

pub const IPSECDOI_ID_IPV4_ADDR: u8 = 1;
pub const IPSECDOI_ID_FQDN: u8 = 2;
pub const IPSECDOI_ID_USER_FQDN: u8 = 3;
pub const IPSECDOI_ID_IPV4_ADDR_SUBNET: u8 = 4;
pub const IPSECDOI_ID_IPV6_ADDR: u8 = 5;
pub const IPSECDOI_ID_IPV6_ADDR_SUBNET: u8 = 6;
pub const IPSECDOI_ID_IPV4_ADDR_RANGE: u8 = 7;
pub const IPSECDOI_ID_IPV6_ADDR_RANGE: u8 = 8;

pub const IPSECDOI_NTYPE_RESPONDER_LIFETIME: u16 = 24576;
pub const IPSECDOI_NTYPE_REPLAY_STATUS: u16 = 24577;

pub const MAXINITIATORS: usize = 20;

/// The transform types of IKEv2, enum ikev2_t_type.
pub const IV2_T_ENCR: u8 = 1;
pub const IV2_T_PRF: u8 = 2;
pub const IV2_T_INTEG: u8 = 3;
pub const IV2_T_DH: u8 = 4;
pub const IV2_T_ESN: u8 = 5;

/// The identification types of IKEv2, enum ikev2_id_type.
pub const ID_IPV4_ADDR: u8 = 1;
pub const ID_FQDN: u8 = 2;
pub const ID_RFC822_ADDR: u8 = 3;
pub const ID_IPV6_ADDR: u8 = 5;
pub const ID_DER_ASN1_DN: u8 = 9;
pub const ID_DER_ASN1_GN: u8 = 10;
pub const ID_KEY_ID: u8 = 11;

/// The notify message type of IKEv2 whose data is shown in part.
pub const IV2_NOTIFY_COOKIE: u16 = 16390;

/// The length of the ISAKMP header, struct isakmp.
const ISAKMP_LEN: usize = 28;
/// The offsets of the fields of struct isakmp.
const I_CK: usize = 0;
const R_CK: usize = 8;
const NP: usize = 16;
const VERS: usize = 17;
const ETYPE: usize = 18;
const FLAGS: usize = 19;
const MSGID: usize = 20;
const LEN: usize = 24;
/// The length of the cookies.
const COOKIE_LEN: usize = 8;

/// The length of the generic payload header, struct isakmp_gen. The next
/// payload type is its first byte and the payload length its last two.
const GEN_LEN: usize = 4;
const GEN_ITEM_LEN: usize = 2;
/// The byte of the generic header whose top bit is the critical flag of
/// IKEv2.
const GEN_CRITICAL: usize = 1;

/// The length of struct ikev2_p, ikev2_t, ikev2_ke, ikev2_id, ikev2_n and
/// ikev2_auth. Each is the generic header and four more bytes.
const V2_PL_LEN: usize = 8;

/// The lengths of struct ikev1_pl_sa, ikev1_pl_p, ikev1_pl_t, ikev1_pl_id,
/// ikev1_pl_cert, ikev1_pl_n and ikev1_pl_d.
const PL_SA_LEN: usize = 12;
const PL_P_LEN: usize = 8;
const PL_T_LEN: usize = 8;
const PL_ID_LEN: usize = 8;
const PL_CERT_LEN: usize = 6;
const PL_N_LEN: usize = 12;
const PL_D_LEN: usize = 12;

/// The names of the protocol IDs, protoidstr.
const PROTOIDSTR: &[Option<&str>] = &[
    None,
    Some("isakmp"),
    Some("ipsec-ah"),
    Some("ipsec-esp"),
    Some("ipcomp"),
];

/// The names of the payload types, npstr.
const NPSTR: &[Option<&str>] = &[
    Some("none"),
    Some("sa"),
    Some("p"),
    Some("t"),
    Some("ke"),
    Some("id"),
    Some("cert"),
    Some("cr"),
    Some("hash"),
    Some("sig"),
    Some("nonce"),
    Some("n"),
    Some("d"),
    Some("vid"),
    Some("pay14"),
    Some("pay15"),
    Some("pay16"),
    Some("pay17"),
    Some("pay18"),
    Some("pay19"),
    Some("pay20"),
    Some("pay21"),
    Some("pay22"),
    Some("pay23"),
    Some("pay24"),
    Some("pay25"),
    Some("pay26"),
    Some("pay27"),
    Some("pay28"),
    Some("pay29"),
    Some("pay30"),
    Some("pay31"),
    Some("pay32"),
    Some("v2sa"),
    Some("v2ke"),
    Some("v2IDi"),
    Some("v2IDr"),
    Some("v2cert"),
    Some("v2cr"),
    Some("v2auth"),
    Some("v2nonce"),
    Some("v2n"),
    Some("v2d"),
    Some("v2vid"),
    Some("v2TSi"),
    Some("v2TSr"),
    Some("v2e"),
    Some("v2cp"),
    Some("v2eap"),
];

/// The names of the exchange types, etypestr.
const ETYPESTR: &[Option<&str>] = &[
    Some("none"),
    Some("base"),
    Some("ident"),
    Some("auth"),
    Some("agg"),
    Some("inf"),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some("oakley-quick"),
    Some("oakley-newgroup"),
    Some("ikev2_init"),
    Some("ikev2_auth"),
    Some("child_sa"),
    Some("inf2"),
];

/// The transform IDs of the protocols, ikev1_p_map, ah_p_map, esp_p_map
/// and ipcomp_p_map.
const IKEV1_P_MAP: &[Option<&str>] = &[None, Some("ike")];
const AH_P_MAP: &[Option<&str>] = &[
    None,
    Some("(reserved)"),
    Some("md5"),
    Some("sha"),
    Some("1des"),
    Some("sha2-256"),
    Some("sha2-384"),
    Some("sha2-512"),
];
const ESP_P_MAP: &[Option<&str>] = &[
    None,
    Some("1des-iv64"),
    Some("1des"),
    Some("3des"),
    Some("rc5"),
    Some("idea"),
    Some("cast"),
    Some("blowfish"),
    Some("3idea"),
    Some("1des-iv32"),
    Some("rc4"),
    Some("null"),
    Some("aes"),
];
const IPCOMP_P_MAP: &[Option<&str>] = &[None, Some("oui"), Some("deflate"), Some("lzs")];

/// The names of the transform types of IKEv2, ikev2_t_type_map, and the
/// transform IDs of the types other than encryption and Diffie-Hellman,
/// prf_p_map, integ_p_map and esn_p_map.
const IKEV2_T_TYPE_MAP: &[Option<&str>] = &[
    None,
    Some("encr"),
    Some("prf"),
    Some("integ"),
    Some("dh"),
    Some("esn"),
];
const PRF_P_MAP: &[Option<&str>] = &[
    None,
    Some("hmac-md5"),
    Some("hmac-sha"),
    Some("hmac-tiger"),
    Some("aes128_xcbc"),
];
const INTEG_P_MAP: &[Option<&str>] = &[
    None,
    Some("hmac-md5"),
    Some("hmac-sha"),
    Some("dec-mac"),
    Some("kpdk-md5"),
    Some("aes-xcbc"),
];
const ESN_P_MAP: &[Option<&str>] = &[Some("no-esn"), Some("esn")];

/// The names of the authentication methods of IKEv2, v2_auth in
/// ikev2_auth_print.
const V2_AUTH: &[Option<&str>] = &[
    Some("invalid"),
    Some("rsasig"),
    Some("shared-secret"),
    Some("dsssig"),
];

/// A notify message type of IKEv2 that ikev2_n_print names, and whether it
/// prints the SPI of the notification.
struct Notify {
    code: u16,
    name: &'static str,
    showspi: bool,
}

const fn notify(code: u16, name: &'static str, showspi: bool) -> Notify {
    Notify {
        code,
        name,
        showspi,
    }
}

/// The switch of ikev2_n_print, enum ikev2_n_type with the names it prints.
const IKEV2_NOTIFY: &[Notify] = &[
    notify(1, "unsupported_critical_payload", false),
    notify(4, "invalid_ike_spi", true),
    notify(5, "invalid_major_version", false),
    notify(7, "invalid_syntax", true),
    notify(9, "invalid_message_id", true),
    notify(11, "invalid_spi", true),
    notify(14, "no_protocol_chosen", true),
    notify(17, "invalid_ke_payload", true),
    notify(24, "authentication_failed", true),
    notify(34, "single_pair_required", true),
    notify(35, "no_additional_sas", false),
    notify(36, "internal_address_failure", false),
    notify(37, "failed:cp_required", false),
    notify(39, "invalid_selectors", false),
    notify(16384, "initial_contact", false),
    notify(16385, "set_window_size", false),
    notify(16386, "additional_ts_possible", false),
    notify(16387, "ipcomp_supported", false),
    notify(16388, "nat_detection_source_ip", true),
    notify(16389, "nat_detection_destination_ip", true),
    notify(IV2_NOTIFY_COOKIE, "cookie", true),
    notify(16391, "use_transport_mode", false),
    notify(16392, "http_cert_lookup_supported", false),
    notify(16393, "rekey_sa", true),
    notify(16394, "tfc_padding_not_supported", false),
    notify(16395, "non_first_fragment_also", false),
];

/// The names of the identification types of the IPsec DOI, ipsecidtypestr
/// in ikev1_id_print.
const IPSECIDTYPESTR: &[Option<&str>] = &[
    None,
    Some("IPv4"),
    Some("FQDN"),
    Some("user FQDN"),
    Some("IPv4net"),
    Some("IPv6"),
    Some("IPv6net"),
    Some("IPv4range"),
    Some("IPv6range"),
    Some("ASN1 DN"),
    Some("ASN1 GN"),
    Some("keyid"),
];

/// The names of the certificate encodings, certstr in ikev1_cert_print
/// and ikev1_cr_print.
const CERTSTR: &[Option<&str>] = &[
    Some("none"),
    Some("pkcs7"),
    Some("pgp"),
    Some("dns"),
    Some("x509sign"),
    Some("x509ke"),
    Some("kerberos"),
    Some("crl"),
    Some("arl"),
    Some("spki"),
    Some("x509attr"),
];

/// The notify message types of ikev1_n_print, notify_error_str for 0 to
/// 8191 and notify_status_str from 16384 on.
const NOTIFY_ERROR_STR: &[Option<&str>] = &[
    None,
    Some("INVALID-PAYLOAD-TYPE"),
    Some("DOI-NOT-SUPPORTED"),
    Some("SITUATION-NOT-SUPPORTED"),
    Some("INVALID-COOKIE"),
    Some("INVALID-MAJOR-VERSION"),
    Some("INVALID-MINOR-VERSION"),
    Some("INVALID-EXCHANGE-TYPE"),
    Some("INVALID-FLAGS"),
    Some("INVALID-MESSAGE-ID"),
    Some("INVALID-PROTOCOL-ID"),
    Some("INVALID-SPI"),
    Some("INVALID-TRANSFORM-ID"),
    Some("ATTRIBUTES-NOT-SUPPORTED"),
    Some("NO-PROPOSAL-CHOSEN"),
    Some("BAD-PROPOSAL-SYNTAX"),
    Some("PAYLOAD-MALFORMED"),
    Some("INVALID-KEY-INFORMATION"),
    Some("INVALID-ID-INFORMATION"),
    Some("INVALID-CERT-ENCODING"),
    Some("INVALID-CERTIFICATE"),
    Some("CERT-TYPE-UNSUPPORTED"),
    Some("INVALID-CERT-AUTHORITY"),
    Some("INVALID-HASH-INFORMATION"),
    Some("AUTHENTICATION-FAILED"),
    Some("INVALID-SIGNATURE"),
    Some("ADDRESS-NOTIFICATION"),
    Some("NOTIFY-SA-LIFETIME"),
    Some("CERTIFICATE-UNAVAILABLE"),
    Some("UNSUPPORTED-EXCHANGE-TYPE"),
    Some("UNEQUAL-PAYLOAD-LENGTHS"),
];
const IPSEC_NOTIFY_ERROR_STR: &[Option<&str>] = &[Some("RESERVED")];
const NOTIFY_STATUS_STR: &[Option<&str>] = &[Some("CONNECTED")];
const IPSEC_NOTIFY_STATUS_STR: &[Option<&str>] = &[
    Some("RESPONDER-LIFETIME"),
    Some("REPLAY-STATUS"),
    Some("INITIAL-CONTACT"),
];

/// The names of the group descriptions, shared by ipsec_t_map and
/// oakley_t_map. dh_p_map of IKEv2 has the same names.
const GROUP_DESC: &[Option<&str>] = &[
    None,
    Some("modp768"),
    Some("modp1024"),
    Some("EC2N 2^155"),
    Some("EC2N 2^185"),
    Some("modp1536"),
    Some("iana-grp06"),
    Some("iana-grp07"),
    Some("iana-grp08"),
    Some("iana-grp09"),
    Some("iana-grp10"),
    Some("iana-grp11"),
    Some("iana-grp12"),
    Some("iana-grp13"),
    Some("modp2048"),
    Some("modp3072"),
    Some("modp4096"),
    Some("modp6144"),
    Some("modp8192"),
];

/// The name of an attribute type and its values, struct attrmap. Only the
/// first `nvalue` values are looked up, so the last group description of
/// the original is never printed.
struct AttrMap {
    name: Option<&'static str>,
    nvalue: u32,
    value: &'static [Option<&'static str>],
}

const fn attr(name: &'static str, nvalue: u32, value: &'static [Option<&'static str>]) -> AttrMap {
    AttrMap {
        name: Some(name),
        nvalue,
        value,
    }
}

const NO_ATTR: AttrMap = AttrMap {
    name: None,
    nvalue: 0,
    value: &[],
};

const LIFETYPE: &[Option<&str>] = &[None, Some("sec"), Some("kb")];

/// The attributes of the IPsec DOI, ipsec_t_map.
const IPSEC_T_MAP: &[AttrMap] = &[
    NO_ATTR,
    attr("lifetype", 3, LIFETYPE),
    attr("life", 0, &[]),
    attr("group desc", 18, GROUP_DESC),
    attr("enc mode", 3, &[None, Some("tunnel"), Some("transport")]),
    attr(
        "auth",
        5,
        &[
            None,
            Some("hmac-md5"),
            Some("hmac-sha1"),
            Some("1des-mac"),
            Some("keyed"),
        ],
    ),
    attr("keylen", 0, &[]),
    attr("rounds", 0, &[]),
    attr("dictsize", 0, &[]),
    attr("privalg", 0, &[]),
];

/// The attributes of IKE, oakley_t_map.
const OAKLEY_T_MAP: &[AttrMap] = &[
    NO_ATTR,
    attr(
        "enc",
        8,
        &[
            None,
            Some("1des"),
            Some("idea"),
            Some("blowfish"),
            Some("rc5"),
            Some("3des"),
            Some("cast"),
            Some("aes"),
        ],
    ),
    attr(
        "hash",
        7,
        &[
            None,
            Some("md5"),
            Some("sha1"),
            Some("tiger"),
            Some("sha2-256"),
            Some("sha2-384"),
            Some("sha2-512"),
        ],
    ),
    attr(
        "auth",
        6,
        &[
            None,
            Some("preshared"),
            Some("dss"),
            Some("rsa sig"),
            Some("rsa enc"),
            Some("rsa enc revised"),
        ],
    ),
    attr("group desc", 18, GROUP_DESC),
    attr(
        "group type",
        4,
        &[None, Some("MODP"), Some("ECP"), Some("EC2N")],
    ),
    attr("group prime", 0, &[]),
    attr("group gen1", 0, &[]),
    attr("group gen2", 0, &[]),
    attr("group curve A", 0, &[]),
    attr("group curve B", 0, &[]),
    attr("lifetype", 3, LIFETYPE),
    attr("lifeduration", 0, &[]),
    attr("prf", 0, &[]),
    attr("keylen", 0, &[]),
    attr("field", 0, &[]),
    attr("order", 0, &[]),
];

/// The attributes of the encryption transforms of IKEv2, encr_t_map. Only
/// the key length has a name.
const ENCR_T_MAP: &[AttrMap] = &[
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    NO_ATTR,
    attr("keylen", 14, &[]),
];

/// An initiator that the printer has seen, an entry of cookiecache. An
/// IPv4 address fills the first 4 bytes of an address, like the union
/// inaddr_u.
#[derive(Clone, Copy)]
struct Initiator {
    cookie: [u8; COOKIE_LEN],
    version: u8,
    iaddr: [u8; 16],
    raddr: [u8; 16],
}

/// The initiators of the conversations, the static cookiecache and
/// ninitiator of the original. The entries start zeroed like the static
/// array, so a zero cookie matches the first entry before any is recorded.
pub(crate) struct CookieCache {
    entries: [Initiator; MAXINITIATORS],
    next: usize,
}

impl CookieCache {
    pub(crate) fn new() -> Self {
        CookieCache {
            entries: [Initiator {
                cookie: [0; COOKIE_LEN],
                version: 0,
                iaddr: [0; 16],
                raddr: [0; 16],
            }; MAXINITIATORS],
            next: 0,
        }
    }

    /// cookie_find.
    fn find(&self, cookie: &[u8]) -> Option<usize> {
        self.entries.iter().position(|e| e.cookie == cookie)
    }

    /// cookie_record, with the source and destination of the IP header
    /// `bp2`.
    fn record(&mut self, cookie: &[u8], bp2: &[u8]) -> Result<(), Stop> {
        if let Some(i) = self.find(cookie) {
            self.next = (i + 1) % MAXINITIATORS;
            return Ok(());
        }
        let Some(ip) = IpAddresses::of(bp2)? else {
            return Ok(());
        };
        let Some(entry) = self.entries.get_mut(self.next) else {
            return Ok(());
        };
        entry.version = ip.version;
        entry.iaddr = [0; 16];
        entry.raddr = [0; 16];
        copy_prefix(&mut entry.iaddr, ip.src);
        copy_prefix(&mut entry.raddr, ip.dst);
        copy_prefix(&mut entry.cookie, cookie);
        self.next = (self.next + 1) % MAXINITIATORS;
        Ok(())
    }

    /// cookie_sidecheck, whether the source of `bp2` is the initiator or
    /// the responder of entry `i`.
    fn sidecheck(&self, i: usize, bp2: &[u8], initiator: bool) -> Result<bool, Stop> {
        let (Some(entry), Some(ip)) = (self.entries.get(i), IpAddresses::of(bp2)?) else {
            return Ok(false);
        };
        if entry.version != ip.version {
            return Ok(false);
        }
        let addr = if initiator {
            &entry.iaddr
        } else {
            &entry.raddr
        };
        Ok(addr.get(..ip.src.len()) == Some(ip.src))
    }
}

/// Copies `from` to the start of `to`.
fn copy_prefix(to: &mut [u8], from: &[u8]) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = *from;
    }
}

/// The IP version and the source and destination addresses of an IPv4 or
/// IPv6 header.
struct IpAddresses<'a> {
    version: u8,
    src: &'a [u8],
    dst: &'a [u8],
}

impl<'a> IpAddresses<'a> {
    /// The addresses of the IP header `ip`, or nothing for another version.
    /// The IP printer has checked the header before.
    fn of(ip: &'a [u8]) -> Result<Option<Self>, Stop> {
        let version = get_u8(ip, 0)? >> 4;
        let (src, len) = match version {
            4 => (12, 4),
            6 => (8, 16),
            _ => return Ok(None),
        };
        Ok(Some(IpAddresses {
            version,
            src: get_bytes(ip, src, len)?,
            dst: get_bytes(ip, src + len, len)?,
        }))
    }
}

/// numstr.
fn numstr(x: u32) -> String {
    format!("#{x}")
}

/// STR_OR_ID of print-isakmp.c, which names an unknown value by numstr.
fn str_or_id(x: u32, table: &[Option<&str>]) -> String {
    match usize::try_from(x).ok().and_then(|i| table.get(i)) {
        Some(Some(name)) => (*name).to_string(),
        _ => numstr(x),
    }
}

fn npstr(np: u8) -> String {
    str_or_id(u32::from(np), NPSTR)
}

/// What a printer of payloads returns, the position after the payload or
/// nothing for the NULL of the original.
type Next = Result<Option<usize>, Stop>;

/// The values that the printers of payloads hand down to the payloads
/// inside them, the last arguments of the functions of npfunc. The original
/// also hands down the phase and the DOI, which no printer of IKEv1 reads
/// since the phase is always 1 or 2.
#[derive(Clone, Copy)]
struct Sub {
    proto: u32,
    depth: usize,
    /// The header of an IKEv2 message, for its encrypted payload.
    base: Base,
}

/// The fields of the header that decrypt the encrypted payload of IKEv2,
/// the base argument of the original.
#[derive(Clone, Copy, Default)]
struct Base {
    flags: u8,
    i_ck: [u8; COOKIE_LEN],
    r_ck: [u8; COOKIE_LEN],
}

/// A printer of payloads, an entry of npfunc. It gets the message, the
/// payload type, the offset of the payload and its length.
type Payload = fn(&mut Netdissect, &[u8], u8, usize, u32, Sub) -> Next;

/// The label `trunc` of the printers of payloads, which names the payload
/// type and returns NULL.
fn payload_end(ndo: &mut Netdissect, np: u8, result: Result<Option<usize>, Goto>) -> Next {
    match result {
        Ok(next) => Ok(next),
        Err(Goto::Trunc) => {
            nd_print!(ndo, " [|{}]", npstr(np))?;
            Ok(None)
        }
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The end of a payload of `item_len` bytes at `ext`.
fn payload_after(ext: usize, item_len: u32) -> usize {
    ext.saturating_add(item_len as usize)
}

/// hexprint.
fn hexprint(ndo: &mut Netdissect, bytes: &[u8]) -> PrintResult {
    for b in bytes {
        nd_print!(ndo, "{b:02x}")?;
    }
    Ok(())
}

/// rawprint, which checks the bytes before it prints them.
fn rawprint(ndo: &mut Netdissect, bp: &[u8], offset: usize, len: usize) -> Result<(), Goto> {
    let bytes = get_bytes(bp, offset, len).map_err(|_| Goto::Trunc)?;
    hexprint(ndo, bytes)?;
    Ok(())
}

/// iszero.
fn iszero(bp: &[u8], offset: usize, len: usize) -> Result<bool, Stop> {
    Ok(get_bytes(bp, offset, len)?.iter().all(|&b| b == 0))
}

/// ike_show_somedata, the first 10 and the last 20 bytes from `cp` to the
/// end of the captured data.
fn ike_show_somedata(ndo: &mut Netdissect, bp: &[u8], cp: usize) -> Result<(), Goto> {
    let ep = bp.len();
    // A position past the end gives a huge length in the original, which
    // the check of rawprint stops.
    let len = ep.checked_sub(cp).map_or(10, |n| n.min(10));
    nd_print!(ndo, " data=(")?;
    rawprint(ndo, bp, cp, len)?;
    let (end, elen) = if ep < 20 || ep - 20 < cp + len {
        (cp + len, ep - (cp + len))
    } else {
        (ep - 20, 20)
    };
    nd_print!(ndo, "...")?;
    if elen != 0 {
        rawprint(ndo, bp, end, elen)?;
    }
    nd_print!(ndo, ")")?;
    Ok(())
}

/// ikev1_attrmap_print, and ikev1_attr_print without a map. Returns the
/// position after the attribute, or one byte past `ep2` when the attribute
/// does not fit, or nothing when it is cut.
fn ikev1_attrmap_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    p: usize,
    ep2: usize,
    map: Option<&[AttrMap]>,
) -> Next {
    let first = get_u8(bp, p)?;
    let totlen = if first & 0x80 != 0 {
        4
    } else {
        4 + usize::from(get_be_u16(bp, p + 2)?)
    };
    if ep2 < p + totlen {
        nd_print!(ndo, "[|attr]")?;
        return Ok(Some(ep2 + 1));
    }

    nd_print!(ndo, "(")?;
    let t = get_be_u16(bp, p)? & 0x7fff;
    let entry = map.and_then(|map| map.get(usize::from(t)));
    match entry.and_then(|entry| entry.name) {
        Some(name) => nd_print!(ndo, "type={name} ")?,
        None => nd_print!(ndo, "type=#{t} ")?,
    }
    let printed = if first & 0x80 != 0 {
        nd_print!(ndo, "value=")?;
        let v = get_be_u16(bp, p + 2)?;
        let name = entry
            .filter(|entry| u32::from(v) < entry.nvalue)
            .and_then(|entry| entry.value.get(usize::from(v)).copied().flatten());
        match name {
            Some(name) => Ok(nd_print!(ndo, "{name}")?),
            None => rawprint(ndo, bp, p + 2, 2),
        }
    } else {
        nd_print!(ndo, "len={} value=", totlen - 4)?;
        rawprint(ndo, bp, p + 4, totlen - 4)
    };
    nd_print!(ndo, ")")?;
    match printed {
        Ok(()) => Ok(Some(p + totlen)),
        Err(Goto::Trunc) => Ok(None),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// ikev1_sa_print.
fn ikev1_sa_print(ndo: &mut Netdissect, bp: &[u8], _: u8, ext: usize, _: u32, sub: Sub) -> Next {
    nd_print!(ndo, "{}:", npstr(ISAKMP_NPTYPE_SA))?;
    let result = ikev1_sa_body(ndo, bp, ext, sub);
    payload_end(ndo, ISAKMP_NPTYPE_SA, result)
}

fn ikev1_sa_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    sub: Sub,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, PL_SA_LEN)?;
    let doi = get_be_u32(bp, ext + 4)?;
    let sit = get_be_u32(bp, ext + 8)?;
    if doi != IPSEC_DOI {
        nd_print!(ndo, " doi={doi} situation={sit}")?;
        return Ok(Some(ext + PL_SA_LEN));
    }

    nd_print!(ndo, " doi=ipsec situation=")?;
    let mut t = 0;
    if sit & 0x01 != 0 {
        nd_print!(ndo, "identity")?;
        t += 1;
    }
    if sit & 0x02 != 0 {
        nd_print!(ndo, "{}secrecy", if t != 0 { "+" } else { "" })?;
        t += 1;
    }
    if sit & 0x04 != 0 {
        nd_print!(ndo, "{}integrity", if t != 0 { "+" } else { "" })?;
    }

    let mut np = ext + PL_SA_LEN;
    if sit != 0x01 {
        // The original reads the identity at `ext + 1`, a pointer to the
        // generic header, so it prints the DOI.
        let ident = get_be_u32(bp, ext + GEN_LEN)?;
        nd_print!(ndo, " ident={ident}")?;
        np += 4;
    }
    tcheck(bp, np, GEN_LEN)?;
    let sub = Sub { proto: 0, ..sub };
    Ok(ikev1_sub_print(ndo, bp, ISAKMP_NPTYPE_P, np, sub)?)
}

/// ikev1_p_print.
fn ikev1_p_print(ndo: &mut Netdissect, bp: &[u8], _: u8, ext: usize, _: u32, sub: Sub) -> Next {
    nd_print!(ndo, "{}:", npstr(ISAKMP_NPTYPE_P))?;
    let result = ikev1_p_body(ndo, bp, ext, sub);
    payload_end(ndo, ISAKMP_NPTYPE_P, result)
}

fn ikev1_p_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    sub: Sub,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, PL_P_LEN)?;
    let p_no = get_u8(bp, ext + 4)?;
    let prot_id = get_u8(bp, ext + 5)?;
    let num_t = get_u8(bp, ext + 7)?;
    nd_print!(
        ndo,
        " #{p_no} protoid={} transform={num_t}",
        str_or_id(u32::from(prot_id), PROTOIDSTR)
    )?;
    let spi_size = usize::from(get_u8(bp, ext + 6)?);
    if spi_size != 0 {
        nd_print!(ndo, " spi=")?;
        rawprint(ndo, bp, ext + PL_P_LEN, spi_size)?;
    }

    let next = ext + PL_P_LEN + spi_size;
    tcheck(bp, next, GEN_LEN)?;
    let sub = Sub {
        proto: u32::from(prot_id),
        ..sub
    };
    Ok(ikev1_sub_print(ndo, bp, ISAKMP_NPTYPE_T, next, sub)?)
}

/// ikev1_t_print.
fn ikev1_t_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    _: u8,
    ext: usize,
    item_len: u32,
    sub: Sub,
) -> Next {
    nd_print!(ndo, "{}:", npstr(ISAKMP_NPTYPE_T))?;
    let result = ikev1_t_body(ndo, bp, ext, item_len, sub);
    payload_end(ndo, ISAKMP_NPTYPE_T, result)
}

fn ikev1_t_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
    sub: Sub,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, PL_T_LEN)?;
    let t_no = get_u8(bp, ext + 4)?;
    let t_id = get_u8(bp, ext + 5)?;
    let (ids, map) = match sub.proto {
        1 => (IKEV1_P_MAP, OAKLEY_T_MAP),
        2 => (AH_P_MAP, IPSEC_T_MAP),
        3 => (ESP_P_MAP, IPSEC_T_MAP),
        4 => (IPCOMP_P_MAP, IPSEC_T_MAP),
        _ => (&[][..], &[][..]),
    };
    if map.is_empty() {
        nd_print!(ndo, " #{t_no} id={t_id} ")?;
    } else {
        let idstr = str_or_id(u32::from(t_id), ids);
        nd_print!(ndo, " #{t_no} id={idstr} ")?;
    }
    let map = (!map.is_empty()).then_some(map);
    let cp = attrs_print(ndo, bp, ext + PL_T_LEN, payload_after(ext, item_len), map)?;
    Ok(Some(cp))
}

/// The attributes of a transform from `cp` to `ep2`, the end of the
/// transform, and "..." when the capture ends before it. The loop of
/// ikev1_t_print and ikev2_t_print. Returns the position after the last
/// attribute.
fn attrs_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    cp: usize,
    ep2: usize,
    map: Option<&[AttrMap]>,
) -> Result<usize, Goto> {
    let ep = bp.len();
    let mut cp = cp;
    while cp < ep && cp < ep2 {
        match ikev1_attrmap_print(ndo, bp, cp, ep2, map)? {
            Some(next) => cp = next,
            None => return Err(Goto::Trunc),
        }
    }
    if ep < ep2 {
        nd_print!(ndo, "...")?;
    }
    Ok(cp)
}

/// The payloads that print their length and, from `-vvv` on, their data in
/// hexadecimal. ikev1_ke_print, ikev1_hash_print, ikev1_sig_print and
/// ikev1_vid_print.
fn ikev1_data_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    np: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    nd_print!(ndo, "{}:", npstr(np))?;
    let result = ikev1_data_body(ndo, bp, np, ext, item_len);
    payload_end(ndo, np, result)
}

fn ikev1_data_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    np: u8,
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, GEN_LEN)?;
    // The caller has made sure that the length is at least 4.
    let label = if np == ISAKMP_NPTYPE_KE {
        "key len"
    } else {
        "len"
    };
    nd_print!(ndo, " {label}={}", item_len - 4)?;
    if ndo.vflag > 2 && item_len > 4 {
        nd_print!(ndo, " ")?;
        rawprint(ndo, bp, ext + GEN_LEN, item_len as usize - 4)?;
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev1_id_print.
fn ikev1_id_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    _: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    nd_print!(ndo, "{}:", npstr(ISAKMP_NPTYPE_ID))?;
    let result = ikev1_id_body(ndo, bp, ext, item_len);
    payload_end(ndo, ISAKMP_NPTYPE_ID, result)
}

fn ikev1_id_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, PL_ID_LEN)?;
    let data = ext + PL_ID_LEN;
    let mut len = (item_len as usize).saturating_sub(PL_ID_LEN);

    // The phase is always 1 or 2, so the original always reads the payload
    // as struct ipsecdoi_id of the IPsec DOI.
    let id_type = get_u8(bp, ext + 4)?;
    nd_print!(
        ndo,
        " idtype={}",
        str_or_id(u32::from(id_type), IPSECIDTYPESTR)
    )?;
    // A protocol ID of 0 does not mean IPPROTO_IP.
    let proto_id = get_u8(bp, ext + 5)?;
    match netdb_protoname(proto_id) {
        Some(name) if ndo.nflag == 0 && proto_id != 0 => nd_print!(ndo, " protoid={name}")?,
        _ => nd_print!(ndo, " protoid={proto_id}")?,
    }
    nd_print!(ndo, " port={}", get_be_u16(bp, ext + 6)?)?;
    if len != 0 {
        tcheck(bp, data, len)?;
        len = ipsecdoi_id_print(ndo, bp, id_type, data, len)?;
    }
    if len != 0 {
        nd_print!(ndo, " len={len}")?;
        if ndo.vflag > 2 {
            nd_print!(ndo, " ")?;
            rawprint(ndo, bp, data, len)?;
        }
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// The identification data of the IPsec DOI in ikev1_id_print. Returns the
/// length that is left to print as data.
fn ipsecdoi_id_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    id_type: u8,
    data: usize,
    len: usize,
) -> Result<usize, Stop> {
    let ip = |ndo: &Netdissect, at: usize| get_ipaddr_string(ndo, bp, data + at);
    let ip6 = |ndo: &Netdissect, at: usize| get_ip6addr_string(ndo, bp, data + at);
    match id_type {
        IPSECDOI_ID_IPV4_ADDR => {
            if len < 4 {
                nd_print!(ndo, " len={len} [bad: < 4]")?;
            } else {
                nd_print!(ndo, " len={len} {}", ip(ndo, 0)?)?;
            }
        }
        IPSECDOI_ID_FQDN | IPSECDOI_ID_USER_FQDN => {
            nd_print!(ndo, " len={len} ")?;
            for &c in get_bytes(bp, data, len)? {
                fn_print_char(ndo, c)?;
            }
        }
        IPSECDOI_ID_IPV4_ADDR_SUBNET => {
            if len < 8 {
                nd_print!(ndo, " len={len} [bad: < 8]")?;
            } else {
                let addr = ip(ndo, 0)?;
                let mask = get_bytes(bp, data + 4, 4)?;
                nd_print!(ndo, " len={len} {addr}/")?;
                let mask: Vec<String> = mask.iter().map(u8::to_string).collect();
                nd_print!(ndo, "{}", mask.join("."))?;
            }
        }
        IPSECDOI_ID_IPV6_ADDR => {
            if len < 16 {
                nd_print!(ndo, " len={len} [bad: < 16]")?;
            } else {
                nd_print!(ndo, " len={len} {}", ip6(ndo, 0)?)?;
            }
        }
        IPSECDOI_ID_IPV6_ADDR_SUBNET => {
            if len < 32 {
                nd_print!(ndo, " len={len} [bad: < 32]")?;
            } else {
                let addr = ip6(ndo, 0)?;
                nd_print!(ndo, " len={len} {addr}/0x")?;
                hexprint(ndo, get_bytes(bp, data + 16, 16)?)?;
            }
        }
        IPSECDOI_ID_IPV4_ADDR_RANGE => {
            if len < 8 {
                nd_print!(ndo, " len={len} [bad: < 8]")?;
            } else {
                let (from, to) = (ip(ndo, 0)?, ip(ndo, 4)?);
                nd_print!(ndo, " len={len} {from}-{to}")?;
            }
        }
        IPSECDOI_ID_IPV6_ADDR_RANGE => {
            if len < 32 {
                nd_print!(ndo, " len={len} [bad: < 32]")?;
            } else {
                let (from, to) = (ip6(ndo, 0)?, ip6(ndo, 16)?);
                nd_print!(ndo, " len={len} {from}-{to}")?;
            }
        }
        // The DER names, the key ID and unknown types are printed as data.
        _ => return Ok(len),
    }
    Ok(0)
}

/// ikev1_cert_print and ikev1_cr_print.
fn ikev1_cert_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    np: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    nd_print!(ndo, "{}:", npstr(np))?;
    let result = ikev1_cert_body(ndo, bp, ext, item_len);
    payload_end(ndo, np, result)
}

fn ikev1_cert_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, PL_CERT_LEN)?;
    // The caller has made sure that the length is at least 4.
    nd_print!(ndo, " len={}", item_len - 4)?;
    let encode = get_u8(bp, ext + 4)?;
    nd_print!(ndo, " type={}", str_or_id(u32::from(encode), CERTSTR))?;
    if ndo.vflag > 2 && item_len > 4 {
        nd_print!(ndo, " ")?;
        rawprint(ndo, bp, ext + GEN_LEN, item_len as usize - 4)?;
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev1_nonce_print.
fn ikev1_nonce_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    _: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    nd_print!(ndo, "{}:", npstr(ISAKMP_NPTYPE_NONCE))?;
    let result = ikev1_nonce_body(ndo, bp, ext, item_len);
    payload_end(ndo, ISAKMP_NPTYPE_NONCE, result)
}

fn ikev1_nonce_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, GEN_LEN)?;
    // The caller has made sure that the length is at least 4.
    nd_print!(ndo, " n len={}", item_len - 4)?;
    if item_len > 4 {
        if ndo.vflag > 2 {
            nd_print!(ndo, " ")?;
            rawprint(ndo, bp, ext + GEN_LEN, item_len as usize - 4)?;
        } else if ndo.vflag > 1 {
            nd_print!(ndo, " ")?;
            ike_show_somedata(ndo, bp, ext + GEN_LEN)?;
        }
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev1_n_print.
fn ikev1_n_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    _: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    nd_print!(ndo, "{}:", npstr(ISAKMP_NPTYPE_N))?;
    let result = ikev1_n_body(ndo, bp, ext, item_len);
    payload_end(ndo, ISAKMP_NPTYPE_N, result)
}

fn ikev1_n_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, PL_N_LEN)?;
    let doi = get_be_u32(bp, ext + 4)?;
    let proto = get_u8(bp, ext + 8)?;
    let ty = u32::from(get_be_u16(bp, ext + 10)?);
    let spi_size = usize::from(get_u8(bp, ext + 9)?);
    if doi != IPSEC_DOI {
        nd_print!(ndo, " doi={doi} proto={proto}")?;
        let name = match ty {
            0..8192 => str_or_id(ty, NOTIFY_ERROR_STR),
            16384..24576 => str_or_id(ty - 16384, NOTIFY_STATUS_STR),
            _ => numstr(ty),
        };
        nd_print!(ndo, " type={name}")?;
        if spi_size != 0 {
            nd_print!(ndo, " spi=")?;
            rawprint(ndo, bp, ext + PL_N_LEN, spi_size)?;
        }
        return Ok(Some(ext + PL_N_LEN + spi_size));
    }

    nd_print!(
        ndo,
        " doi=ipsec proto={}",
        str_or_id(u32::from(proto), PROTOIDSTR)
    )?;
    let name = match ty {
        0..8192 => str_or_id(ty, NOTIFY_ERROR_STR),
        8192..16384 => str_or_id(ty - 8192, IPSEC_NOTIFY_ERROR_STR),
        16384..24576 => str_or_id(ty - 16384, NOTIFY_STATUS_STR),
        24576..32768 => str_or_id(ty - 24576, IPSEC_NOTIFY_STATUS_STR),
        _ => numstr(ty),
    };
    nd_print!(ndo, " type={name}")?;
    if spi_size != 0 {
        nd_print!(ndo, " spi=")?;
        rawprint(ndo, bp, ext + PL_N_LEN, spi_size)?;
    }

    let mut cp = ext + PL_N_LEN + spi_size;
    let ep = bp.len();
    let ep2 = payload_after(ext, item_len);
    if cp < ep {
        match u16::try_from(ty) {
            Ok(IPSECDOI_NTYPE_RESPONDER_LIFETIME) => {
                nd_print!(ndo, " attrs=(")?;
                while cp < ep && cp < ep2 {
                    match ikev1_attrmap_print(ndo, bp, cp, ep2, Some(OAKLEY_T_MAP))? {
                        Some(next) => cp = next,
                        None => {
                            nd_print!(ndo, ")")?;
                            return Err(Goto::Trunc);
                        }
                    }
                }
                nd_print!(ndo, ")")?;
            }
            Ok(IPSECDOI_NTYPE_REPLAY_STATUS) => {
                // The opening is printed before a cut status ends the packet.
                nd_print!(ndo, " status=(")?;
                let status = if get_be_u32(bp, cp)? != 0 {
                    "en"
                } else {
                    "dis"
                };
                nd_print!(ndo, "replay detection {status}abled)")?;
            }
            _ => {
                if ndo.vflag > 3 {
                    nd_print!(ndo, " data=(")?;
                    rawprint(ndo, bp, cp, ep - cp)?;
                    nd_print!(ndo, ")")?;
                } else {
                    ike_show_somedata(ndo, bp, cp)?;
                }
            }
        }
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev1_d_print.
fn ikev1_d_print(ndo: &mut Netdissect, bp: &[u8], _: u8, ext: usize, _: u32, _: Sub) -> Next {
    nd_print!(ndo, "{}:", npstr(ISAKMP_NPTYPE_D))?;
    let result = ikev1_d_body(ndo, bp, ext);
    payload_end(ndo, ISAKMP_NPTYPE_D, result)
}

fn ikev1_d_body(ndo: &mut Netdissect, bp: &[u8], ext: usize) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, PL_D_LEN)?;
    let doi = get_be_u32(bp, ext + 4)?;
    let proto = get_u8(bp, ext + 8)?;
    if doi != IPSEC_DOI {
        nd_print!(ndo, " doi={doi} proto={proto}")?;
    } else {
        nd_print!(
            ndo,
            " doi=ipsec proto={}",
            str_or_id(u32::from(proto), PROTOIDSTR)
        )?;
    }
    let spi_size = usize::from(get_u8(bp, ext + 9)?);
    nd_print!(ndo, " spilen={spi_size}")?;
    let num_spi = get_be_u16(bp, ext + 10)?;
    nd_print!(ndo, " nspi={num_spi}")?;
    let mut q = ext + PL_D_LEN;
    if spi_size != 0 {
        nd_print!(ndo, " spi=")?;
        for i in 0..num_spi {
            if i != 0 {
                nd_print!(ndo, ",")?;
            }
            rawprint(ndo, bp, q, spi_size)?;
            q += spi_size;
        }
    }
    Ok(Some(q))
}

/// ikev2_pay_print, the name of a payload of IKEv2 with "[C]" when the
/// critical flag of its generic header at `ext` is set.
fn ikev2_pay_print(ndo: &mut Netdissect, payname: &str, bp: &[u8], ext: usize) -> PrintResult {
    let critical = get_u8(bp, ext + GEN_CRITICAL)?;
    let c = if critical & 0x80 != 0 { "[C]" } else { "" };
    nd_print!(ndo, "{payname}{c}:")
}

/// The bytes with a dot for each byte that is not printable ASCII, the
/// loops of ikev2_ID_print and ikev2_vid_print.
fn ascii_print(ndo: &mut Netdissect, bytes: &[u8]) -> PrintResult {
    for &b in bytes {
        nd_print!(ndo, "{}", ascii_or_dot(b))?;
    }
    Ok(())
}

/// ikev2_gen_print, the length of a payload and from `-vvv` on its data.
/// The original prints certificates, certificate requests, deletes, traffic
/// selectors, configuration and EAP payloads this way.
fn ikev2_gen_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    let result = ikev2_gen_body(ndo, bp, tpay, ext, item_len);
    payload_end(ndo, tpay, result)
}

fn ikev2_gen_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, GEN_LEN)?;
    ikev2_pay_print(ndo, &npstr(tpay), bp, ext)?;
    // ike_sub0_print makes the length larger than 4.
    nd_print!(ndo, " len={}", item_len.wrapping_sub(4))?;
    if ndo.vflag > 2 && item_len > 4 {
        nd_print!(ndo, " ")?;
        rawprint(ndo, bp, ext + GEN_LEN, item_len as usize - 4)?;
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev2_t_print, transform `tcount` of a proposal.
fn ikev2_t_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tcount: u32,
    ext: usize,
    item_len: usize,
) -> Next {
    let result = ikev2_t_body(ndo, bp, tcount, ext, item_len);
    payload_end(ndo, ISAKMP_NPTYPE_T, result)
}

fn ikev2_t_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    tcount: u32,
    ext: usize,
    item_len: usize,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, V2_PL_LEN)?;
    ikev2_pay_print(ndo, &npstr(ISAKMP_NPTYPE_T), bp, ext)?;
    let t_id = get_be_u16(bp, ext + 6)?;
    let t_type = get_u8(bp, ext + 4)?;
    let (ids, map): (Option<&[Option<&str>]>, Option<&[AttrMap]>) = match t_type {
        IV2_T_ENCR => (Some(ESP_P_MAP), Some(ENCR_T_MAP)),
        IV2_T_PRF => (Some(PRF_P_MAP), None),
        IV2_T_INTEG => (Some(INTEG_P_MAP), None),
        IV2_T_DH => (Some(GROUP_DESC), None),
        IV2_T_ESN => (Some(ESN_P_MAP), None),
        _ => (None, None),
    };
    let type_name = str_or_id(u32::from(t_type), IKEV2_T_TYPE_MAP);
    match ids {
        Some(ids) => {
            let idstr = str_or_id(u32::from(t_id), ids);
            nd_print!(ndo, " #{tcount} type={type_name} id={idstr} ")?;
        }
        None => nd_print!(ndo, " #{tcount} type={type_name} id={t_id} ")?,
    }
    let cp = attrs_print(ndo, bp, ext + V2_PL_LEN, ext.saturating_add(item_len), map)?;
    Ok(Some(cp))
}

/// What the loops over the items of an SA and a proposal of IKEv2 do when
/// an item is longer than the rest of its container, the label `toolong`.
/// They name `np`, the type of the container, and go on after it.
fn ikev2_toolong(
    ndo: &mut Netdissect,
    np: u8,
    cp: usize,
    rest: usize,
) -> Result<Option<usize>, Goto> {
    nd_print!(ndo, " [|{}]", npstr(np))?;
    Ok(Some(cp.saturating_add(rest)))
}

/// One item of an SA or of a proposal of IKEv2 at `cp`, with `rest` bytes
/// left in the container, its line and its length. The length is
/// nothing when the item is longer than the rest, and an error when the
/// generic header makes no sense or is cut.
fn ikev2_item(bp: &[u8], cp: usize, rest: usize) -> Result<Option<usize>, Goto> {
    if rest < GEN_LEN {
        return Ok(None);
    }
    tcheck(bp, cp, GEN_LEN)?;
    // A payload is at least 4 bytes long. A shorter length would loop
    // forever over items of no length.
    let item_len = usize::from(get_be_u16(bp, cp + GEN_ITEM_LEN)?);
    if item_len <= 4 {
        return Err(Goto::Trunc);
    }
    if rest < item_len {
        return Ok(None);
    }
    tcheck(bp, cp, item_len)?;
    Ok(Some(item_len))
}

/// ikev2_p_print, a proposal of `oprop_length` bytes with its transforms.
fn ikev2_p_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    oprop_length: usize,
    depth: usize,
) -> Next {
    let result = ikev2_p_body(ndo, bp, ext, oprop_length, depth);
    payload_end(ndo, ISAKMP_NPTYPE_P, result)
}

fn ikev2_p_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    oprop_length: usize,
    depth: usize,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, V2_PL_LEN)?;
    ikev2_pay_print(ndo, &npstr(ISAKMP_NPTYPE_P), bp, ext)?;
    // ikev2_sa_print makes the length larger than 4.
    let mut prop_length = oprop_length.saturating_sub(4);
    let p_no = get_u8(bp, ext + 4)?;
    let prot_id = str_or_id(u32::from(get_u8(bp, ext + 5)?), PROTOIDSTR);
    let num_t = get_u8(bp, ext + 7)?;
    nd_print!(
        ndo,
        " #{p_no} protoid={prot_id} transform={num_t} len={oprop_length}"
    )?;
    let mut cp = ext + V2_PL_LEN;

    let spi_size = usize::from(get_u8(bp, ext + 6)?);
    if spi_size != 0 {
        if prop_length < spi_size {
            return ikev2_toolong(ndo, ISAKMP_NPTYPE_P, cp, prop_length);
        }
        nd_print!(ndo, " spi=")?;
        rawprint(ndo, bp, cp, spi_size)?;
        cp += spi_size;
        prop_length -= spi_size;
    }

    let mut np = ISAKMP_NPTYPE_T;
    let mut tcount = 0;
    while np != 0 {
        tcount += 1;
        let ext = cp;
        let Some(item_len) = ikev2_item(bp, ext, prop_length)? else {
            return ikev2_toolong(ndo, ISAKMP_NPTYPE_P, cp, prop_length);
        };
        let depth = depth + 1;
        nd_print!(ndo, "\n{}(", "    ".repeat(depth))?;
        if np == ISAKMP_NPTYPE_T {
            // A cut transform has named itself already.
            let Some(next) = ikev2_t_print(ndo, bp, tcount, ext, item_len)? else {
                return Ok(None);
            };
            cp = next;
        } else {
            nd_print!(ndo, "{}", npstr(np))?;
            cp += item_len;
        }
        nd_print!(ndo, ")")?;
        prop_length -= item_len;
        np = get_u8(bp, ext)?;
    }
    Ok(Some(cp))
}

/// ikev2_sa_print, an SA with its proposals.
fn ikev2_sa_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    sub: Sub,
) -> Next {
    let result = ikev2_sa_body(ndo, bp, ext, item_len, sub.depth, tpay);
    payload_end(ndo, tpay, result)
}

fn ikev2_sa_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
    depth: usize,
    tpay: u8,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, GEN_LEN)?;
    ikev2_pay_print(ndo, "sa", bp, ext)?;
    // ike_sub0_print makes the length larger than 4.
    let mut sa_length = (item_len as usize).saturating_sub(4);
    nd_print!(ndo, " len={sa_length}")?;

    let mut cp = ext + GEN_LEN;
    let mut np = ISAKMP_NPTYPE_P;
    while np != 0 {
        let ext = cp;
        let Some(item_len) = ikev2_item(bp, ext, sa_length)? else {
            return ikev2_toolong(ndo, tpay, cp, sa_length);
        };
        let depth = depth + 1;
        nd_print!(ndo, "\n{}(", "    ".repeat(depth))?;
        if np == ISAKMP_NPTYPE_P {
            // A cut proposal has named itself already.
            let Some(next) = ikev2_p_print(ndo, bp, ext, item_len, depth)? else {
                return Ok(None);
            };
            cp = next;
        } else {
            nd_print!(ndo, "{}", npstr(np))?;
            cp += item_len;
        }
        nd_print!(ndo, ")")?;
        sa_length -= item_len;
        np = get_u8(bp, ext)?;
    }
    Ok(Some(cp))
}

/// ikev2_ke_print, the Diffie-Hellman group of a key exchange payload and
/// from `-vvv` on its data.
fn ikev2_ke_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    let result = ikev2_ke_body(ndo, bp, tpay, ext, item_len);
    payload_end(ndo, tpay, result)
}

fn ikev2_ke_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, V2_PL_LEN)?;
    ikev2_pay_print(ndo, &npstr(tpay), bp, ext)?;
    let after = payload_after(ext, item_len);
    if (item_len as usize) < V2_PL_LEN {
        nd_print!(ndo, " len={item_len} < 8")?;
        return Ok(Some(after));
    }
    let group = str_or_id(u32::from(get_be_u16(bp, ext + 4)?), GROUP_DESC);
    nd_print!(ndo, " len={} group={group}", item_len as usize - V2_PL_LEN)?;
    if ndo.vflag > 2 && item_len as usize > V2_PL_LEN {
        nd_print!(ndo, " ")?;
        rawprint(ndo, bp, ext + V2_PL_LEN, item_len as usize - V2_PL_LEN)?;
    }
    Ok(Some(after))
}

/// ikev2_ID_print, an identification payload with its whole data from
/// `-vvv` on and the identity by its type.
fn ikev2_id_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    let result = ikev2_id_body(ndo, bp, tpay, ext, item_len);
    payload_end(ndo, tpay, result)
}

fn ikev2_id_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, V2_PL_LEN)?;
    ikev2_pay_print(ndo, &npstr(tpay), bp, ext)?;
    // ike_sub0_print makes the length larger than 4.
    nd_print!(ndo, " len={}", item_len.wrapping_sub(4))?;
    let after = payload_after(ext, item_len);
    let item_len = item_len as usize;
    if ndo.vflag > 2 && item_len > 4 {
        nd_print!(ndo, " ")?;
        rawprint(ndo, bp, ext + GEN_LEN, item_len - 4)?;
    }
    if item_len < V2_PL_LEN {
        nd_print!(ndo, " [payload too short]")?;
        return Ok(Some(after));
    }

    let idtype_len = item_len - V2_PL_LEN;
    let typedata = ext + V2_PL_LEN;
    let (label, ascii) = match get_u8(bp, ext + 4)? {
        ID_IPV4_ADDR => (" ipv4:", false),
        ID_FQDN => (" fqdn:", true),
        ID_RFC822_ADDR => (" rfc822:", true),
        ID_IPV6_ADDR => (" ipv6:", false),
        ID_DER_ASN1_DN => (" dn:", false),
        ID_DER_ASN1_GN => (" gn:", false),
        ID_KEY_ID => (" keyid:", false),
        _ => return Ok(Some(after)),
    };
    nd_print!(ndo, "{label}")?;
    if ascii {
        tcheck(bp, typedata, idtype_len)?;
        ascii_print(ndo, get_bytes(bp, typedata, idtype_len)?)?;
    } else {
        rawprint(ndo, bp, typedata, idtype_len)?;
    }
    Ok(Some(after))
}

/// ikev2_auth_print, the method of an authentication payload and its data,
/// in part with `-v` and whole from `-vv` on.
fn ikev2_auth_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    let result = ikev2_auth_body(ndo, bp, tpay, ext, item_len);
    payload_end(ndo, tpay, result)
}

fn ikev2_auth_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, V2_PL_LEN)?;
    ikev2_pay_print(ndo, &npstr(tpay), bp, ext)?;
    let method = str_or_id(u32::from(get_u8(bp, ext + 4)?), V2_AUTH);
    // ike_sub0_print makes the length larger than 4.
    nd_print!(ndo, " len={} method={method}", item_len.wrapping_sub(4))?;
    let authdata = ext + V2_PL_LEN;
    if item_len > 4 {
        if ndo.vflag > 1 {
            nd_print!(ndo, " authdata=(")?;
            // A payload shorter than its header makes a huge length in the
            // original, which the check of rawprint stops.
            let len = (item_len as usize).checked_sub(V2_PL_LEN);
            rawprint(ndo, bp, authdata, len.ok_or(Goto::Trunc)?)?;
            nd_print!(ndo, ") ")?;
        } else if ndo.vflag != 0 {
            ike_show_somedata(ndo, bp, authdata)?;
        }
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev2_nonce_print, the length of a nonce and its data, in part with
/// `-v` and whole from `-vv` on.
fn ikev2_nonce_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    let result = ikev2_nonce_body(ndo, bp, ext, item_len);
    payload_end(ndo, tpay, result)
}

fn ikev2_nonce_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, GEN_LEN)?;
    ikev2_pay_print(ndo, "nonce", bp, ext)?;
    // ike_sub0_print makes the length larger than 4.
    nd_print!(ndo, " len={}", item_len.wrapping_sub(4))?;
    if ndo.vflag > 1 && item_len > 4 {
        nd_print!(ndo, " nonce=(")?;
        rawprint(ndo, bp, ext + GEN_LEN, item_len as usize - 4)?;
        nd_print!(ndo, ") ")?;
    } else if ndo.vflag != 0 && item_len > 4 {
        ike_show_somedata(ndo, bp, ext + GEN_LEN)?;
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev2_n_print, a notification with its protocol, its type and, for some
/// types, the SPI and the data.
fn ikev2_n_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    _: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    let result = ikev2_n_body(ndo, bp, ext, item_len);
    payload_end(ndo, ISAKMP_NPTYPE_N, result)
}

fn ikev2_n_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, V2_PL_LEN)?;
    ikev2_pay_print(ndo, &npstr(ISAKMP_NPTYPE_N), bp, ext)?;
    let prot_id = str_or_id(u32::from(get_u8(bp, ext + 4)?), PROTOIDSTR);
    nd_print!(ndo, " prot_id={prot_id}")?;

    let code = get_be_u16(bp, ext + 6)?;
    let known = IKEV2_NOTIFY.iter().find(|n| n.code == code);
    let showspi = known.is_none_or(|n| n.showspi);
    let showsomedata = code == IV2_NOTIFY_COOKIE;
    let name = match known {
        Some(n) => n.name,
        None if code < 8192 => "error",
        None if code < 16384 => "private-error",
        None if code < 40960 => "status",
        None => "private-status",
    };
    nd_print!(ndo, " type={code}({name})")?;

    let spi_size = usize::from(get_u8(bp, ext + 5)?);
    if showspi && spi_size != 0 {
        nd_print!(ndo, " spi=")?;
        rawprint(ndo, bp, ext + V2_PL_LEN, spi_size)?;
    }

    // The data runs to the end of the capture, past the end of the payload.
    let cp = ext + V2_PL_LEN + spi_size;
    let ep = bp.len();
    if cp < ep {
        if ndo.vflag > 3 || (showsomedata && ep - cp < 30) {
            nd_print!(ndo, " data=(")?;
            rawprint(ndo, bp, cp, ep - cp)?;
            nd_print!(ndo, ")")?;
        } else if showsomedata {
            ike_show_somedata(ndo, bp, cp)?;
        }
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev2_vid_print, a vendor ID as text and from `-vvv` on in hexadecimal.
fn ikev2_vid_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    _: Sub,
) -> Next {
    let result = ikev2_vid_body(ndo, bp, tpay, ext, item_len);
    payload_end(ndo, tpay, result)
}

fn ikev2_vid_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, GEN_LEN)?;
    ikev2_pay_print(ndo, &npstr(tpay), bp, ext)?;
    // ike_sub0_print makes the length larger than 4.
    let len = (item_len as usize).saturating_sub(4);
    nd_print!(ndo, " len={len} vid=")?;
    let vid = ext + GEN_LEN;
    tcheck(bp, vid, len)?;
    ascii_print(ndo, get_bytes(bp, vid, len)?)?;
    if ndo.vflag > 2 && len > 4 {
        nd_print!(ndo, " ")?;
        rawprint(ndo, bp, vid, len)?;
    }
    Ok(Some(payload_after(ext, item_len)))
}

/// ikev2_e_print, the encrypted payload. It prints its length, from `-vvv`
/// on its data, and with the secret of its SA from `-E` the payloads
/// inside. The payload ends the message, so its next payload type names
/// the first payload inside it and the chain stops here.
fn ikev2_e_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    sub: Sub,
) -> Next {
    let result = ikev2_e_body(ndo, bp, tpay, ext, item_len, sub);
    payload_end(ndo, tpay, result)
}

fn ikev2_e_body(
    ndo: &mut Netdissect,
    bp: &[u8],
    tpay: u8,
    ext: usize,
    item_len: u32,
    sub: Sub,
) -> Result<Option<usize>, Goto> {
    tcheck(bp, ext, GEN_LEN)?;
    ikev2_pay_print(ndo, &npstr(tpay), bp, ext)?;
    // ike_sub0_print makes the length larger than 4.
    let dlen = (item_len as usize).saturating_sub(4);
    nd_print!(ndo, " len={dlen}")?;
    if ndo.vflag > 2 && dlen > 4 {
        nd_print!(ndo, " ")?;
        rawprint(ndo, bp, ext + GEN_LEN, dlen)?;
    }
    let dat = get_bytes(bp, ext + GEN_LEN, dlen)?;

    let np = get_u8(bp, ext)?;
    let base = sub.base;
    let initiator = base.flags & ISAKMP_FLAG_I != 0;
    if let Some(pt) =
        esp_decrypt_buffer_by_ikev2_print(ndo, initiator, &base.i_ck, &base.r_ck, dat)?
    {
        let sub = Sub {
            depth: sub.depth + 1,
            ..sub
        };
        ikev2_sub_print(ndo, &pt, np, 0, sub)?;
        // The buffer that the decryption pushed.
        ndo.pop_packet_info();
    }
    Ok(None)
}

/// npfunc and NPFUNC. The encrypted payload of IKEv2 is left out, only
/// ikev2_sub0_print prints it.
fn npfunc(np: u8) -> Option<Payload> {
    let payload: Payload = match np {
        ISAKMP_NPTYPE_SA => ikev1_sa_print,
        ISAKMP_NPTYPE_P => ikev1_p_print,
        ISAKMP_NPTYPE_T => ikev1_t_print,
        ISAKMP_NPTYPE_KE | ISAKMP_NPTYPE_HASH | ISAKMP_NPTYPE_SIG | ISAKMP_NPTYPE_VID => {
            ikev1_data_print
        }
        ISAKMP_NPTYPE_ID => ikev1_id_print,
        ISAKMP_NPTYPE_CERT | ISAKMP_NPTYPE_CR => ikev1_cert_print,
        ISAKMP_NPTYPE_NONCE => ikev1_nonce_print,
        ISAKMP_NPTYPE_N => ikev1_n_print,
        ISAKMP_NPTYPE_D => ikev1_d_print,
        33 => ikev2_sa_print,
        34 => ikev2_ke_print,
        35 | 36 => ikev2_id_print,
        39 => ikev2_auth_print,
        40 => ikev2_nonce_print,
        41 => ikev2_n_print,
        43 => ikev2_vid_print,
        // Certificates, certificate requests, deletes, traffic selectors,
        // configuration and EAP.
        37 | 38 | 42 | 44 | 45 | 47 | 48 => ikev2_gen_print,
        _ => return None,
    };
    Some(payload)
}

/// ike_sub0_print, one payload.
fn ike_sub0_print(ndo: &mut Netdissect, bp: &[u8], np: u8, ext: usize, sub: Sub) -> Next {
    sub0_print(ndo, bp, np, ext, sub, npfunc(np))
}

/// ikev2_sub0_print, one payload of an IKEv2 message, where the encrypted
/// payload has a printer.
fn ikev2_sub0_print(ndo: &mut Netdissect, bp: &[u8], np: u8, ext: usize, sub: Sub) -> Next {
    let payload = if np == ISAKMP_NPTYPE_v2E {
        Some(ikev2_e_print as Payload)
    } else {
        npfunc(np)
    };
    sub0_print(ndo, bp, np, ext, sub, payload)
}

/// The body of ike_sub0_print and ikev2_sub0_print, which differ in the
/// printer of the payload.
fn sub0_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    np: u8,
    ext: usize,
    sub: Sub,
    payload: Option<Payload>,
) -> Next {
    if tcheck(bp, ext, GEN_LEN).is_err() {
        nd_print_trunc(ndo)?;
        return Ok(None);
    }
    // A payload is at least 4 bytes long. A shorter length would loop
    // forever over items of no length.
    let item_len = u32::from(get_be_u16(bp, ext + GEN_ITEM_LEN)?);
    if item_len <= 4 {
        return Ok(None);
    }
    match payload {
        Some(payload) => payload(ndo, bp, np, ext, item_len, sub),
        None => {
            nd_print!(ndo, "{}", npstr(np))?;
            Ok(Some(payload_after(ext, item_len)))
        }
    }
}

/// One payload, ike_sub0_print or ikev2_sub0_print.
type Sub0 = fn(&mut Netdissect, &[u8], u8, usize, Sub) -> Next;

/// ikev1_sub_print, a chain of payloads that starts with type `np` at
/// `ext`. Each payload is printed on its own line, indented by its depth.
fn ikev1_sub_print(ndo: &mut Netdissect, bp: &[u8], np: u8, ext: usize, sub: Sub) -> Next {
    sub_print(ndo, bp, np, ext, sub, ike_sub0_print)
}

/// ikev2_sub_print, the chain of payloads of an IKEv2 message.
fn ikev2_sub_print(ndo: &mut Netdissect, bp: &[u8], np: u8, ext: usize, sub: Sub) -> Next {
    sub_print(ndo, bp, np, ext, sub, ikev2_sub0_print)
}

/// The body of ikev1_sub_print and ikev2_sub_print, which differ in the
/// printer of one payload.
fn sub_print(ndo: &mut Netdissect, bp: &[u8], np: u8, ext: usize, sub: Sub, sub0: Sub0) -> Next {
    let mut np = np;
    let mut ext = ext;
    let mut cp = ext;
    while np != 0 {
        let item_len = match tcheck(bp, ext, GEN_LEN) {
            Ok(()) => usize::from(get_be_u16(bp, ext + GEN_ITEM_LEN)?),
            Err(_) => 0,
        };
        if tcheck(bp, ext, GEN_LEN.max(item_len)).is_err() {
            nd_print!(ndo, " [|{}]", npstr(np))?;
            return Ok(None);
        }

        let depth = sub.depth + 1;
        nd_print!(ndo, "\n{}(", "    ".repeat(depth))?;
        let next = sub0(ndo, bp, np, ext, Sub { depth, ..sub })?;
        nd_print!(ndo, ")")?;
        // A payload of no length ends the chain.
        let Some(next) = next else {
            return Ok(None);
        };
        cp = next;
        np = get_u8(bp, ext)?;
        ext = cp;
    }
    Ok(Some(cp))
}

/// ikev1_print.
fn ikev1_print(ndo: &mut Netdissect, bp: &[u8], length: u32, bp2: &[u8]) -> PrintResult {
    let phase = if get_be_u32(bp, MSGID)? == 0 { 1 } else { 2 };
    if phase == 1 {
        nd_print!(ndo, " phase {phase}")?;
    } else {
        nd_print!(ndo, " phase {phase}/others")?;
    }

    let i_ck = get_bytes(bp, I_CK, COOKIE_LEN)?;
    let side = match ndo.isakmp_cookies.find(i_ck) {
        None => {
            if iszero(bp, R_CK, COOKIE_LEN)? {
                // The first packet of the exchange.
                ndo.isakmp_cookies.record(i_ck, bp2)?;
                "I"
            } else {
                "?"
            }
        }
        Some(i) => {
            if ndo.isakmp_cookies.sidecheck(i, bp2, true)? {
                "I"
            } else if ndo.isakmp_cookies.sidecheck(i, bp2, false)? {
                "R"
            } else {
                "?"
            }
        }
    };
    nd_print!(ndo, " {side}")?;

    let etype = get_u8(bp, ETYPE)?;
    nd_print!(ndo, " {}", str_or_id(u32::from(etype), ETYPESTR))?;
    let flags = get_u8(bp, FLAGS)?;
    if flags != 0 {
        let e = if flags & ISAKMP_FLAG_E != 0 { "E" } else { "" };
        let c = if flags & ISAKMP_FLAG_C != 0 { "C" } else { "" };
        nd_print!(ndo, "[{e}{c}]")?;
    }

    if ndo.vflag != 0 {
        nd_print!(ndo, ":")?;
        let np = get_u8(bp, NP)?;
        if flags & ISAKMP_FLAG_E != 0 {
            // The payloads are encrypted.
            nd_print!(ndo, " [encrypted {}]", npstr(np))?;
        } else {
            let sub = Sub {
                proto: 0,
                depth: 0,
                base: Base::default(),
            };
            ikev1_sub_print(ndo, bp, np, ISAKMP_LEN, sub)?;
        }
    }
    len_mismatch_print(ndo, bp, length)
}

/// The end of ikev1_print and ikev2_print, the length of the message
/// against the length of the IP payload with `-v`.
fn len_mismatch_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if ndo.vflag != 0 {
        let len = get_be_u32(bp, LEN)?;
        if len != length {
            nd_print!(ndo, " (len mismatch: isakmp {len}/ip {length})")?;
        }
    }
    Ok(())
}

/// ikev2_print. The message ID tells the exchange that sets up the IKE SA
/// from the later ones.
fn ikev2_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if get_be_u32(bp, MSGID)? == 0 {
        nd_print!(ndo, " parent_sa")?;
    } else {
        nd_print!(ndo, " child_sa ")?;
    }

    let etype = get_u8(bp, ETYPE)?;
    nd_print!(ndo, " {}", str_or_id(u32::from(etype), ETYPESTR))?;
    let flags = get_u8(bp, FLAGS)?;
    if flags != 0 {
        let i = if flags & ISAKMP_FLAG_I != 0 { "I" } else { "" };
        let v = if flags & ISAKMP_FLAG_V != 0 { "V" } else { "" };
        let r = if flags & ISAKMP_FLAG_R != 0 { "R" } else { "" };
        nd_print!(ndo, "[{i}{v}{r}]")?;
    }

    if ndo.vflag != 0 {
        nd_print!(ndo, ":")?;
        let np = get_u8(bp, NP)?;
        if flags & ISAKMP_FLAG_E != 0 {
            // The payloads are encrypted.
            nd_print!(ndo, " [encrypted {}]", npstr(np))?;
        } else {
            let base = Base {
                flags,
                i_ck: get_array(bp, I_CK)?,
                r_ck: get_array(bp, R_CK)?,
            };
            let sub = Sub {
                proto: 0,
                depth: 0,
                base,
            };
            ikev2_sub_print(ndo, bp, np, ISAKMP_LEN, sub)?;
        }
    }
    len_mismatch_print(ndo, bp, length)
}

/// Prints an ISAKMP message of `length` bytes. `bp2` is the IP header in
/// front of it. print-isakmp.c, isakmp_print.
pub fn isakmp_print(ndo: &mut Netdissect, bp: &[u8], length: u32, bp2: &[u8]) -> PrintResult {
    ndo.protocol = "isakmp";
    // The secrets of `-E` for the encrypted payloads of IKEv2.
    if ndo.sa_list.is_empty() {
        esp_decodesecret_print(ndo)?;
    }
    if bp.len() < ISAKMP_LEN {
        return nd_print_trunc(ndo);
    }

    nd_print!(ndo, "isakmp")?;
    let vers = get_u8(bp, VERS)?;
    let major = (vers & ISAKMP_VERS_MAJOR) >> ISAKMP_VERS_MAJOR_SHIFT;
    let minor = (vers & ISAKMP_VERS_MINOR) >> ISAKMP_VERS_MINOR_SHIFT;
    if ndo.vflag != 0 {
        nd_print!(ndo, " {major}.{minor} msgid ")?;
        hexprint(ndo, get_bytes(bp, MSGID, 4)?)?;
    }
    if ndo.vflag > 1 {
        nd_print!(ndo, " cookie ")?;
        hexprint(ndo, get_bytes(bp, I_CK, COOKIE_LEN)?)?;
        nd_print!(ndo, "->")?;
        hexprint(ndo, get_bytes(bp, R_CK, COOKIE_LEN)?)?;
    }
    nd_print!(ndo, ":")?;

    match major {
        IKEv1_MAJOR_VERSION => ikev1_print(ndo, bp, length, bp2),
        IKEv2_MAJOR_VERSION => ikev2_print(ndo, bp, length),
        _ => Ok(()),
    }
}

/// Prints a UDP datagram on the port of NAT traversal, RFC 3948. It is a
/// keepalive, an ISAKMP message behind four zero bytes, or ESP. `bp2` is
/// the IP header of version `ver`, the last arguments go to esp_print.
/// print-isakmp.c, isakmp_rfc3948_print.
pub fn isakmp_rfc3948_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    bp2: &[u8],
    ver: u32,
    fragmented: bool,
    ttl_hl: u8,
) -> PrintResult {
    ndo.protocol = "isakmp_rfc3948";
    if length == 1 && get_u8(bp, 0)? == 0xff {
        return nd_print!(ndo, "isakmp-nat-keep-alive");
    }
    if length < 4 {
        return nd_print_trunc(ndo);
    }
    if get_be_u32(bp, 0)? == 0 {
        nd_print!(ndo, "NONESP-encap: ")?;
        return isakmp_print(ndo, bp.get(4..).unwrap_or_default(), length - 4, bp2);
    }
    nd_print!(ndo, "UDP-encap: ")?;
    esp_print(ndo, bp, length, bp2, ver, fragmented, ttl_hl)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, c_enums, read, rust_constants};

    /// A token of a C initializer, a string, NULL, a number or a brace.
    #[derive(Debug, PartialEq)]
    enum Token<'a> {
        Str(&'a str),
        Null,
        Number(u32),
        Open,
        Close,
    }

    /// The tokens of the initializer of the `n`th table `name` of the source,
    /// from its opening brace to the matching closing one. Comments are
    /// skipped.
    fn initializer<'a>(source: &'a str, name: &str, n: usize) -> Vec<Token<'a>> {
        let declaration = format!("{name}[] = {{");
        let alternative = format!("{name}[]={{");
        let start = source
            .match_indices(&declaration)
            .chain(source.match_indices(&alternative))
            .map(|(at, text)| at + text.len() - 1)
            .nth(n)
            .unwrap_or_else(|| panic!("{name}"));
        let mut rest = &source[start..];
        let mut tokens = Vec::new();
        let mut depth = 0;
        loop {
            rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
            if let Some(comment) = rest.strip_prefix("/*") {
                rest = &comment[comment.find("*/").expect("comment end") + 2..];
            } else if let Some(text) = rest.strip_prefix('"') {
                let end = text.find('"').expect("string end");
                tokens.push(Token::Str(&text[..end]));
                rest = &text[end + 1..];
            } else if let Some(after) = rest.strip_prefix("NULL") {
                tokens.push(Token::Null);
                rest = after;
            } else if let Some(after) = rest.strip_prefix('{') {
                tokens.push(Token::Open);
                depth += 1;
                rest = after;
            } else if let Some(after) = rest.strip_prefix('}') {
                tokens.push(Token::Close);
                depth -= 1;
                rest = after;
                if depth == 0 {
                    return tokens;
                }
            } else {
                let end = rest
                    .find(|c: char| !c.is_ascii_digit())
                    .expect("number end");
                tokens.push(Token::Number(rest[..end].parse().expect("number")));
                rest = &rest[end..];
            }
        }
    }

    /// The strings of a token list, with None for NULL.
    fn strings<'a>(tokens: &[Token<'a>]) -> Vec<Option<&'a str>> {
        tokens
            .iter()
            .filter_map(|token| match token {
                Token::Str(s) => Some(Some(*s)),
                Token::Null => Some(None),
                _ => None,
            })
            .collect()
    }

    /// The `n`th `static const char *name[]` of the source.
    fn c_strings<'a>(source: &'a str, name: &str, n: usize) -> Vec<Option<&'a str>> {
        strings(&initializer(source, name, n))
    }

    /// The name, the count of values and the values of an attribute.
    type Attr<'a> = (Option<&'a str>, u32, Vec<Option<&'a str>>);

    /// A table of struct attrmap, without the NULLs that end a list of
    /// values.
    fn c_attrmap<'a>(source: &'a str, name: &str) -> Vec<Attr<'a>> {
        let tokens = initializer(source, name, 0);
        // The entries are the groups at depth 2 of the outer braces.
        let mut entries = Vec::new();
        let mut i = 1;
        while tokens[i] == Token::Open {
            let name = strings(&tokens[i + 1..i + 2]).remove(0);
            let Token::Number(nvalue) = tokens[i + 2] else {
                panic!("nvalue");
            };
            let close = i
                + 3
                + tokens[i + 3..]
                    .iter()
                    .position(|t| *t == Token::Close)
                    .expect("values end");
            let mut values = strings(&tokens[i + 4..close]);
            while values.last() == Some(&None) {
                values.pop();
            }
            entries.push((name, nvalue, values));
            // The closing brace of the values and of the entry.
            i = close + 2;
        }
        entries
    }

    fn rust_attrmap(map: &[AttrMap]) -> Vec<Attr<'_>> {
        map.iter()
            .map(|entry| (entry.name, entry.nvalue, entry.value.to_vec()))
            .collect()
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-isakmp.c");
        let defines = c_defines(&source);
        let enums = c_enums(&source);
        for (name, value) in rust_constants(include_str!("print_isakmp.rs")) {
            let c = defines.get(name).or_else(|| enums.get(name));
            assert_eq!(c, Some(&value), "{name}");
        }
        assert_eq!(ISAKMP_FLAG_I, 1 << 3);
        assert!(source.contains("#define ISAKMP_FLAG_I (1 << 3)"));
        assert!(source.contains("#define ISAKMP_FLAG_V (1 << 4)"));
        assert!(source.contains("#define ISAKMP_FLAG_R (1 << 5)"));
        assert_eq!((ISAKMP_FLAG_V, ISAKMP_FLAG_R), (1 << 4, 1 << 5));

        let tables: [(&[Option<&str>], &str, usize); 20] = [
            (PROTOIDSTR, "protoidstr", 0),
            (NPSTR, "npstr", 0),
            (ETYPESTR, "etypestr", 0),
            (IKEV1_P_MAP, "ikev1_p_map", 0),
            (AH_P_MAP, "ah_p_map", 0),
            (ESP_P_MAP, "esp_p_map", 0),
            (IPCOMP_P_MAP, "ipcomp_p_map", 0),
            (IPSECIDTYPESTR, "ipsecidtypestr", 0),
            (CERTSTR, "certstr", 0),
            (CERTSTR, "certstr", 1),
            (NOTIFY_ERROR_STR, "notify_error_str", 0),
            (IPSEC_NOTIFY_ERROR_STR, "ipsec_notify_error_str", 0),
            (NOTIFY_STATUS_STR, "notify_status_str", 0),
            (IPSEC_NOTIFY_STATUS_STR, "ipsec_notify_status_str", 0),
            (IKEV2_T_TYPE_MAP, "ikev2_t_type_map", 0),
            (PRF_P_MAP, "prf_p_map", 0),
            (INTEG_P_MAP, "integ_p_map", 0),
            (ESN_P_MAP, "esn_p_map", 0),
            (GROUP_DESC, "dh_p_map", 0),
            (V2_AUTH, "v2_auth", 0),
        ];
        for (table, name, n) in tables {
            assert_eq!(table, c_strings(&source, name, n), "{name}");
        }
        assert_eq!(rust_attrmap(IPSEC_T_MAP), c_attrmap(&source, "ipsec_t_map"));
        assert_eq!(
            rust_attrmap(OAKLEY_T_MAP),
            c_attrmap(&source, "oakley_t_map")
        );
        assert_eq!(rust_attrmap(ENCR_T_MAP), c_attrmap(&source, "encr_t_map"));
    }

    /// The cases of the switch of ikev2_n_print, the value of the enum
    /// member, the name and whether the SPI is shown.
    #[test]
    fn notify_types_match_the_original() {
        let source = read("print-isakmp.c");
        let enums = c_enums(&source);
        let start = source.find("\nikev2_n_print(").expect("ikev2_n_print");
        let end = start + source[start..].find("\nikev2_d_print(").expect("end");
        let mut cases = Vec::new();
        let mut somedata = Vec::new();
        for case in source[start..end].split("case ").skip(1) {
            let member = &case[..case.find(':').expect("label")];
            let code = enums[member];
            let name = case.split('"').nth(1).expect("name");
            cases.push((code, name, case.contains("showspi = 1")));
            if case.contains("showsomedata= 1") {
                somedata.push(code);
            }
        }
        let rust: Vec<_> = IKEV2_NOTIFY
            .iter()
            .map(|n| (u64::from(n.code), n.name, n.showspi))
            .collect();
        assert_eq!(rust, cases);
        assert_eq!(somedata, [u64::from(IV2_NOTIFY_COOKIE)]);
    }

    /// The output of `print` with -n and `v` times -v.
    fn output(v: u32, print: impl FnOnce(&mut Netdissect) -> PrintResult) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            ndo.vflag = v;
            if let Err(stop) = print(&mut ndo) {
                nd_print!(ndo, " [{stop:?}]").expect("printed");
            }
        }
        String::from_utf8(out).expect("text")
    }

    /// An IPv4 header from 10.0.0.`src` to 10.0.0.`dst`.
    fn ip(src: u8, dst: u8) -> Vec<u8> {
        vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, src, 10, 0, 0, dst,
        ]
    }

    /// An ISAKMP message of IKEv1 with the cookies, the first payload type,
    /// the exchange type, the flags and the message ID, followed by
    /// `payloads`. The length field is the length of the message.
    fn message(
        i_ck: u8,
        r_ck: u8,
        np: u8,
        etype: u8,
        flags: u8,
        msgid: u32,
        payloads: &[u8],
    ) -> Vec<u8> {
        let mut m = vec![i_ck; 8];
        m.extend([r_ck; 8]);
        m.extend([np, 0x10, etype, flags]);
        m.extend(msgid.to_be_bytes());
        let len = u32::try_from(ISAKMP_LEN + payloads.len()).expect("small");
        m.extend(len.to_be_bytes());
        m.extend(payloads);
        m
    }

    /// A payload with its generic header.
    fn payload(np: u8, body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(GEN_LEN + body.len()).expect("small");
        let mut p = vec![np, 0];
        p.extend(len.to_be_bytes());
        p.extend(body);
        p
    }

    fn len(m: &[u8]) -> u32 {
        u32::try_from(m.len()).expect("small")
    }

    #[test]
    fn a_proposal_prints_its_transforms_and_attributes() {
        // An encryption attribute of the short form and a life duration of
        // the long form.
        let attrs = [
            0x80, 0x01, 0x00, 0x05, 0x00, 0x0c, 0x00, 0x04, 0, 1, 0x51, 0x80,
        ];
        let mut t = vec![1, 1, 0, 0];
        t.extend(attrs);
        let mut p = vec![1, 1, 0, 1];
        p.extend(payload(0, &t));
        let mut sa = vec![0, 0, 0, 1, 0, 0, 0, 1];
        sa.extend(payload(0, &p));
        let m = message(1, 0, ISAKMP_NPTYPE_SA, 2, 0, 0, &payload(0, &sa));
        assert_eq!(
            output(1, |ndo| isakmp_print(ndo, &m, len(&m), &ip(1, 2))),
            "isakmp 1.0 msgid 00000000: phase 1 I ident:\n    \
             (sa: doi=ipsec situation=identity\n        \
             (p: #1 protoid=isakmp transform=1\n            \
             (t: #1 id=ike (type=enc value=3des)(type=lifeduration len=4 value=00015180))))"
        );
        // Without -v the payloads are left out, and the length of the
        // message is checked only with -v.
        assert_eq!(
            output(0, |ndo| isakmp_print(ndo, &m, len(&m) + 1, &ip(1, 2))),
            "isakmp: phase 1 I ident"
        );
        assert_eq!(
            output(1, |ndo| isakmp_print(ndo, &m[..ISAKMP_LEN], 7, &ip(1, 2))),
            "isakmp 1.0 msgid 00000000: phase 1 I ident: [|sa] (len mismatch: isakmp 68/ip 7)"
        );
        // A situation other than identity alone prints the DOI as the
        // identity, like the original.
        let mut sa = vec![0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 9];
        sa.extend(payload(0, &[1, 1, 0, 0]));
        let m = message(1, 0, ISAKMP_NPTYPE_SA, 2, 0, 0, &payload(0, &sa));
        assert_eq!(
            output(1, |ndo| isakmp_print(ndo, &m, len(&m), &ip(1, 2))),
            "isakmp 1.0 msgid 00000000: phase 1 I ident:\n    \
             (sa: doi=ipsec situation=identity+secrecy ident=1\n        \
             (p: #1 protoid=isakmp transform=0 [|p]))"
        );
    }

    #[test]
    fn an_attribute_longer_than_its_transform_is_cut() {
        let t = [1, 1, 0, 0, 0x00, 0x0c, 0x00, 0x08, 0, 0, 0, 0];
        let m = message(1, 0, ISAKMP_NPTYPE_T, 2, 0, 0, &payload(0, &t));
        let mut out = String::new();
        out.push_str("isakmp 1.0 msgid 00000000: phase 1 I ident:\n    (t: #1 id=1 [|attr])");
        assert_eq!(
            output(1, |ndo| isakmp_print(ndo, &m, len(&m), &ip(1, 2))),
            out
        );
    }

    #[test]
    fn the_cookies_tell_the_initiator_from_the_responder() {
        let first = message(7, 0, 0, 2, 0, 0, &[]);
        let reply = message(7, 8, 0, 2, 0, 0, &[]);
        let unknown = message(9, 8, 0, 2, 0, 0, &[]);
        let zero = message(0, 8, 0, 2, 0, 0, &[]);
        let out = output(0, |ndo| {
            // A zero cookie matches the zeroed first entry, whose version
            // is no IP version.
            isakmp_print(ndo, &zero, 28, &ip(1, 2))?;
            isakmp_print(ndo, &first, 28, &ip(1, 2))?;
            isakmp_print(ndo, &reply, 28, &ip(2, 1))?;
            isakmp_print(ndo, &reply, 28, &ip(1, 2))?;
            isakmp_print(ndo, &reply, 28, &ip(3, 1))?;
            isakmp_print(ndo, &unknown, 28, &ip(1, 2))
        });
        assert_eq!(
            out,
            "isakmp: phase 1 ? identisakmp: phase 1 I identisakmp: phase 1 R ident\
             isakmp: phase 1 I identisakmp: phase 1 ? identisakmp: phase 1 ? ident"
        );
    }

    #[test]
    fn the_flags_and_encrypted_payloads() {
        let m = message(1, 0, ISAKMP_NPTYPE_ID, 32, 3, 5, &[]);
        assert_eq!(
            output(2, |ndo| isakmp_print(ndo, &m, 28, &ip(1, 2))),
            "isakmp 1.0 msgid 00000005 cookie 0101010101010101->0000000000000000: \
             phase 2/others I oakley-quick[EC]: [encrypted id]"
        );
        let m = message(1, 0, 0, 6, ISAKMP_FLAG_extra, 0, &[]);
        assert_eq!(
            output(0, |ndo| isakmp_print(ndo, &m, 28, &ip(1, 2))),
            "isakmp: phase 1 I #6[]"
        );
        // IKEv2 names the exchange by the message ID and has flags of its
        // own.
        let mut m = message(1, 0, 0, 2, 0, 0, &[]);
        m[VERS] = 0x20;
        assert_eq!(
            output(0, |ndo| isakmp_print(ndo, &m, 28, &ip(1, 2))),
            "isakmp: parent_sa ident"
        );
        let mut m = message(1, 0, 46, 35, 0x39, 7, &[]);
        m[VERS] = 0x20;
        assert_eq!(
            output(1, |ndo| isakmp_print(ndo, &m, 28, &ip(1, 2))),
            "isakmp 2.0 msgid 00000007: child_sa  ikev2_auth[IVR]: [encrypted v2e]"
        );
        m[VERS] = 0x30;
        assert_eq!(
            output(0, |ndo| isakmp_print(ndo, &m, 28, &ip(1, 2))),
            "isakmp:"
        );
        assert_eq!(
            output(0, |ndo| isakmp_print(ndo, &m[..27], 28, &ip(1, 2))),
            " [|isakmp]"
        );
    }

    /// The payloads after a message of phase 2 with -v.
    fn payloads(v: u32, np: u8, body: &[u8]) -> String {
        let m = message(1, 2, np, 32, 0, 1, &payload(0, body));
        let out = output(v, |ndo| isakmp_print(ndo, &m, len(&m), &ip(1, 2)));
        let cookies = if v > 1 {
            " cookie 0101010101010101->0202020202020202"
        } else {
            ""
        };
        let head =
            format!("isakmp 1.0 msgid 00000001{cookies}: phase 2/others ? oakley-quick:\n    ");
        out.strip_prefix(head.as_str())
            .unwrap_or_else(|| panic!("{out}"))
            .to_string()
    }

    #[test]
    fn identification_payloads() {
        let id = |ty: u8, data: &[u8]| {
            let mut body = vec![ty, 17, 1, 0xf4];
            body.extend(data);
            payloads(1, ISAKMP_NPTYPE_ID, &body)
        };
        assert_eq!(
            id(IPSECDOI_ID_IPV4_ADDR, &[10, 1, 2, 3]),
            "(id: idtype=IPv4 protoid=17 port=500 len=4 10.1.2.3)"
        );
        assert_eq!(
            id(IPSECDOI_ID_IPV4_ADDR, &[10, 1, 2]),
            "(id: idtype=IPv4 protoid=17 port=500 len=3 [bad: < 4])"
        );
        assert_eq!(
            id(IPSECDOI_ID_FQDN, b"a.b"),
            "(id: idtype=FQDN protoid=17 port=500 len=3 a.b)"
        );
        assert_eq!(
            id(IPSECDOI_ID_IPV4_ADDR_SUBNET, &[10, 1, 0, 0, 255, 255, 0, 0]),
            "(id: idtype=IPv4net protoid=17 port=500 len=8 10.1.0.0/255.255.0.0)"
        );
        assert_eq!(
            id(IPSECDOI_ID_IPV4_ADDR_RANGE, &[10, 1, 0, 1, 10, 1, 0, 9]),
            "(id: idtype=IPv4range protoid=17 port=500 len=8 10.1.0.1-10.1.0.9)"
        );
        let mut v6 = vec![0x20, 1, 0x0d, 0xb8];
        v6.extend([0; 12]);
        assert_eq!(
            id(IPSECDOI_ID_IPV6_ADDR, &v6),
            "(id: idtype=IPv6 protoid=17 port=500 len=16 2001:db8::)"
        );
        let mut net = v6.clone();
        net.extend([0xff; 4]);
        net.extend([0; 12]);
        assert_eq!(
            id(IPSECDOI_ID_IPV6_ADDR_SUBNET, &net),
            "(id: idtype=IPv6net protoid=17 port=500 len=32 \
             2001:db8::/0xffffffff000000000000000000000000)"
        );
        assert_eq!(
            id(IPSECDOI_ID_IPV6_ADDR_SUBNET, &v6),
            "(id: idtype=IPv6net protoid=17 port=500 len=16 [bad: < 32])"
        );
        // A key ID is printed as data, in hexadecimal from -vvv on.
        assert_eq!(
            id(11, &[0xab, 0xcd]),
            "(id: idtype=keyid protoid=17 port=500 len=2)"
        );
        assert_eq!(id(12, &[]), "(id: idtype=#12 protoid=17 port=500)");
    }

    #[test]
    fn notification_and_delete_payloads() {
        let n = |ty: u16, spi: &[u8], data: &[u8]| {
            let mut body = vec![0, 0, 0, 1, 1, u8::try_from(spi.len()).expect("small")];
            body.extend(ty.to_be_bytes());
            body.extend(spi);
            body.extend(data);
            payloads(1, ISAKMP_NPTYPE_N, &body)
        };
        assert_eq!(
            n(IPSECDOI_NTYPE_REPLAY_STATUS, &[], &[0, 0, 0, 1]),
            "(n: doi=ipsec proto=isakmp type=REPLAY-STATUS status=(replay detection enabled))"
        );
        assert_eq!(
            n(
                IPSECDOI_NTYPE_RESPONDER_LIFETIME,
                &[0xaa],
                &[0x80, 0x0b, 0, 1]
            ),
            "(n: doi=ipsec proto=isakmp type=RESPONDER-LIFETIME spi=aa attrs=((type=lifetype value=sec)))"
        );
        // The type of an unknown IPsec error is counted from 8192.
        assert_eq!(n(8193, &[], &[]), "(n: doi=ipsec proto=isakmp type=#1)");
        assert_eq!(
            n(14, &[], &(0..40).collect::<Vec<u8>>()),
            "(n: doi=ipsec proto=isakmp type=NO-PROPOSAL-CHOSEN \
             data=(00010203040506070809...1415161718191a1b1c1d1e1f2021222324252627))"
        );

        let mut d = vec![0, 0, 0, 1, 3, 2, 0, 2];
        d.extend([1, 2, 3, 4]);
        assert_eq!(
            payloads(1, ISAKMP_NPTYPE_D, &d),
            "(d: doi=ipsec proto=ipsec-esp spilen=2 nspi=2 spi=0102,0304)"
        );
    }

    #[test]
    fn nonces_and_data_payloads() {
        let data: Vec<u8> = (0..32).collect();
        assert_eq!(payloads(1, ISAKMP_NPTYPE_NONCE, &data), "(nonce: n len=32)");
        assert_eq!(
            payloads(2, ISAKMP_NPTYPE_NONCE, &data),
            "(nonce: n len=32  data=(00010203040506070809...0c0d0e0f101112131415161718191a1b1c1d1e1f))"
        );
        assert_eq!(
            payloads(3, ISAKMP_NPTYPE_KE, &[1, 2]),
            "(ke: key len=2 0102)"
        );
        assert_eq!(
            payloads(3, ISAKMP_NPTYPE_CR, &[4, 0xee]),
            "(cr: len=2 type=x509sign 04ee)"
        );
        assert_eq!(payloads(1, 20, &[1, 2]), "(pay20)");
    }

    #[test]
    fn nat_traversal_datagrams() {
        let print = |data: &[u8], length: u32| {
            output(0, |ndo| {
                isakmp_rfc3948_print(ndo, data, length, &ip(1, 2), 4, false, 64)
            })
        };
        assert_eq!(print(&[0xff], 1), "isakmp-nat-keep-alive");
        assert_eq!(print(&[0xfe], 1), " [|isakmp_rfc3948]");
        assert_eq!(print(&[0, 0, 0], 3), " [|isakmp_rfc3948]");
        assert_eq!(print(&[0, 0, 0, 0, 1], 5), "NONESP-encap:  [|isakmp]");
        let mut m = vec![0; 4];
        m.extend(message(1, 0, 0, 2, 0, 0, &[]));
        assert_eq!(print(&m, 32), "NONESP-encap: isakmp: phase 1 I ident");
        assert_eq!(print(&[0, 0, 0, 1], 4), "UDP-encap:  [|esp]");
    }

    /// The payloads of an informational exchange of IKEv2 printed with `v`
    /// times -v, after the line of the header.
    fn v2_payloads(v: u32, np: u8, payloads: &[u8]) -> String {
        let mut m = message(1, 2, np, 37, 0, 1, payloads);
        m[VERS] = 0x20;
        let out = output(v, |ndo| isakmp_print(ndo, &m, len(&m), &ip(1, 2)));
        let cookies = if v > 1 {
            " cookie 0101010101010101->0202020202020202"
        } else {
            ""
        };
        let head = format!("isakmp 2.0 msgid 00000001{cookies}: child_sa  inf2:\n    ");
        out.strip_prefix(head.as_str())
            .unwrap_or_else(|| panic!("{out}"))
            .to_string()
    }

    /// A transform of IKEv2 with its type, ID and attributes.
    fn transform(np: u8, t_type: u8, t_id: u16, attrs: &[u8]) -> Vec<u8> {
        let mut body = vec![t_type, 0];
        body.extend(t_id.to_be_bytes());
        body.extend(attrs);
        payload(np, &body)
    }

    #[test]
    fn an_ikev2_sa_prints_its_proposals_and_transforms() {
        let mut transforms = transform(3, IV2_T_ENCR, 12, &[0x80, 0x0e, 0x00, 0x80]);
        transforms.extend(transform(3, IV2_T_DH, 2, &[]));
        transforms.extend(transform(0, 9, 7, &[]));
        let mut proposal = vec![1, 1, 0, 3];
        proposal.extend(&transforms);
        let mut sa = payload(0, &payload(0, &proposal));
        sa[GEN_CRITICAL] = 0x80;
        assert_eq!(
            v2_payloads(1, 33, &sa),
            "(sa[C]: len=36\n        \
             (p: #1 protoid=isakmp transform=3 len=36\n            \
             (t: #1 type=encr id=aes (type=keylen value=0080))\n            \
             (t: #2 type=dh id=modp1024 )\n            \
             (t: #3 type=#9 id=7 )))"
        );

        // An SPI longer than the proposal skips the rest of it, and so does
        // a proposal longer than the SA.
        let sa = payload(0, &payload(0, &[1, 3, 5, 0]));
        assert_eq!(
            v2_payloads(1, 33, &sa),
            "(sa: len=8\n        (p: #1 protoid=ipsec-esp transform=0 len=8 [|p]))"
        );
        let mut sa = payload(0, &payload(0, &[1, 3, 0, 0]));
        sa[GEN_ITEM_LEN + 1] -= 1;
        assert_eq!(v2_payloads(1, 33, &sa), "(sa: len=7 [|v2sa])");
        // A transform of no length ends the proposal and the SA.
        let mut proposal = vec![1, 1, 0, 1];
        proposal.extend([0, 0, 0, 4, 0, 0, 0, 0]);
        let sa = payload(0, &payload(0, &proposal));
        assert_eq!(
            v2_payloads(1, 33, &sa),
            "(sa: len=16\n        (p: #1 protoid=isakmp transform=1 len=16 [|p])"
        );
    }

    #[test]
    fn ikev2_key_exchange_and_identification() {
        let ke = payload(0, &[0, 2, 0, 0, 1, 2, 3, 4]);
        assert_eq!(v2_payloads(1, 34, &ke), "(v2ke: len=4 group=modp1024)");
        assert_eq!(
            v2_payloads(3, 34, &ke),
            "(v2ke: len=4 group=modp1024 01020304)"
        );
        // A key exchange shorter than its header, with the bytes of the
        // header in the capture.
        let mut ke = payload(0, &[0, 2, 0, 0]);
        ke[GEN_ITEM_LEN + 1] = 6;
        assert_eq!(v2_payloads(1, 34, &ke), "(v2ke: len=6 < 8)");

        let id = |v: u32, ty: u8, data: &[u8]| {
            let mut body = vec![ty, 0, 0, 0];
            body.extend(data);
            v2_payloads(v, 35, &payload(0, &body))
        };
        assert_eq!(id(1, ID_FQDN, b"a.b\x01"), "(v2IDi: len=8 fqdn:a.b.)");
        assert_eq!(
            id(3, ID_RFC822_ADDR, b"a@b"),
            "(v2IDi: len=7 03000000614062 rfc822:a@b)"
        );
        assert_eq!(
            id(1, ID_IPV4_ADDR, &[10, 0, 0, 1]),
            "(v2IDi: len=8 ipv4:0a000001)"
        );
        assert_eq!(id(1, ID_KEY_ID, &[0xab]), "(v2IDi: len=5 keyid:ab)");
        assert_eq!(id(1, 4, &[1, 2]), "(v2IDi: len=6)");
        let mut short = payload(0, &[ID_FQDN, 0, 0, 0]);
        short[GEN_ITEM_LEN + 1] = 7;
        assert_eq!(
            v2_payloads(1, 36, &short),
            "(v2IDr: len=3 [payload too short])"
        );
    }

    #[test]
    fn ikev2_authentication_nonce_and_vendor_id() {
        let auth = payload(0, &[2, 0, 0, 0, 1, 2]);
        assert_eq!(
            v2_payloads(1, 39, &auth),
            "(v2auth: len=6 method=shared-secret data=(0102...))"
        );
        assert_eq!(
            v2_payloads(2, 39, &auth),
            "(v2auth: len=6 method=shared-secret authdata=(0102) )"
        );
        // Authentication data shorter than its header is cut.
        let mut auth = payload(0, &[9, 0, 0, 0]);
        auth[GEN_ITEM_LEN + 1] = 6;
        assert_eq!(
            v2_payloads(2, 39, &auth),
            "(v2auth: len=2 method=#9 authdata=( [|v2auth])"
        );

        let nonce = payload(0, &[0xab; 3]);
        assert_eq!(
            v2_payloads(1, 40, &nonce),
            "(nonce: len=3 data=(ababab...))"
        );
        assert_eq!(v2_payloads(2, 40, &nonce), "(nonce: len=3 nonce=(ababab) )");

        assert_eq!(
            v2_payloads(1, 43, &payload(0, b"ab\x00")),
            "(v2vid: len=3 vid=ab.)"
        );
        assert_eq!(
            v2_payloads(3, 43, &payload(0, b"abcde")),
            "(v2vid: len=5 vid=abcde 6162636465)"
        );
        // A payload of IKEv2 in an IKEv1 message has the printer of IKEv2.
        assert_eq!(payloads(1, 40, &[0xab]), "(nonce: len=1 data=(ab...))");
    }

    #[test]
    fn ikev2_notifications() {
        let n = |v: u32, prot_id: u8, code: u16, spi: &[u8], data: &[u8]| {
            let mut body = vec![prot_id, u8::try_from(spi.len()).expect("small")];
            body.extend(code.to_be_bytes());
            body.extend(spi);
            body.extend(data);
            v2_payloads(v, 41, &payload(0, &body))
        };
        assert_eq!(
            n(1, 3, 16393, &[1, 2, 3, 4], &[9]),
            "(n: prot_id=ipsec-esp type=16393(rekey_sa) spi=01020304)"
        );
        // The SPI of some types is not shown, and their data only from -vvvv
        // on. The data runs to the end of the capture.
        assert_eq!(
            n(1, 3, 16384, &[1, 2, 3, 4], &[9]),
            "(n: prot_id=ipsec-esp type=16384(initial_contact))"
        );
        assert_eq!(
            n(4, 1, 16384, &[1], &[9]),
            "(n: prot_id=isakmp type=16384(initial_contact) data=(09))"
        );
        assert_eq!(
            n(1, 0, IV2_NOTIFY_COOKIE, &[], &[1, 2]),
            "(n: prot_id=#0 type=16390(cookie) data=(0102))"
        );
        let cookie = n(1, 0, IV2_NOTIFY_COOKIE, &[], &[7; 40]);
        assert_eq!(
            cookie,
            format!(
                "(n: prot_id=#0 type=16390(cookie) data=({}...{}))",
                "07".repeat(10),
                "07".repeat(20)
            )
        );
        // Unknown types are named by their range and show their SPI.
        for (code, name) in [
            (8191, "error"),
            (8192, "private-error"),
            (16383, "private-error"),
            (40959, "status"),
            (40960, "private-status"),
        ] {
            assert_eq!(
                n(1, 2, code, &[5], &[]),
                format!("(n: prot_id=ipsec-ah type={code}({name}) spi=05)")
            );
        }
    }

    #[test]
    fn other_ikev2_payloads_print_their_length() {
        let cert = payload(0, &[1, 2]);
        assert_eq!(v2_payloads(1, 37, &cert), "(v2cert: len=2)");
        assert_eq!(v2_payloads(3, 37, &cert), "(v2cert: len=2 0102)");
        assert_eq!(v2_payloads(1, 44, &cert), "(v2TSi: len=2)");
        assert_eq!(v2_payloads(1, 48, &cert), "(v2eap: len=2)");
        // The encrypted payload ends the chain whatever its next type.
        let mut e = payload(40, &[1, 2, 3, 4, 5]);
        e.extend(payload(0, &[0xab]));
        assert_eq!(v2_payloads(1, 46, &e), "(v2e: len=5)");
        assert_eq!(v2_payloads(3, 46, &e), "(v2e: len=5 0102030405)");
        // An IKEv1 message names the encrypted payload only.
        assert_eq!(payloads(1, 46, &[1, 2]), "(v2e)");
        // Payloads of IKEv1 have their own printers in IKEv2 messages.
        assert_eq!(v2_payloads(1, 10, &payload(0, &[0xab])), "(nonce: n len=1)");
    }

    #[test]
    fn damaged_messages_do_not_panic() {
        let mut seed = 0x1234_5678_u32;
        let mut next = || {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (seed >> 16) as u8
        };
        for round in 0..3000 {
            let size = 28 + usize::from(next()) % 120;
            let mut m: Vec<u8> = (0..size).map(|_| next()).collect();
            m[VERS] = if round % 3 == 0 { 0x20 } else { 0x10 };
            m[FLAGS] &= !ISAKMP_FLAG_E;
            m[NP] %= 50;
            // Payload types of both versions and short lengths that lead
            // into the printers.
            for at in (28..m.len()).step_by(4) {
                if next() % 2 == 0 {
                    m[at] = next() % 50;
                }
                if let Some(len) = m.get_mut(at + 2) {
                    *len = 0;
                }
            }
            let v = round % 5;
            let ip = if round % 2 == 0 {
                ip(1, 2)
            } else {
                vec![0x60; 40]
            };
            let _ = output(v, |ndo| isakmp_print(ndo, &m, len(&m), &ip));
            let _ = output(v, |ndo| {
                isakmp_rfc3948_print(ndo, &m, len(&m), &ip, 4, false, 64)
            });
        }
    }
}
