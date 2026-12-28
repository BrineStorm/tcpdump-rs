// Copyright (c) 1992, 1993, 1994, 1995, 1996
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

//! Calls of the portmapper of Sun RPC. print-sunrpc.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{get_be_u32, get_u8, tcheck_len_longjmp};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::rpc_msg::{CB_PROC, CB_VERS, RM_XID};
use crate::util_print::tok2str;

/// The port of the portmapper.
const SUNRPC_PMAPPORT: u16 = 111;

const SUNRPC_PMAPPROC_NULL: u32 = 0;
const SUNRPC_PMAPPROC_SET: u32 = 1;
const SUNRPC_PMAPPROC_UNSET: u32 = 2;
const SUNRPC_PMAPPROC_GETPORT: u32 = 3;
const SUNRPC_PMAPPROC_DUMP: u32 = 4;
const SUNRPC_PMAPPROC_CALLIT: u32 = 5;

const PROC2STR: &[(u32, &str)] = &[
    (SUNRPC_PMAPPROC_NULL, "null"),
    (SUNRPC_PMAPPROC_SET, "set"),
    (SUNRPC_PMAPPROC_UNSET, "unset"),
    (SUNRPC_PMAPPROC_GETPORT, "getport"),
    (SUNRPC_PMAPPROC_DUMP, "dump"),
    (SUNRPC_PMAPPROC_CALLIT, "call"),
];

/// The size of struct sunrpc_msg, whose larger member is the call body.
const SUNRPC_MSG_LEN: usize = 32;
/// `rm_call.cb_rpcvers`.
const CB_RPCVERS: usize = 8;
/// `rm_call.cb_prog`.
const CB_PROG: usize = 12;
/// rpc_msg.h, SUNRPC_MSG_VERSION.
const SUNRPC_MSG_VERSION: u32 = 2;

/// Prints an RPC call `bp` of `length` bytes inside the IP packet `bp2`.
/// print-sunrpc.c, sunrpc_print.
pub fn sunrpc_print(ndo: &mut Netdissect, bp: &[u8], length: u32, bp2: &[u8]) -> PrintResult {
    ndo.protocol = "sunrpc";
    tcheck_len_longjmp(bp, 0, SUNRPC_MSG_LEN)?;

    let srcid = format!("0x{:x}", get_be_u32(bp, RM_XID)?);
    let dstid = if ndo.nflag == 0 {
        "sunrpc".to_owned()
    } else {
        format!("0x{SUNRPC_PMAPPORT:x}")
    };
    let (src, dst) = match get_u8(bp2, 0)? >> 4 {
        4 => (
            get_ipaddr_string(ndo, bp2, 12)?,
            get_ipaddr_string(ndo, bp2, 16)?,
        ),
        6 => (
            get_ip6addr_string(ndo, bp2, 8)?,
            get_ip6addr_string(ndo, bp2, 24)?,
        ),
        _ => ("?".to_owned(), "?".to_owned()),
    };
    nd_print!(ndo, "{src}.{srcid} > {dst}.{dstid}: {length}")?;

    let proc = get_be_u32(bp, CB_PROC)?;
    match tok2str(PROC2STR, proc) {
        Some(name) => nd_print!(ndo, " {name}")?,
        None => nd_print!(ndo, "  proc #{proc}")?,
    }
    let x = get_be_u32(bp, CB_RPCVERS)?;
    if x != SUNRPC_MSG_VERSION {
        nd_print!(ndo, " [rpcver {x}]")?;
    }

    if matches!(
        proc,
        SUNRPC_PMAPPROC_SET
            | SUNRPC_PMAPPROC_UNSET
            | SUNRPC_PMAPPROC_GETPORT
            | SUNRPC_PMAPPROC_CALLIT
    ) {
        let prog = get_be_u32(bp, CB_PROG)?;
        if ndo.nflag == 0 {
            // progstr, whose buffer has 32 bytes with the NUL.
            match (ndo.rpc_name)(prog) {
                Some(name) => {
                    ndo.write_raw(b" ")?;
                    ndo.write_raw(name.get(..31).unwrap_or(&name))?;
                }
                None => nd_print!(ndo, " #{prog}")?,
            }
        } else {
            nd_print!(ndo, " {prog}")?;
        }
        nd_print!(ndo, ".{}", get_be_u32(bp, CB_VERS)?)?;
    }
    Ok(())
}
