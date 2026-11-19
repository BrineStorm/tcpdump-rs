// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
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

//! The printer of NFS, the Network File System, after print-nfs.c.
//!
//! A printer gets the RPC message from its XID on and the IP header of the
//! packet, which the map of XIDs uses to match replies with requests.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::{get_ip6addr_string, get_ipaddr_string};
use crate::extract::{after, get_be_u32, get_be_u64, get_bytes, get_u8, tcheck_len};
use crate::netdissect::{
    Goto, Netdissect, PrintResult, Stop, Truncated, nd_print, tcheck, trunc_here,
};
use crate::nfs::*;
use crate::parsenfsfh::parse_fh;
use crate::rpc_msg::*;
use crate::util_print::{
    fn_print_str, nd_print_invalid, nd_print_trunc, nd_printn, tok2str_or_else,
};

/// The procedures of version 2 with the numbers of version 3.
const NFSV3_PROCID: [u32; NFS_NPROCS as usize] = [
    NFSPROC_NULL,
    NFSPROC_GETATTR,
    NFSPROC_SETATTR,
    NFSPROC_NOOP,
    NFSPROC_LOOKUP,
    NFSPROC_READLINK,
    NFSPROC_READ,
    NFSPROC_NOOP,
    NFSPROC_WRITE,
    NFSPROC_CREATE,
    NFSPROC_REMOVE,
    NFSPROC_RENAME,
    NFSPROC_LINK,
    NFSPROC_SYMLINK,
    NFSPROC_MKDIR,
    NFSPROC_RMDIR,
    NFSPROC_READDIR,
    NFSPROC_FSSTAT,
    NFSPROC_NOOP,
    NFSPROC_NOOP,
    NFSPROC_NOOP,
    NFSPROC_NOOP,
    NFSPROC_NOOP,
    NFSPROC_NOOP,
    NFSPROC_NOOP,
    NFSPROC_NOOP,
];

const NFSPROC_STR: &[(u32, &str)] = &[
    (NFSPROC_NOOP, "nop"),
    (NFSPROC_NULL, "null"),
    (NFSPROC_GETATTR, "getattr"),
    (NFSPROC_SETATTR, "setattr"),
    (NFSPROC_LOOKUP, "lookup"),
    (NFSPROC_ACCESS, "access"),
    (NFSPROC_READLINK, "readlink"),
    (NFSPROC_READ, "read"),
    (NFSPROC_WRITE, "write"),
    (NFSPROC_CREATE, "create"),
    (NFSPROC_MKDIR, "mkdir"),
    (NFSPROC_SYMLINK, "symlink"),
    (NFSPROC_MKNOD, "mknod"),
    (NFSPROC_REMOVE, "remove"),
    (NFSPROC_RMDIR, "rmdir"),
    (NFSPROC_RENAME, "rename"),
    (NFSPROC_LINK, "link"),
    (NFSPROC_READDIR, "readdir"),
    (NFSPROC_READDIRPLUS, "readdirplus"),
    (NFSPROC_FSSTAT, "fsstat"),
    (NFSPROC_FSINFO, "fsinfo"),
    (NFSPROC_PATHCONF, "pathconf"),
    (NFSPROC_COMMIT, "commit"),
];

/// The errors of the servers, by the numbers of SunOS. print-nfs.c,
/// status2str.
const STATUS2STR: &[(u32, &str)] = &[
    (1, "Operation not permitted"),
    (2, "No such file or directory"),
    (5, "Input/output error"),
    (6, "Device not configured"),
    (11, "Resource deadlock avoided"),
    (12, "Cannot allocate memory"),
    (13, "Permission denied"),
    (17, "File exists"),
    (18, "Cross-device link"),
    (19, "Operation not supported by device"),
    (20, "Not a directory"),
    (21, "Is a directory"),
    (22, "Invalid argument"),
    (26, "Text file busy"),
    (27, "File too large"),
    (28, "No space left on device"),
    (30, "Read-only file system"),
    (31, "Too many links"),
    (45, "Operation not supported"),
    (62, "Too many levels of symbolic links"),
    (63, "File name too long"),
    (66, "Directory not empty"),
    (69, "Disc quota exceeded"),
    (70, "Stale NFS file handle"),
    (71, "Too many levels of remote in path"),
    (99, "Write cache flushed to disk"),
    (10001, "Illegal NFS file handle"),
    (10002, "Update synchronization mismatch"),
    (10003, "READDIR/READDIRPLUS cookie is stale"),
    (10004, "Operation not supported"),
    (10005, "Buffer or request is too small"),
    (10006, "Unspecified error on server"),
    (10007, "Object of that type not supported"),
    (10008, "Request couldn't be completed in time"),
];

const NFSV3_WRITEMODES: &[(u32, &str)] = &[(0, "unstable"), (1, "datasync"), (2, "filesync")];

const TYPE2STR: &[(u32, &str)] = &[
    (NFNON, "NON"),
    (NFREG, "REG"),
    (NFDIR, "DIR"),
    (NFBLK, "BLK"),
    (NFCHR, "CHR"),
    (NFLNK, "LNK"),
    (NFFIFO, "FIFO"),
];

const SUNRPC_AUTH_STR: &[(u32, &str)] = &[
    (SUNRPC_AUTH_OK, "OK"),
    (SUNRPC_AUTH_BADCRED, "Bogus Credentials (seal broken)"),
    (
        SUNRPC_AUTH_REJECTEDCRED,
        "Rejected Credentials (client should begin new session)",
    ),
    (SUNRPC_AUTH_BADVERF, "Bogus Verifier (seal broken)"),
    (SUNRPC_AUTH_REJECTEDVERF, "Verifier expired or was replayed"),
    (SUNRPC_AUTH_TOOWEAK, "Credentials are too weak"),
    (SUNRPC_AUTH_INVALIDRESP, "Bogus response verifier"),
    (SUNRPC_AUTH_FAILED, "Unknown failure"),
];

const SUNRPC_STR: &[(u32, &str)] = &[
    (SUNRPC_PROG_UNAVAIL, "PROG_UNAVAIL"),
    (SUNRPC_PROG_MISMATCH, "PROG_MISMATCH"),
    (SUNRPC_PROC_UNAVAIL, "PROC_UNAVAIL"),
    (SUNRPC_GARBAGE_ARGS, "GARBAGE_ARGS"),
    (SUNRPC_SYSTEM_ERR, "SYSTEM_ERR"),
];

/// The count of requests that the map of XIDs remembers.
const XIDMAPSIZE: usize = 64;

/// A request that a reply may answer. print-nfs.c, struct xid_map_entry.
#[derive(Debug, Default, Clone, Copy)]
struct XidMapEntry {
    xid: u32,
    /// 4 or 6, and 0 for an entry that was never written.
    ipver: u8,
    /// The addresses of IPv4 take the first 4 bytes.
    client: [u8; 16],
    server: [u8; 16],
    proc: u32,
    vers: u32,
}

/// The recent requests, kept as a ring. The statics `xid_map`,
/// `xid_map_next` and `xid_map_hint` of print-nfs.c.
#[derive(Debug)]
pub struct XidMap {
    entries: [XidMapEntry; XIDMAPSIZE],
    next: usize,
    hint: usize,
}

impl XidMap {
    pub fn new() -> Self {
        XidMap {
            entries: [XidMapEntry::default(); XIDMAPSIZE],
            next: 0,
            hint: 0,
        }
    }
}

impl Default for XidMap {
    fn default() -> Self {
        Self::new()
    }
}

/// The IP version and the places of the source and the destination
/// address in the IP header `ip`.
fn ip_addresses(ip: &[u8]) -> Option<(u8, usize, usize, usize)> {
    match get_u8(ip, 0).ok()? >> 4 {
        4 => Some((4, 12, 16, 4)),
        6 => Some((6, 8, 24, 16)),
        _ => None,
    }
}

/// Remembers the request `rp` that came in the IP packet `ip`. Returns
/// false when the procedure number is cut off. print-nfs.c, xid_map_enter.
fn xid_map_enter(ndo: &mut Netdissect, rp: &[u8], ip: &[u8]) -> Result<bool, Truncated> {
    if tcheck_len(rp, CB_PROC, 4).is_err() {
        return Ok(false);
    }
    let Some((ipver, src, dst, len)) = ip_addresses(ip) else {
        return Ok(true);
    };
    let map = &mut ndo.nfs_xid_map;
    let at = map.next;
    map.next = (map.next + 1) % XIDMAPSIZE;
    let Some(entry) = map.entries.get_mut(at) else {
        return Ok(true);
    };
    entry.xid = get_be_u32(rp, RM_XID)?;
    entry.ipver = ipver;
    // An IPv4 address leaves the rest of an older IPv6 address in place.
    copy_prefix(&mut entry.client, get_bytes(ip, src, len)?);
    copy_prefix(&mut entry.server, get_bytes(ip, dst, len)?);
    entry.proc = get_be_u32(rp, CB_PROC)?;
    entry.vers = get_be_u32(rp, CB_VERS)?;
    Ok(true)
}

fn copy_prefix(to: &mut [u8; 16], from: &[u8]) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = *from;
    }
}

/// The procedure and the version of the request that the reply `rp` in
/// the IP packet `ip` answers. print-nfs.c, xid_map_find.
fn xid_map_find(
    ndo: &mut Netdissect,
    rp: &[u8],
    ip: &[u8],
) -> Result<Option<(u32, u32)>, Truncated> {
    let xid = get_be_u32(rp, RM_XID)?;
    let version = get_u8(ip, 0)? >> 4;
    let addresses = ip_addresses(ip);
    let map = &mut ndo.nfs_xid_map;
    // The search starts where the last one found its entry.
    for i in (map.hint..XIDMAPSIZE).chain(0..map.hint) {
        let Some(entry) = map.entries.get(i) else {
            continue;
        };
        if entry.ipver != version || entry.xid != xid {
            continue;
        }
        let Some((_, src, dst, len)) = addresses else {
            continue;
        };
        // The reply goes from the server to the client.
        let server = entry.server.get(..len).unwrap_or_default();
        let client = entry.client.get(..len).unwrap_or_default();
        if get_bytes(ip, src, len)? == server && get_bytes(ip, dst, len)? == client {
            map.hint = i;
            return Ok(Some((entry.proc, entry.vers)));
        }
    }
    Ok(None)
}

/// Prints the addresses of the IP header `ip` with the "ports" `s` and
/// `d`. print-nfs.c, nfsaddr_print.
fn nfsaddr_print(ndo: &mut Netdissect, ip: &[u8], s: &str, d: &str) -> PrintResult {
    let (srcaddr, dstaddr) = match get_u8(ip, 0)? >> 4 {
        4 => (
            get_ipaddr_string(ndo, ip, 12)?,
            get_ipaddr_string(ndo, ip, 16)?,
        ),
        6 => (
            get_ip6addr_string(ndo, ip, 8)?,
            get_ip6addr_string(ndo, ip, 24)?,
        ),
        _ => ("?".to_owned(), "?".to_owned()),
    };
    nd_print!(ndo, "{srcaddr}.{s} > {dstaddr}.{d}: ")
}

/// The attributes that a client sets on a new node of version 3, as
/// parse_sattr3 of print-nfs.c reads them. A field that is not set stays 0.
#[derive(Debug, Default)]
struct Sattr3 {
    modeset: u32,
    mode: u32,
    uidset: u32,
    uid: u32,
    gidset: u32,
    gid: u32,
    atimetype: u32,
    atime: (u32, u32),
    mtimetype: u32,
    mtime: (u32, u32),
}

/// Reads a `sattr3` at `dp` and returns it with the offset after it.
/// print-nfs.c, parse_sattr3.
fn parse_sattr3(rp: &[u8], dp: usize) -> Result<(Sattr3, usize), Truncated> {
    let mut dp = dp;
    let mut next = || {
        let value = get_be_u32(rp, dp);
        dp = dp.saturating_add(4);
        value
    };
    // A field follows its flag when the flag is set.
    let mut field = |set: bool| -> Result<u32, Truncated> { if set { next() } else { Ok(0) } };
    let modeset = field(true)?;
    let mode = field(modeset != 0)?;
    let uidset = field(true)?;
    let uid = field(uidset != 0)?;
    let gidset = field(true)?;
    let gid = field(gidset != 0)?;
    // The size is read as one word, as in the original, and never printed.
    let sizeset = field(true)?;
    field(sizeset != 0)?;
    let atimetype = field(true)?;
    let atime = (
        field(atimetype == NFSV3SATTRTIME_TOCLIENT)?,
        field(atimetype == NFSV3SATTRTIME_TOCLIENT)?,
    );
    let mtimetype = field(true)?;
    let mtime = (
        field(mtimetype == NFSV3SATTRTIME_TOCLIENT)?,
        field(mtimetype == NFSV3SATTRTIME_TOCLIENT)?,
    );
    let sa3 = Sattr3 {
        modeset,
        mode,
        uidset,
        uid,
        gidset,
        gid,
        atimetype,
        atime,
        mtimetype,
        mtime,
    };
    Ok((sa3, dp))
}

/// print-nfs.c, print_sattr3.
fn print_sattr3(ndo: &mut Netdissect, sa3: &Sattr3, verbose: u32) -> PrintResult {
    if sa3.modeset != 0 {
        nd_print!(ndo, " mode {:o}", sa3.mode)?;
    }
    if sa3.uidset != 0 {
        nd_print!(ndo, " uid {}", sa3.uid)?;
    }
    if sa3.gidset != 0 {
        nd_print!(ndo, " gid {}", sa3.gid)?;
    }
    if verbose > 1 {
        // The nanoseconds are printed as microseconds, as in the original.
        if sa3.atimetype == NFSV3SATTRTIME_TOCLIENT {
            nd_print!(ndo, " atime {}.{:06}", sa3.atime.0, sa3.atime.1)?;
        }
        if sa3.mtimetype == NFSV3SATTRTIME_TOCLIENT {
            nd_print!(ndo, " mtime {}.{:06}", sa3.mtime.0, sa3.mtime.1)?;
        }
    }
    Ok(())
}

/// Prints the reply `bp` of `length` bytes over UDP with its addresses,
/// which `-T rpc` chooses. print-nfs.c, nfsreply_print.
pub fn nfsreply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, ip: &[u8]) -> PrintResult {
    ndo.protocol = "nfs";
    let srcid = if ndo.nflag == 0 {
        "nfs".to_owned()
    } else {
        NFS_PORT.to_string()
    };
    let dstid = get_be_u32(bp, RM_XID)?.to_string();
    nfsaddr_print(ndo, ip, &srcid, &dstid)?;
    nfsreply_noaddr_print(ndo, bp, length, ip)
}

/// Prints the reply `bp` of `length` bytes. print-nfs.c,
/// nfsreply_noaddr_print.
pub fn nfsreply_noaddr_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    ip: &[u8],
) -> PrintResult {
    ndo.protocol = "nfs";
    trunc_here(ndo, |ndo| {
        tcheck(bp, RP_STAT, 4)?;
        match get_be_u32(bp, RP_STAT)? {
            SUNRPC_MSG_ACCEPTED => {
                nd_print!(ndo, "reply ok {length}")?;
                if let Some((proc, vers)) = xid_map_find(ndo, bp, ip)? {
                    interp_reply(ndo, bp, proc, vers, length)?;
                }
            }
            SUNRPC_MSG_DENIED => {
                nd_print!(ndo, "reply ERR {length}: ")?;
                tcheck(bp, RJ_STAT, 4)?;
                match get_be_u32(bp, RJ_STAT)? {
                    SUNRPC_RPC_MISMATCH => {
                        tcheck(bp, RJ_VERS_HIGH, 4)?;
                        let rlow = get_be_u32(bp, RJ_VERS_LOW)?;
                        let rhigh = get_be_u32(bp, RJ_VERS_HIGH)?;
                        nd_print!(ndo, "RPC Version mismatch ({rlow}-{rhigh})")?;
                    }
                    SUNRPC_AUTH_ERROR => {
                        tcheck(bp, RJ_WHY, 4)?;
                        let why = tok2str_or_else(SUNRPC_AUTH_STR, get_be_u32(bp, RJ_WHY)?, |v| {
                            format!("Invalid failure code {v}")
                        });
                        nd_print!(ndo, "Auth {why}")?;
                    }
                    rstat => nd_print!(ndo, "Unknown reason for rejecting rpc message {rstat}")?,
                }
            }
            reply_stat => nd_print!(ndo, "reply Unknown rpc response code={reply_stat} {length}")?,
        }
        Ok(())
    })
}

/// Prints the results of the procedure `proc` of version `vers` in the
/// accepted reply `rp` of `length` bytes. print-nfs.c, interp_reply.
fn interp_reply(ndo: &mut Netdissect, rp: &[u8], proc: u32, vers: u32, length: u32) -> PrintResult {
    let (proc, v3) = procedure_print(ndo, proc, vers)?;
    // An error that the reply reports ends it with no mark of a cut.
    let mut nfserr = false;
    match results_print(ndo, rp, proc, v3, length, &mut nfserr) {
        Ok(()) => Ok(()),
        Err(Goto::Trunc) if nfserr => Ok(()),
        Err(Goto::Trunc) => nd_print_trunc(ndo),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The switch of print-nfs.c, interp_reply.
fn results_print(
    ndo: &mut Netdissect,
    rp: &[u8],
    proc: u32,
    v3: bool,
    length: u32,
    nfserr: &mut bool,
) -> Result<(), Goto> {
    if !(NFSPROC_GETATTR..=NFSPROC_COMMIT).contains(&proc) {
        return Ok(());
    }
    let dp = parserep(ndo, rp, length, nfserr)?;
    let vflag = ndo.vflag;
    let not_quiet = u32::from(ndo.qflag == 0);
    match proc {
        NFSPROC_GETATTR => parseattrstat(ndo, rp, dp, not_quiet, v3, nfserr),
        NFSPROC_SETATTR if v3 => parsewccres(ndo, rp, dp, vflag, nfserr).map(drop),
        NFSPROC_SETATTR => parseattrstat(ndo, rp, dp, not_quiet, false, nfserr),
        NFSPROC_LOOKUP if v3 => {
            let (mut dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
            if !er {
                dp = parsefh(ndo, rp, dp, v3)?;
                dp = parse_post_op_attr(ndo, rp, dp, vflag)?;
            }
            if vflag > 1 {
                nd_print!(ndo, " post dattr:")?;
                parse_post_op_attr(ndo, rp, dp, vflag)?;
            }
            Ok(())
        }
        NFSPROC_LOOKUP => parsediropres(ndo, rp, dp, nfserr),
        NFSPROC_ACCESS => {
            let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
            if vflag != 0 {
                nd_print!(ndo, " attr:")?;
            }
            let dp = parse_post_op_attr(ndo, rp, dp, vflag)?;
            if !er {
                nd_print!(ndo, " c {:04x}", get_be_u32(rp, dp)?)?;
            }
            Ok(())
        }
        NFSPROC_READLINK => parselinkres(ndo, rp, dp, v3, nfserr),
        NFSPROC_READ if v3 => {
            let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
            let dp = parse_post_op_attr(ndo, rp, dp, vflag)?;
            if !er && vflag != 0 {
                nd_print!(ndo, " {} bytes", get_be_u32(rp, dp)?)?;
                if get_be_u32(rp, dp + 4)? != 0 {
                    nd_print!(ndo, " EOF")?;
                }
            }
            Ok(())
        }
        NFSPROC_READ => parseattrstat(ndo, rp, dp, vflag, false, nfserr),
        NFSPROC_WRITE if v3 => {
            let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
            let dp = parse_wcc_data(ndo, rp, dp, vflag)?;
            if !er && vflag != 0 {
                nd_print!(ndo, " {} bytes", get_be_u32(rp, dp)?)?;
                if vflag > 1 {
                    let mode = get_be_u32(rp, dp + 4)?;
                    // tok2str prints an unknown value with "#%d".
                    let mode =
                        tok2str_or_else(NFSV3_WRITEMODES, mode, |v| format!("#{}", v as i32));
                    nd_print!(ndo, " <{mode}>")?;
                    nd_print!(ndo, " verf {:x}", get_be_u64(rp, dp + 8)?)?;
                }
            }
            Ok(())
        }
        NFSPROC_WRITE => parseattrstat(ndo, rp, dp, vflag, false, nfserr),
        NFSPROC_CREATE | NFSPROC_MKDIR if v3 => {
            parsecreateopres(ndo, rp, dp, vflag, nfserr).map(drop)
        }
        NFSPROC_CREATE | NFSPROC_MKDIR => parsediropres(ndo, rp, dp, nfserr),
        NFSPROC_SYMLINK if v3 => parsecreateopres(ndo, rp, dp, vflag, nfserr).map(drop),
        NFSPROC_MKNOD => parsecreateopres(ndo, rp, dp, vflag, nfserr).map(drop),
        NFSPROC_REMOVE | NFSPROC_RMDIR if v3 => parsewccres(ndo, rp, dp, vflag, nfserr).map(drop),
        NFSPROC_RENAME if v3 => {
            let (dp, _) = parsestatus(ndo, rp, dp, nfserr)?;
            if vflag != 0 {
                nd_print!(ndo, " from:")?;
                let dp = parse_wcc_data(ndo, rp, dp, vflag)?;
                nd_print!(ndo, " to:")?;
                parse_wcc_data(ndo, rp, dp, vflag)?;
            }
            Ok(())
        }
        NFSPROC_LINK if v3 => {
            let (dp, _) = parsestatus(ndo, rp, dp, nfserr)?;
            if vflag != 0 {
                nd_print!(ndo, " file POST:")?;
                let dp = parse_post_op_attr(ndo, rp, dp, vflag)?;
                nd_print!(ndo, " dir:")?;
                parse_wcc_data(ndo, rp, dp, vflag)?;
            }
            Ok(())
        }
        NFSPROC_SYMLINK | NFSPROC_REMOVE | NFSPROC_RMDIR | NFSPROC_RENAME | NFSPROC_LINK => {
            parsestatus(ndo, rp, dp, nfserr).map(drop)
        }
        NFSPROC_READDIR if !v3 => parserddires(ndo, rp, dp, nfserr),
        NFSPROC_READDIR | NFSPROC_READDIRPLUS => {
            parsev3rddirres(ndo, rp, dp, vflag, nfserr).map(drop)
        }
        NFSPROC_FSSTAT => parsestatfs(ndo, rp, dp, v3, nfserr),
        NFSPROC_FSINFO => parsefsinfo(ndo, rp, dp, nfserr),
        NFSPROC_PATHCONF => parsepathconf(ndo, rp, dp, nfserr),
        _ => {
            // The original goes on after a cut here without a mark. With
            // -vv it then reads the verifier at a null pointer, and the
            // port marks the cut instead.
            let dp = match parsewccres(ndo, rp, dp, vflag, nfserr) {
                Err(Goto::Trunc) if vflag <= 1 => return Ok(()),
                dp => dp?,
            };
            if vflag > 1 {
                nd_print!(ndo, " verf {:x}", get_be_u64(rp, dp)?)?;
            }
            Ok(())
        }
    }
}

/// The offset of the results of the accepted reply `rp` of `length`
/// bytes, after the verifier and the status of RPC. print-nfs.c, parserep.
fn parserep(
    ndo: &mut Netdissect,
    rp: &[u8],
    length: u32,
    nfserr: &mut bool,
) -> Result<usize, Goto> {
    let len = get_be_u32(rp, AR_VERF + 4)?;
    if len >= length {
        return Err(Goto::Trunc);
    }
    let dp = skip_opaque(AR_VERF, len);
    let astat = get_be_u32(rp, dp)?;
    if astat != SUNRPC_SUCCESS {
        let name = tok2str_or_else(SUNRPC_STR, astat, |v| format!("ar_stat {v}"));
        nd_print!(ndo, " {name}")?;
        *nfserr = true;
        return Err(Goto::Trunc);
    }
    Ok(dp + 4)
}

/// Prints the error of the server at `dp`, if any. Returns the offset
/// after the status and whether it is an error. print-nfs.c, parsestatus.
fn parsestatus(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    nfserr: &mut bool,
) -> Result<(usize, bool), Goto> {
    let errnum = get_be_u32(rp, dp)?;
    if errnum != 0 {
        if ndo.qflag == 0 {
            let name = tok2str_or_else(STATUS2STR, errnum, |v| format!("unk {v}"));
            nd_print!(ndo, " ERROR: {name}")?;
        }
        *nfserr = true;
    }
    Ok((dp + 4, errnum != 0))
}

/// Prints the attributes of a file at `dp` and returns the offset after
/// them. print-nfs.c, parsefattr.
fn parsefattr(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    verbose: u32,
    v3: bool,
) -> Result<usize, Goto> {
    let at = |offset: usize| dp.saturating_add(offset);
    let word = |offset: usize| get_be_u32(rp, at(offset));
    // The fields up to fa_gid.
    tcheck(rp, at(16), 4)?;
    if verbose != 0 {
        let ty = tok2str_or_else(TYPE2STR, word(0)?, |v| format!("unk-ft {v} "));
        let (mode, uid, gid) = (word(4)?, word(12)? as i32, word(16)? as i32);
        nd_print!(ndo, " {ty} {mode:o} ids {uid}/{gid}")?;
        if v3 {
            nd_print!(ndo, " sz {}", get_be_u64(rp, at(20))?)?;
        } else {
            nd_print!(ndo, " sz {}", word(20)?)?;
        }
    }
    if verbose > 1 {
        if v3 {
            tcheck(rp, at(76), 8)?;
            nd_print!(ndo, " nlink {} rdev {}/{}", word(8)?, word(36)?, word(40)?)?;
            nd_print!(ndo, " fsid {:x}", get_be_u64(rp, at(44))?)?;
            nd_print!(ndo, " fileid {:x}", get_be_u64(rp, at(52))?)?;
            nd_print!(ndo, " a/m/ctime {}.{:06}", word(60)?, word(64)?)?;
            nd_print!(ndo, " {}.{:06}", word(68)?, word(72)?)?;
            nd_print!(ndo, " {}.{:06}", word(76)?, word(80)?)?;
        } else {
            tcheck(rp, at(60), 8)?;
            let (nlink, rdev, fsid, fileid) = (word(8)?, word(28)?, word(36)?, word(40)?);
            nd_print!(
                ndo,
                " nlink {nlink} rdev 0x{rdev:x} fsid 0x{fsid:x} nodeid 0x{fileid:x} a/m/ctime"
            )?;
            nd_print!(ndo, " {}.{:06}", word(44)?, word(48)?)?;
            nd_print!(ndo, " {}.{:06}", word(52)?, word(56)?)?;
            nd_print!(ndo, " {}.{:06}", word(60)?, word(64)?)?;
        }
    }
    Ok(at(if v3 { NFSX_V3FATTR } else { NFSX_V2FATTR }))
}

/// print-nfs.c, parseattrstat.
fn parseattrstat(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    verbose: u32,
    v3: bool,
    nfserr: &mut bool,
) -> Result<(), Goto> {
    let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if !er {
        parsefattr(ndo, rp, dp, verbose, v3)?;
    }
    Ok(())
}

/// print-nfs.c, parsediropres.
fn parsediropres(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    nfserr: &mut bool,
) -> Result<(), Goto> {
    let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if !er {
        let dp = parsefh(ndo, rp, dp, false)?;
        parsefattr(ndo, rp, dp, ndo.vflag, false)?;
    }
    Ok(())
}

/// print-nfs.c, parselinkres.
fn parselinkres(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    v3: bool,
    nfserr: &mut bool,
) -> Result<(), Goto> {
    let (mut dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if er {
        return Ok(());
    }
    if v3 {
        dp = parse_post_op_attr(ndo, rp, dp, ndo.vflag)?;
    }
    nd_print!(ndo, " ")?;
    parsefn(ndo, rp, dp).map(drop)
}

/// print-nfs.c, parsestatfs.
fn parsestatfs(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    v3: bool,
    nfserr: &mut bool,
) -> Result<(), Goto> {
    let (mut dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if (!v3 && er) || ndo.qflag != 0 {
        return Ok(());
    }
    if v3 {
        if ndo.vflag != 0 {
            nd_print!(ndo, " POST:")?;
        }
        dp = parse_post_op_attr(ndo, rp, dp, ndo.vflag)?;
    }
    tcheck(rp, dp, if v3 { NFSX_V3STATFS } else { NFSX_V2STATFS })?;
    let word = |offset: usize| get_be_u32(rp, dp + offset);
    let dword = |offset: usize| get_be_u64(rp, dp + offset);
    if v3 {
        let (tbytes, fbytes, abytes) = (dword(0)?, dword(8)?, dword(16)?);
        nd_print!(ndo, " tbytes {tbytes} fbytes {fbytes} abytes {abytes}")?;
        if ndo.vflag != 0 {
            let (tfiles, ffiles, afiles, invar) = (dword(24)?, dword(32)?, dword(40)?, word(48)?);
            nd_print!(
                ndo,
                " tfiles {tfiles} ffiles {ffiles} afiles {afiles} invar {invar}"
            )?;
        }
    } else {
        let (tsize, bsize, blocks) = (word(0)?, word(4)?, word(8)?);
        let (bfree, bavail) = (word(12)?, word(16)?);
        nd_print!(
            ndo,
            " tsize {tsize} bsize {bsize} blocks {blocks} bfree {bfree} bavail {bavail}"
        )?;
    }
    Ok(())
}

/// print-nfs.c, parserddires.
fn parserddires(ndo: &mut Netdissect, rp: &[u8], dp: usize, nfserr: &mut bool) -> Result<(), Goto> {
    let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if er || ndo.qflag != 0 {
        return Ok(());
    }
    let (offset, size) = (get_be_u32(rp, dp)?, get_be_u32(rp, dp + 4)?);
    nd_print!(ndo, " offset 0x{offset:x} size {size} ")?;
    if get_be_u32(rp, dp + 8)? != 0 {
        nd_print!(ndo, " eof")?;
    }
    Ok(())
}

/// print-nfs.c, parse_wcc_attr.
fn parse_wcc_attr(ndo: &mut Netdissect, rp: &[u8], dp: usize) -> Result<usize, Goto> {
    let word = |offset: usize| get_be_u32(rp, dp + offset);
    nd_print!(ndo, " sz {}", get_be_u64(rp, dp)?)?;
    let (msec, mnsec, csec, cnsec) = (word(8)?, word(12)?, word(16)?, word(20)?);
    nd_print!(ndo, " mtime {msec}.{mnsec:06} ctime {csec}.{cnsec:06}")?;
    Ok(dp + 24)
}

/// print-nfs.c, parse_pre_op_attr.
fn parse_pre_op_attr(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    verbose: u32,
) -> Result<usize, Goto> {
    if get_be_u32(rp, dp)? == 0 {
        return Ok(dp + 4);
    }
    let dp = dp + 4;
    tcheck(rp, dp, 24)?;
    if verbose > 1 {
        parse_wcc_attr(ndo, rp, dp)
    } else {
        Ok(dp + 24)
    }
}

/// print-nfs.c, parse_post_op_attr.
fn parse_post_op_attr(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    verbose: u32,
) -> Result<usize, Goto> {
    if get_be_u32(rp, dp)? == 0 {
        return Ok(dp + 4);
    }
    let dp = dp + 4;
    if verbose != 0 {
        parsefattr(ndo, rp, dp, verbose, true)
    } else {
        Ok(dp + NFSX_V3FATTR)
    }
}

/// print-nfs.c, parse_wcc_data.
fn parse_wcc_data(ndo: &mut Netdissect, rp: &[u8], dp: usize, verbose: u32) -> Result<usize, Goto> {
    if verbose > 1 {
        nd_print!(ndo, " PRE:")?;
    }
    let dp = parse_pre_op_attr(ndo, rp, dp, verbose)?;
    if verbose != 0 {
        nd_print!(ndo, " POST:")?;
    }
    parse_post_op_attr(ndo, rp, dp, verbose)
}

/// print-nfs.c, parsecreateopres.
fn parsecreateopres(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    verbose: u32,
    nfserr: &mut bool,
) -> Result<usize, Goto> {
    let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if er {
        return parse_wcc_data(ndo, rp, dp, verbose);
    }
    if get_be_u32(rp, dp)? == 0 {
        return Ok(dp + 4);
    }
    let mut dp = parsefh(ndo, rp, dp + 4, true)?;
    if verbose != 0 {
        dp = parse_post_op_attr(ndo, rp, dp, verbose)?;
        if ndo.vflag > 1 {
            nd_print!(ndo, " dir attr:")?;
            dp = parse_wcc_data(ndo, rp, dp, verbose)?;
        }
    }
    Ok(dp)
}

/// print-nfs.c, parsewccres.
fn parsewccres(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    verbose: u32,
    nfserr: &mut bool,
) -> Result<usize, Goto> {
    let (dp, _) = parsestatus(ndo, rp, dp, nfserr)?;
    parse_wcc_data(ndo, rp, dp, verbose)
}

/// print-nfs.c, parsev3rddirres.
fn parsev3rddirres(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    verbose: u32,
    nfserr: &mut bool,
) -> Result<usize, Goto> {
    let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if ndo.vflag != 0 {
        nd_print!(ndo, " POST:")?;
    }
    let dp = parse_post_op_attr(ndo, rp, dp, verbose)?;
    if er || ndo.vflag == 0 {
        return Ok(dp);
    }
    let (high, low) = (get_be_u32(rp, dp)?, get_be_u32(rp, dp + 4)?);
    nd_print!(ndo, " verf {high:08x}{low:08x}")?;
    Ok(dp + 8)
}

/// print-nfs.c, parsefsinfo.
fn parsefsinfo(ndo: &mut Netdissect, rp: &[u8], dp: usize, nfserr: &mut bool) -> Result<(), Goto> {
    let Some(dp) = post_op_results(ndo, rp, dp, nfserr)? else {
        return Ok(());
    };
    tcheck(rp, dp, NFSX_V3FSINFO)?;
    let word = |offset: usize| get_be_u32(rp, dp + offset);
    let (rtmax, rtpref, wtmax) = (word(0)?, word(4)?, word(12)?);
    let (wtpref, dtpref) = (word(16)?, word(24)?);
    nd_print!(
        ndo,
        " rtmax {rtmax} rtpref {rtpref} wtmax {wtmax} wtpref {wtpref} dtpref {dtpref}"
    )?;
    if ndo.vflag != 0 {
        let (rtmult, wtmult, maxfsz) = (word(8)?, word(20)?, get_be_u64(rp, dp + 28)?);
        nd_print!(ndo, " rtmult {rtmult} wtmult {wtmult} maxfsz {maxfsz}")?;
        nd_print!(ndo, " delta {}.{:06} ", word(36)?, word(40)?)?;
    }
    Ok(())
}

/// print-nfs.c, parsepathconf.
fn parsepathconf(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    nfserr: &mut bool,
) -> Result<(), Goto> {
    let Some(dp) = post_op_results(ndo, rp, dp, nfserr)? else {
        return Ok(());
    };
    // The size of `struct nfsv3_pathconf`.
    tcheck(rp, dp, 24)?;
    let word = |offset: usize| get_be_u32(rp, dp + offset);
    let flag = |offset: usize, name: &'static str| {
        Ok::<_, Truncated>(if word(offset)? != 0 { name } else { "" })
    };
    let (linkmax, namemax) = (word(0)?, word(4)?);
    let (notrunc, chownres) = (flag(8, "notrunc")?, flag(12, "chownres")?);
    let (igncase, keepcase) = (flag(16, "igncase")?, flag(20, "keepcase")?);
    nd_print!(
        ndo,
        " linkmax {linkmax} namemax {namemax} {notrunc} {chownres} {igncase} {keepcase}"
    )?;
    Ok(())
}

/// The status and the attributes in front of the results of FSINFO and
/// PATHCONF. Returns the offset of the results, or nothing after an
/// error.
fn post_op_results(
    ndo: &mut Netdissect,
    rp: &[u8],
    dp: usize,
    nfserr: &mut bool,
) -> Result<Option<usize>, Goto> {
    let (dp, er) = parsestatus(ndo, rp, dp, nfserr)?;
    if ndo.vflag != 0 {
        nd_print!(ndo, " POST:")?;
    }
    let dp = parse_post_op_attr(ndo, rp, dp, ndo.vflag)?;
    Ok((!er).then_some(dp))
}

/// The offset after `len` bytes of opaque data and the flavor and length
/// in front of them, rounded up to whole words.
fn skip_opaque(dp: usize, len: u32) -> usize {
    let words = (u64::from(len) + 2 * 4).div_ceil(4);
    dp.saturating_add(usize::try_from(words * 4).unwrap_or(usize::MAX))
}

/// `roundup2(len, 4)`, without the wrap of the original, which a length
/// that passed the checks of the callers never reaches.
fn roundup4(len: u32) -> u64 {
    (u64::from(len) + 3) & !3
}

/// The offset of the arguments of the request `rp` of `length` bytes,
/// after the credentials and the verifier. print-nfs.c, parsereq.
fn parsereq(ndo: &mut Netdissect, rp: &[u8], length: u32) -> Result<usize, Goto> {
    let mut dp = CB_CRED;
    let mut length = u64::from(length);
    if length < 2 * 4 {
        return Err(Goto::Trunc);
    }
    let len = get_be_u32(rp, dp + 4)?;
    if u64::from(len) > length {
        nd_print!(ndo, " [credentials length {len} > {length}]")?;
        nd_print_invalid(ndo)?;
        return Err(Goto::Trunc);
    }
    let rounded_len = roundup4(len);
    tcheck(
        rp,
        dp + 8,
        usize::try_from(rounded_len).unwrap_or(usize::MAX),
    )?;
    if 2 * 4 + rounded_len > length {
        return Err(Goto::Trunc);
    }
    dp = skip_opaque(dp, len);
    length -= 2 * 4 + rounded_len;

    if length < 2 * 4 {
        return Err(Goto::Trunc);
    }
    let len = get_be_u32(rp, dp.saturating_add(4))?;
    if u64::from(len) > length {
        nd_print!(ndo, " [verifier length {len} > {length}]")?;
        nd_print_invalid(ndo)?;
        return Err(Goto::Trunc);
    }
    let rounded_len = roundup4(len);
    tcheck(
        rp,
        dp.saturating_add(8),
        usize::try_from(rounded_len).unwrap_or(usize::MAX),
    )?;
    // The original wants more than the verifier here.
    if 2 * 4 + rounded_len < length {
        Ok(skip_opaque(dp, len))
    } else {
        Err(Goto::Trunc)
    }
}

/// Prints the file handle at `dp` and returns the offset after it.
/// print-nfs.c, parsefh.
fn parsefh(ndo: &mut Netdissect, rp: &[u8], dp: usize, v3: bool) -> Result<usize, Goto> {
    let (dp, len) = if v3 {
        (dp.saturating_add(4), get_be_u32(rp, dp)? / 4)
    } else {
        (dp, NFSX_V2FH / 4)
    };
    let bytes = usize::try_from(len).unwrap_or(usize::MAX).saturating_mul(4);
    if tcheck_len(rp, dp, bytes).is_err() {
        return Err(Goto::Trunc);
    }
    nfs_printfh(ndo, after(rp, dp), len)?;
    Ok(dp + bytes)
}

/// Prints the file name at `dp` in quotes and returns the offset after
/// its padding. print-nfs.c, parsefn.
fn parsefn(ndo: &mut Netdissect, rp: &[u8], dp: usize) -> Result<usize, Goto> {
    let len = get_be_u32(rp, dp)?;
    let dp = dp.saturating_add(4);
    if u32::MAX - len < 3 {
        nd_print!(ndo, "[cannot pad to 32-bit boundaries]")?;
        nd_print_invalid(ndo)?;
        return Err(Goto::Trunc);
    }
    let rounded_len = usize::try_from(roundup4(len)).unwrap_or(usize::MAX);
    tcheck(rp, dp, rounded_len)?;
    nd_print!(ndo, "\"")?;
    let all = nd_printn(ndo, rp, dp, len)?;
    nd_print!(ndo, "\"")?;
    if !all {
        return Err(Goto::Trunc);
    }
    Ok(dp + rounded_len)
}

/// A file handle and a file name. print-nfs.c, parsefhn.
fn parsefhn(ndo: &mut Netdissect, rp: &[u8], dp: usize, v3: bool) -> Result<usize, Goto> {
    let dp = parsefh(ndo, rp, dp, v3)?;
    nd_print!(ndo, " ")?;
    parsefn(ndo, rp, dp)
}

/// Prints the request `bp` of `length` bytes that came in the IP packet
/// `ip`. print-nfs.c, nfsreq_noaddr_print.
pub fn nfsreq_noaddr_print(ndo: &mut Netdissect, bp: &[u8], length: u32, ip: &[u8]) -> PrintResult {
    ndo.protocol = "nfs";
    nd_print!(ndo, "{length}")?;
    trunc_here(ndo, |ndo| {
        // The map lets the reply be printed by the procedure.
        if !xid_map_enter(ndo, bp, ip)? {
            return Err(Goto::Trunc);
        }
        let vers = get_be_u32(bp, CB_VERS)?;
        let (proc, v3) = procedure_print(ndo, get_be_u32(bp, CB_PROC)?, vers)?;
        request_print(ndo, bp, length, proc, v3)
    })
}

/// Prints the name of the procedure `proc` of version `vers`, which is
/// the number of version 3 for every version. Returns that number and
/// whether the version is 3.
fn procedure_print(ndo: &mut Netdissect, proc: u32, vers: u32) -> Result<(u32, bool), Stop> {
    let v3 = vers == NFS_VER3;
    let proc = match NFSV3_PROCID.get(proc as usize) {
        Some(&v3_proc) if !v3 => v3_proc,
        _ => proc,
    };
    let name = tok2str_or_else(NFSPROC_STR, proc, |v| format!("proc-{v}"));
    nd_print!(ndo, " {name}")?;
    Ok((proc, v3))
}

/// The arguments of the procedure `proc`. The switch of
/// nfsreq_noaddr_print in print-nfs.c.
fn request_print(
    ndo: &mut Netdissect,
    rp: &[u8],
    length: u32,
    proc: u32,
    v3: bool,
) -> Result<(), Goto> {
    let word = |dp: usize, i: usize| get_be_u32(rp, dp.saturating_add(4 * i));
    let dword = |dp: usize| get_be_u64(rp, dp);
    match proc {
        NFSPROC_GETATTR | NFSPROC_SETATTR | NFSPROC_READLINK | NFSPROC_FSSTAT | NFSPROC_FSINFO
        | NFSPROC_PATHCONF => {
            let dp = parsereq(ndo, rp, length)?;
            parsefh(ndo, rp, dp, v3)?;
        }
        NFSPROC_LOOKUP | NFSPROC_CREATE | NFSPROC_MKDIR | NFSPROC_REMOVE | NFSPROC_RMDIR => {
            let dp = parsereq(ndo, rp, length)?;
            parsefhn(ndo, rp, dp, v3)?;
        }
        NFSPROC_ACCESS => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefh(ndo, rp, dp, v3)?;
            access_print(ndo, word(dp, 0)?)?;
        }
        NFSPROC_READ => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefh(ndo, rp, dp, v3)?;
            if v3 {
                nd_print!(ndo, " {} bytes @ {}", word(dp, 2)?, dword(dp)?)?;
            } else {
                nd_print!(ndo, " {} bytes @ {}", word(dp, 1)?, word(dp, 0)?)?;
            }
        }
        NFSPROC_WRITE => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefh(ndo, rp, dp, v3)?;
            if v3 {
                let (count, total) = (word(dp, 4)?, word(dp, 2)?);
                nd_print!(ndo, " {count} ({total}) bytes @ {}", dword(dp)?)?;
                if ndo.vflag != 0 {
                    // tok2str with no format prints a signed number.
                    let mode = tok2str_or_else(NFSV3_WRITEMODES, word(dp, 3)?, |v| {
                        format!("#{}", v as i32)
                    });
                    nd_print!(ndo, " <{mode}>")?;
                }
            } else {
                let (count, total) = (word(dp, 3)?, word(dp, 2)?);
                let (offset, begin) = (word(dp, 1)?, word(dp, 0)?);
                nd_print!(ndo, " {count} ({total}) bytes @ {offset} ({begin})")?;
            }
        }
        NFSPROC_SYMLINK => {
            let dp = parsereq(ndo, rp, length)?;
            let mut dp = parsefhn(ndo, rp, dp, v3)?;
            nd_print!(ndo, " ->")?;
            let mut sa3 = None;
            if v3 {
                let (attributes, next) = parse_sattr3(rp, dp)?;
                sa3 = Some(attributes);
                dp = next;
            }
            parsefn(ndo, rp, dp)?;
            if let Some(sa3) = sa3
                && ndo.vflag != 0
            {
                print_sattr3(ndo, &sa3, ndo.vflag)?;
            }
        }
        NFSPROC_MKNOD => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefhn(ndo, rp, dp, v3)?;
            let file_type = word(dp, 0)?;
            // The original reads the attributes of version 3 also for
            // version 2.
            let (sa3, dp) = parse_sattr3(rp, dp.saturating_add(4))?;
            let name = tok2str_or_else(TYPE2STR, file_type, |v| format!("unk-ft {v}"));
            nd_print!(ndo, " {name}")?;
            if ndo.vflag != 0 && (file_type == NFCHR || file_type == NFBLK) {
                nd_print!(ndo, " {}/{}", word(dp, 0)?, word(dp, 1)?)?;
            }
            if ndo.vflag != 0 {
                print_sattr3(ndo, &sa3, ndo.vflag)?;
            }
        }
        NFSPROC_RENAME => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefhn(ndo, rp, dp, v3)?;
            nd_print!(ndo, " ->")?;
            parsefhn(ndo, rp, dp, v3)?;
        }
        NFSPROC_LINK => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefh(ndo, rp, dp, v3)?;
            nd_print!(ndo, " ->")?;
            parsefhn(ndo, rp, dp, v3)?;
        }
        NFSPROC_READDIR => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefh(ndo, rp, dp, v3)?;
            if v3 {
                // The cookie of the offset is printed signed.
                nd_print!(ndo, " {} bytes @ {}", word(dp, 4)?, dword(dp)? as i64)?;
                if ndo.vflag != 0 {
                    nd_print!(ndo, " verf {:08x}{:08x}", word(dp, 2)?, word(dp, 3)?)?;
                }
            } else {
                nd_print!(ndo, " {} bytes @ {}", word(dp, 1)?, word(dp, 0)?)?;
            }
        }
        NFSPROC_READDIRPLUS => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefh(ndo, rp, dp, v3)?;
            nd_print!(ndo, " {} bytes @ {}", word(dp, 4)?, dword(dp)? as i64)?;
            if ndo.vflag != 0 {
                let (max, verf) = (word(dp, 5)?, (word(dp, 2)?, word(dp, 3)?));
                nd_print!(ndo, " max {max} verf {:08x}{:08x}", verf.0, verf.1)?;
            }
        }
        NFSPROC_COMMIT => {
            let dp = parsereq(ndo, rp, length)?;
            let dp = parsefh(ndo, rp, dp, v3)?;
            nd_print!(ndo, " {} bytes @ {}", word(dp, 2)?, dword(dp)?)?;
        }
        _ => {}
    }
    Ok(())
}

/// The names of the bits of an access mask, or the mask in hexadecimal
/// when it has bits that version 3 does not define.
fn access_print(ndo: &mut Netdissect, access_flags: u32) -> PrintResult {
    if access_flags & !NFSV3ACCESS_FULL != 0 {
        return nd_print!(ndo, " {access_flags:04x}");
    }
    if access_flags == NFSV3ACCESS_FULL {
        return nd_print!(ndo, " NFS_ACCESS_FULL");
    }
    let names = [
        (NFSV3ACCESS_READ, "NFS_ACCESS_READ"),
        (NFSV3ACCESS_LOOKUP, "NFS_ACCESS_LOOKUP"),
        (NFSV3ACCESS_MODIFY, "NFS_ACCESS_MODIFY"),
        (NFSV3ACCESS_EXTEND, "NFS_ACCESS_EXTEND"),
        (NFSV3ACCESS_DELETE, "NFS_ACCESS_DELETE"),
        (NFSV3ACCESS_EXECUTE, "NFS_ACCESS_EXECUTE"),
    ];
    let mut separator = ' ';
    for (bit, name) in names {
        if access_flags & bit != 0 {
            nd_print!(ndo, "{separator}{name}")?;
            separator = '|';
        }
    }
    Ok(())
}

/// Prints the file handle of `len` words at the start of `fh`, which the
/// caller has checked. print-nfs.c, nfs_printfh.
fn nfs_printfh(ndo: &mut Netdissect, fh: &[u8], len: u32) -> PrintResult {
    if ndo.uflag != 0 {
        // The words in big-endian, which shows the same handle the same
        // way on every host.
        nd_print!(ndo, " fh[")?;
        for i in 0..usize::try_from(len).unwrap_or(usize::MAX) {
            let sep = if i == 0 { "" } else { ":" };
            nd_print!(ndo, "{sep}{:x}", get_be_u32(fh, i.saturating_mul(4))?)?;
        }
        return nd_print!(ndo, "]");
    }
    let parsed = parse_fh(fh, len)?;
    if let Some(fsname) = parsed.fsname {
        // The name ends at a NUL or a space, and at most `len` bytes of it
        // are shown. The original takes the count of words as the count of
        // bytes here.
        let stringlen = usize::try_from(len.min(NFSX_V3FHMAX)).unwrap_or(usize::MAX);
        let name = fsname.get(..stringlen).unwrap_or(fsname);
        let end = name
            .iter()
            .position(|&c| c == 0 || c == b' ')
            .unwrap_or(name.len());
        nd_print!(ndo, " fh ")?;
        fn_print_str(ndo, name.get(..end).unwrap_or_default())?;
        nd_print!(ndo, "/")?;
    } else {
        nd_print!(ndo, " fh {},{}/", parsed.fsid.major, parsed.fsid.minor)?;
    }
    if parsed.fsid.minor == u32::MAX && parsed.fsid.major == u32::MAX {
        // The handle that Parse_fh could not decode.
        nd_print!(ndo, "{}", parsed.fsid.opaque_handle)
    } else {
        nd_print!(ndo, "{}", parsed.ino)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_enums, c_table_values, module_constants, read, values,
    };

    /// An IPv4 header from 10.0.0.1 to 10.0.0.2, and the other way.
    fn ip4(reply: bool) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        if reply {
            ip.extend([10, 0, 0, 2, 10, 0, 0, 1]);
        } else {
            ip.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        }
        ip
    }

    fn with(
        f: impl FnOnce(&mut Netdissect) -> PrintResult,
        setup: impl FnOnce(&mut Netdissect),
    ) -> String {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        setup(&mut ndo);
        if let Err(Stop::Truncated) = f(&mut ndo) {
            nd_print_trunc(&mut ndo).expect("output");
        }
        String::from_utf8(out).expect("text")
    }

    fn request(rp: &[u8], setup: impl FnOnce(&mut Netdissect)) -> String {
        let ip = ip4(false);
        with(
            |ndo| nfsreq_noaddr_print(ndo, rp, rp.len() as u32, &ip),
            setup,
        )
    }

    /// A call of `proc` of version `vers` with credentials of `cred` bytes
    /// and an empty verifier, followed by `args`.
    fn call(vers: u32, proc: u32, cred: u32, args: &[u8]) -> Vec<u8> {
        let mut rp = Vec::new();
        for word in [7, SUNRPC_CALL, 2, 100003, vers, proc, 1, cred] {
            rp.extend(word.to_be_bytes());
        }
        rp.resize(rp.len() + roundup4(cred) as usize, 0);
        rp.extend([0; 8]);
        rp.extend_from_slice(args);
        rp
    }

    fn be(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    /// A file handle of version 2 of SunOS 4, device 2,3 and inode 9.
    fn fh2() -> Vec<u8> {
        let mut fh = vec![0, 0, 2, 3, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        fh.resize(32, 0);
        fh
    }

    fn fh3() -> Vec<u8> {
        let mut fh = be(&[16]);
        fh.extend(&fh2()[..16]);
        fh
    }

    fn name(text: &[u8]) -> Vec<u8> {
        let mut n = be(&[text.len() as u32]);
        n.extend_from_slice(text);
        n.resize(4 + roundup4(text.len() as u32) as usize, 0);
        n
    }

    #[test]
    fn constants_and_tables_match_the_original() {
        let source = read("print-nfs.c");
        let nfs_h = read("nfs.h");
        let rpc = read("rpc_msg.h") + &read("rpc_auth.h");
        let defines = c_constants(&[&nfs_h]);
        for (name, value) in module_constants(include_str!("nfs.rs")) {
            if name.starts_with("NF") && !name.starts_with("NFNON") && name.len() > 6 {
                assert_eq!(defines.get(name), Some(&value), "{name}");
            }
        }
        // The file types are an enum on one line.
        assert!(nfs_h.contains("NFNON=0, NFREG=1, NFDIR=2, NFBLK=3, NFCHR=4, NFLNK=5,"));
        assert!(nfs_h.contains("NFSOCK=6, NFFIFO=7"));
        assert_eq!(
            (NFNON, NFREG, NFDIR, NFBLK, NFCHR, NFLNK, NFSOCK, NFFIFO),
            (0, 1, 2, 3, 4, 5, 6, 7)
        );
        let enums = c_enums(&rpc);
        for (name, value) in module_constants(include_str!("rpc_msg.rs")) {
            if name.starts_with("SUNRPC_") {
                assert_eq!(enums.get(name), Some(&value), "{name}");
            }
        }
        let mut names = defines.clone();
        names.extend(enums);
        let procid: Vec<u64> = source
            .split_once("nfsv3_procid[NFS_NPROCS] = {")
            .expect("nfsv3_procid")
            .1
            .split_once("};")
            .expect("end")
            .0
            .split(',')
            .map(|name| names[name.trim()])
            .collect();
        assert_eq!(procid, NFSV3_PROCID.map(u64::from));
        for (table, rows) in [
            ("nfsproc_str", NFSPROC_STR),
            ("nfsv3_writemodes", NFSV3_WRITEMODES),
            ("type2str", TYPE2STR),
            ("sunrpc_auth_str", SUNRPC_AUTH_STR),
            ("status2str", STATUS2STR),
            ("sunrpc_str", SUNRPC_STR),
        ] {
            let mut all = names.clone();
            all.extend([("NFNON", 0), ("NFREG", 1), ("NFDIR", 2), ("NFBLK", 3)]);
            all.extend([("NFCHR", 4), ("NFLNK", 5), ("NFFIFO", 7)]);
            assert_eq!(
                values(rows),
                c_table_values(&source, table, &all),
                "{table}"
            );
        }
    }

    #[test]
    fn requests_of_version_2_map_on_the_procedures_of_version_3() {
        // Version 2 procedure 4 is lookup.
        let mut args = fh2();
        args.extend(name(b"passwd"));
        assert_eq!(
            request(&call(2, 4, 0, &args), |_| {}),
            "84 lookup fh 2,3/9 \"passwd\""
        );
        // Procedure 3 of version 2 is a no-op, and a number past the table
        // is kept.
        assert_eq!(request(&call(2, 3, 0, &[]), |_| {}), "40 nop");
        assert_eq!(request(&call(2, 30, 0, &[]), |_| {}), "40 proc-30");
        assert_eq!(request(&call(3, 30, 0, &[]), |_| {}), "40 proc-30");
    }

    #[test]
    fn reads_and_writes_show_counts_and_offsets() {
        let mut args = fh3();
        args.extend(be(&[0, 4096, 512, 2, 100]));
        assert_eq!(
            request(&call(3, NFSPROC_READ, 0, &args), |_| {}),
            "80 read fh 2,3/9 512 bytes @ 4096"
        );
        assert_eq!(
            request(&call(3, NFSPROC_WRITE, 0, &args), |_| {}),
            "80 write fh 2,3/9 100 (512) bytes @ 4096"
        );
        assert_eq!(
            request(&call(3, NFSPROC_WRITE, 0, &args), |ndo| ndo.vflag = 1),
            "80 write fh 2,3/9 100 (512) bytes @ 4096 <filesync>"
        );
        let mut odd = args.clone();
        odd[16 + 4 + 15] = 0xff;
        odd[16 + 4 + 12..16 + 4 + 15].fill(0xff);
        assert!(request(&call(3, NFSPROC_WRITE, 0, &odd), |ndo| ndo.vflag = 1).ends_with(" <#-1>"));
        let mut v2 = fh2();
        v2.extend(be(&[1, 2, 3, 4, 0]));
        assert_eq!(
            request(&call(2, 8, 0, &v2), |_| {}),
            "92 write fh 2,3/9 4 (3) bytes @ 2 (1)"
        );
        assert_eq!(
            request(&call(2, 6, 0, &v2), |_| {}),
            "92 read fh 2,3/9 2 bytes @ 1"
        );
        let mut commit = fh3();
        commit.extend(be(&[1, 0, 7, 0]));
        assert_eq!(
            request(&call(3, NFSPROC_COMMIT, 0, &commit), |_| {}),
            "76 commit fh 2,3/9 7 bytes @ 4294967296"
        );
    }

    #[test]
    fn directories_print_signed_cookies_and_verifiers() {
        let mut args = fh3();
        args.extend(be(&[0xffff_ffff, 0xffff_ffff, 0xab, 0xcd, 1024, 8192]));
        assert_eq!(
            request(&call(3, NFSPROC_READDIR, 0, &args), |ndo| ndo.vflag = 1),
            "84 readdir fh 2,3/9 1024 bytes @ -1 verf 000000ab000000cd"
        );
        assert_eq!(
            request(&call(3, NFSPROC_READDIRPLUS, 0, &args), |ndo| ndo.vflag = 1),
            "84 readdirplus fh 2,3/9 1024 bytes @ -1 max 8192 verf 000000ab000000cd"
        );
        let mut v2 = fh2();
        v2.extend(be(&[0xffff_ffff, 512, 0]));
        assert_eq!(
            request(&call(2, 16, 0, &v2), |_| {}),
            "84 readdir fh 2,3/9 512 bytes @ 4294967295"
        );
    }

    #[test]
    fn access_names_the_bits() {
        let access = |flags: u32| {
            let mut args = fh3();
            args.extend(be(&[flags, 0]));
            request(&call(3, NFSPROC_ACCESS, 0, &args), |_| {})
        };
        assert!(access(0x3f).ends_with("/9 NFS_ACCESS_FULL"));
        assert!(access(0x40).ends_with("/9 0040"));
        assert!(access(0x21).ends_with("/9 NFS_ACCESS_READ|NFS_ACCESS_EXECUTE"));
        assert!(access(0x0c).ends_with("/9 NFS_ACCESS_MODIFY|NFS_ACCESS_EXTEND"));
        assert!(access(0).ends_with("/9"));
    }

    #[test]
    fn links_renames_and_new_nodes() {
        let mut rename = fh3();
        rename.extend(name(b"a"));
        rename.extend(fh3());
        rename.extend(name(b"b c"));
        rename.extend([0; 4]);
        assert_eq!(
            request(&call(3, NFSPROC_RENAME, 0, &rename), |_| {}),
            "100 rename fh 2,3/9 \"a\" -> fh 2,3/9 \"b c\""
        );
        let mut symlink = fh3();
        symlink.extend(name(b"l"));
        symlink.extend(be(&[1, 0o755, 1, 0, 0, 0, 2, 5, 7, 0]));
        symlink.extend(name(b"t"));
        symlink.extend([0; 4]);
        assert_eq!(
            request(&call(3, NFSPROC_SYMLINK, 0, &symlink), |ndo| ndo.vflag = 2),
            "120 symlink fh 2,3/9 \"l\" ->\"t\" mode 755 uid 0 atime 5.000007"
        );
        let mut mknod = fh3();
        mknod.extend(name(b"d"));
        mknod.extend(be(&[NFCHR, 0, 0, 1, 9, 0, 0, 0, 4, 5, 0]));
        assert_eq!(
            request(&call(3, NFSPROC_MKNOD, 0, &mknod), |ndo| ndo.vflag = 1),
            "112 mknod fh 2,3/9 \"d\" CHR 4/5 gid 9"
        );
        mknod[16 + 4 + 8 + 3] = 9;
        assert!(request(&call(3, NFSPROC_MKNOD, 0, &mknod), |_| {}).ends_with("\"d\" unk-ft 9"));
    }

    #[test]
    fn damaged_requests_are_cut_like_in_the_original() {
        // The credentials longer than the message.
        let mut rp = call(3, NFSPROC_READDIRPLUS, 0, &[]);
        rp[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            request(&rp, |_| {}),
            "40 readdirplus [credentials length 4294967295 > 40] (invalid) [|nfs]"
        );
        // The verifier.
        let mut rp = call(3, NFSPROC_GETATTR, 0, &fh3());
        rp[36..40].copy_from_slice(&100u32.to_be_bytes());
        assert_eq!(
            request(&rp, |_| {}),
            "60 getattr [verifier length 100 > 52] (invalid) [|nfs]"
        );
        // Nothing after the verifier.
        assert_eq!(
            request(&call(3, NFSPROC_GETATTR, 0, &[]), |_| {}),
            "40 getattr [|nfs]"
        );
        // A name that cannot be padded.
        let mut args = fh3();
        args.extend(be(&[u32::MAX - 1]));
        assert_eq!(
            request(&call(3, NFSPROC_LOOKUP, 0, &args), |_| {}),
            "64 lookup fh 2,3/9 [cannot pad to 32-bit boundaries] (invalid) [|nfs]"
        );
        // A name cut by the capture.
        let mut args = fh3();
        args.extend(name(b"abcdef"));
        let rp = call(3, NFSPROC_LOOKUP, 0, &args);
        let ip = ip4(false);
        let out = with(
            |ndo| nfsreq_noaddr_print(ndo, &rp[..rp.len() - 2], 72, &ip),
            |_| {},
        );
        assert_eq!(out, "72 lookup fh 2,3/9  [|nfs]");
        // A handle cut by the capture.
        let rp = call(3, NFSPROC_GETATTR, 0, &fh3());
        let out = with(
            |ndo| nfsreq_noaddr_print(ndo, &rp[..rp.len() - 1], 60, &ip),
            |_| {},
        );
        assert_eq!(out, "60 getattr [|nfs]");
        // The procedure number cut by the capture.
        let out = with(|ndo| nfsreq_noaddr_print(ndo, &rp[..22], 60, &ip), |_| {});
        assert_eq!(out, "60 [|nfs]");
        // Counts that a GET reads past the end.
        let rp = call(3, NFSPROC_READ, 0, &fh3());
        assert_eq!(request(&rp, |_| {}), "60 read fh 2,3/9 [|nfs]");
    }

    #[test]
    fn handles_print_raw_with_u_and_unknown_ones_in_hexadecimal() {
        let mut args = be(&[8, 0x0102_0304, 0xa0b]);
        args.extend([0; 4]);
        assert_eq!(
            request(&call(3, NFSPROC_GETATTR, 0, &args), |ndo| ndo.uflag = 1),
            "56 getattr fh[1020304:a0b]"
        );
        // Two words are too few for a guess, and the name is cut to two
        // bytes.
        assert_eq!(
            request(&call(3, NFSPROC_GETATTR, 0, &args), |_| {}),
            "56 getattr fh Un/0102030400000A0B"
        );
        let mut args = be(&[0]);
        args.extend([0; 4]);
        assert_eq!(
            request(&call(3, NFSPROC_GETATTR, 0, &args), |_| {}),
            "48 getattr fh /"
        );
        // A VMS handle has a name up to the first space.
        let mut fh = vec![0x99];
        fh.extend(b"DISK USER");
        fh.resize(32, 0);
        let mut args = be(&[32]);
        args.extend(fh);
        args.extend([0; 4]);
        assert_eq!(
            request(&call(3, NFSPROC_GETATTR, 0, &args), |_| {}),
            "80 getattr fh DISK/0"
        );
    }

    #[test]
    fn replies_find_their_requests() {
        let ip = ip4(false);
        let back = ip4(true);
        let reply = be(&[7, SUNRPC_REPLY, SUNRPC_MSG_ACCEPTED, 0, 0, 0]);
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        ndo.nflag = 1;
        nfsreply_noaddr_print(&mut ndo, &reply, 24, &back).expect("print");
        nd_print!(ndo, "|").expect("print");
        nfsreq_noaddr_print(&mut ndo, &call(3, 0, 0, &[]), 40, &ip).expect("print");
        nd_print!(ndo, "|").expect("print");
        // A reply in the direction of the request is no answer.
        nfsreply_noaddr_print(&mut ndo, &reply, 24, &ip).expect("print");
        nd_print!(ndo, "|").expect("print");
        nfsreply_noaddr_print(&mut ndo, &reply, 24, &back).expect("print");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "reply ok 24|40 null|reply ok 24|reply ok 24 null"
        );
    }

    /// The reply to a call of `proc` of version `vers`, with `tail` after
    /// the reply status, printed with -v `vflag` times and -q `qflag`
    /// times. Returns what follows `reply ok <length>`.
    fn reply_raw(vers: u32, proc: u32, tail: &[u8], vflag: u32, qflag: u32) -> String {
        let ip = ip4(false);
        let back = ip4(true);
        let mut rp = be(&[7, SUNRPC_REPLY, SUNRPC_MSG_ACCEPTED]);
        rp.extend_from_slice(tail);
        let out = with(
            |ndo| {
                // The call has no arguments, and only its XID matters.
                match nfsreq_noaddr_print(ndo, &call(vers, proc, 0, &[]), 40, &ip) {
                    Ok(()) | Err(Stop::Truncated) => {}
                    Err(stop) => return Err(stop),
                }
                nd_print!(ndo, "\n")?;
                nfsreply_noaddr_print(ndo, &rp, rp.len() as u32, &back)
            },
            |ndo| (ndo.vflag, ndo.qflag) = (vflag, qflag),
        );
        let out = out.split_once('\n').expect("reply").1;
        out.strip_prefix(&format!("reply ok {}", rp.len()))
            .expect("prefix")
            .to_owned()
    }

    /// The same with an empty verifier, a successful call and `results`.
    fn reply(vers: u32, proc: u32, results: &[u8], vflag: u32) -> String {
        let mut tail = be(&[0, 0, SUNRPC_SUCCESS]);
        tail.extend_from_slice(results);
        reply_raw(vers, proc, &tail, vflag, 0)
    }

    /// The attributes of a regular file of version 3, after a status.
    fn fattr3() -> Vec<u8> {
        be(&[
            0,
            1,
            0o644,
            2,
            0xFFFF_FFFE,
            10,
            1,
            0,
            0,
            0,
            3,
            4,
            0,
            0xabc,
            0,
            0x1234,
            1,
            5,
            2,
            6,
            3,
            7,
        ])
    }

    /// The attributes of a directory of version 2.
    fn fattr2() -> Vec<u8> {
        be(&[
            2, 0o755, 3, 1, 2, 512, 4096, 0x10, 1, 0x20, 0x30, 4, 8, 5, 9, 6, 10,
        ])
    }

    #[test]
    fn replies_print_attributes_by_the_verbosity() {
        let v3 = " getattr REG 644 ids -2/10 sz 4294967296";
        // GETATTR prints the attributes once for every -v.
        assert_eq!(reply(3, NFSPROC_GETATTR, &fattr3(), 0), v3);
        assert_eq!(reply(3, NFSPROC_GETATTR, &fattr3(), 2), v3);
        let mut access = be(&[0, 1]);
        access.extend(&fattr3()[4..]);
        access.extend(be(&[0x1f]));
        assert_eq!(
            reply(3, NFSPROC_ACCESS, &access, 2),
            " access attr: REG 644 ids -2/10 sz 4294967296 nlink 2 rdev 3/4 fsid abc fileid 1234 \
             a/m/ctime 1.000005 2.000006 3.000007 c 001f"
        );
        // -q leaves the attributes out.
        let mut tail = be(&[0, 0, SUNRPC_SUCCESS]);
        tail.extend(fattr3());
        assert_eq!(reply_raw(3, NFSPROC_GETATTR, &tail, 0, 1), " getattr");
        let mut v2 = be(&[0]);
        v2.extend(fattr2());
        assert_eq!(
            reply(2, 6, &v2, 2),
            " read DIR 755 ids 1/2 sz 512 nlink 3 rdev 0x10 fsid 0x20 nodeid 0x30 a/m/ctime 4.000008 5.000009 6.000010"
        );
        // A type outside the table leaves two spaces.
        v2[7] = 9;
        assert_eq!(reply(2, 1, &v2, 0), " getattr unk-ft 9  755 ids 1/2 sz 512");
        // Version 2 numbers LOOKUP 4 and keeps the attributes for -v.
        let mut lookup = be(&[0]);
        lookup.extend(fh2());
        lookup.extend(fattr2());
        assert_eq!(reply(2, 4, &lookup, 0), " lookup fh 2,3/9");
        assert_eq!(
            reply(2, 4, &lookup, 1),
            " lookup fh 2,3/9 DIR 755 ids 1/2 sz 512"
        );
    }

    #[test]
    fn replies_print_the_results_of_every_procedure() {
        let write = be(&[0, 1, 0, 100, 1, 2, 3, 4, 0, 512, 2, 0xdead_beef, 1]);
        let pre = " PRE: sz 100 mtime 1.000002 ctime 3.000004";
        assert_eq!(
            reply(3, NFSPROC_WRITE, &write, 2),
            format!(" write{pre} POST: 512 bytes <filesync> verf deadbeef00000001")
        );
        assert_eq!(reply(3, NFSPROC_WRITE, &write, 1), " write POST: 512 bytes");
        assert_eq!(reply(3, NFSPROC_WRITE, &write, 0), " write");
        // tok2str prints an unknown mode as a signed number.
        let write = be(&[0, 0, 0, 1, u32::MAX, 0, 0]);
        assert_eq!(
            reply(3, NFSPROC_WRITE, &write, 2),
            " write PRE: POST: 1 bytes <#-1> verf 0"
        );
        let mut create = be(&[0, 1]);
        create.extend(fh3());
        create.extend(be(&[0, 0, 0]));
        assert_eq!(
            reply(3, NFSPROC_CREATE, &create, 2),
            " create fh 2,3/9 dir attr: PRE: POST:"
        );
        let cases: &[(u32, u32, &[u32], u32, &str)] = &[
            (3, NFSPROC_READ, &[0, 0, 300, 1], 1, " read 300 bytes EOF"),
            (3, NFSPROC_ACCESS, &[0, 0, 0x1f], 1, " access attr: c 001f"),
            (
                3,
                NFSPROC_READLINK,
                &[0, 0, 3, 0x6162_6300],
                0,
                " readlink \"abc\"",
            ),
            (3, NFSPROC_MKNOD, &[0, 0], 2, " mknod"),
            (
                3,
                NFSPROC_RENAME,
                &[0, 0, 0, 0, 0],
                1,
                " rename from: POST: to: POST:",
            ),
            (
                3,
                NFSPROC_LINK,
                &[0, 0, 0, 0],
                1,
                " link file POST: dir: POST:",
            ),
            (
                3,
                NFSPROC_READDIRPLUS,
                &[0, 0, 0xab, 0xcd],
                1,
                " readdirplus POST: verf 000000ab000000cd",
            ),
            // Version 2 numbers READDIR 16 and STATFS 17.
            (
                2,
                16,
                &[0, 0x10, 20, 1],
                0,
                " readdir offset 0x10 size 20  eof",
            ),
            (
                2,
                17,
                &[0, 1, 2, 3, 4, 5],
                0,
                " fsstat tsize 1 bsize 2 blocks 3 bfree 4 bavail 5",
            ),
            (
                3,
                NFSPROC_FSSTAT,
                &[0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 7],
                1,
                " fsstat POST: tbytes 1 fbytes 2 abytes 3 tfiles 4 ffiles 5 afiles 6 invar 7",
            ),
            (
                3,
                NFSPROC_FSINFO,
                &[0, 0, 1, 2, 3, 4, 5, 6, 7, 0, 8, 9, 10, 0],
                1,
                " fsinfo POST: rtmax 1 rtpref 2 wtmax 4 wtpref 5 dtpref 7 rtmult 3 wtmult 6 maxfsz 8 delta 9.000010 ",
            ),
            (
                3,
                NFSPROC_PATHCONF,
                &[0, 0, 255, 14, 1, 0, 1, 0],
                0,
                " pathconf linkmax 255 namemax 14 notrunc  igncase ",
            ),
            (
                3,
                NFSPROC_COMMIT,
                &[0, 0, 0, 0x12, 0x34],
                2,
                " commit PRE: POST: verf 1200000034",
            ),
            (3, 30, &[], 2, " proc-30"),
        ];
        for &(vers, proc, results, vflag, want) in cases {
            assert_eq!(reply(vers, proc, &be(results), vflag), want, "{proc}");
        }
    }

    #[test]
    fn errors_of_the_reply_hide_the_mark_of_a_cut() {
        let cases: &[(u32, &[u32], u32, &str)] = &[
            (
                NFSPROC_GETATTR,
                &[2],
                0,
                " getattr ERROR: No such file or directory",
            ),
            (NFSPROC_GETATTR, &[12345], 0, " getattr ERROR: unk 12345"),
            (
                NFSPROC_LOOKUP,
                &[2, 1],
                2,
                " lookup ERROR: No such file or directory post dattr:",
            ),
            // The same cut after a success is marked.
            (NFSPROC_READ, &[0, 1], 1, " read [|nfs]"),
            // A read past the packet is always marked.
            (
                NFSPROC_ACCESS,
                &[13],
                0,
                " access ERROR: Permission denied [|nfs]",
            ),
            // The original leaves a cut of COMMIT unmarked for -v.
            (NFSPROC_COMMIT, &[0, 1], 1, " commit"),
            (NFSPROC_COMMIT, &[0, 1], 2, " commit PRE: [|nfs]"),
        ];
        for &(proc, results, vflag, want) in cases {
            assert_eq!(reply(3, proc, &be(results), vflag), want, "{proc}");
        }
        assert_eq!(
            reply_raw(3, NFSPROC_GETATTR, &be(&[0, 0, 0, 2]), 0, 1),
            " getattr"
        );
        let rpc = |tail: &[u32]| reply_raw(3, NFSPROC_GETATTR, &be(tail), 0, 0);
        assert_eq!(rpc(&[0, 0, SUNRPC_PROG_UNAVAIL]), " getattr PROG_UNAVAIL");
        assert_eq!(rpc(&[0, 0, 9]), " getattr ar_stat 9");
        // A verifier as long as the reply.
        assert_eq!(rpc(&[0, 24, 0]), " getattr [|nfs]");
        assert_eq!(rpc(&[0, 4, 0, SUNRPC_SYSTEM_ERR]), " getattr SYSTEM_ERR");
    }

    #[test]
    fn the_map_remembers_64_requests() {
        let ip = ip4(false);
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        for xid in 0..65u32 {
            let mut rp = call(3, 0, 0, &[]);
            rp[..4].copy_from_slice(&xid.to_be_bytes());
            nfsreq_noaddr_print(&mut ndo, &rp, 40, &ip).expect("print");
        }
        let back = ip4(true);
        let find = |ndo: &mut Netdissect, xid: u32| {
            xid_map_find(ndo, &be(&[xid, 1, 0]), &back).expect("find")
        };
        assert_eq!(find(&mut ndo, 0), None);
        assert_eq!(find(&mut ndo, 1), Some((0, 3)));
        assert_eq!(ndo.nfs_xid_map.hint, 1);
        assert_eq!(find(&mut ndo, 64), Some((0, 3)));
        assert_eq!(ndo.nfs_xid_map.hint, 0);
        // Another IP version finds nothing.
        let mut ip6 = vec![0x60];
        ip6.resize(40, 0);
        assert_eq!(
            xid_map_find(&mut ndo, &be(&[1, 1, 0]), &ip6).expect("find"),
            None
        );
    }

    #[test]
    fn denied_replies_tell_why() {
        let reply = |words: &[u32]| {
            let back = ip4(true);
            let rp = be(words);
            with(
                |ndo| nfsreply_print(ndo, &rp, rp.len() as u32, &back),
                |_| {},
            )
        };
        assert_eq!(
            reply(&[7, 1, SUNRPC_MSG_DENIED, SUNRPC_RPC_MISMATCH, 2, 3]),
            "10.0.0.2.2049 > 10.0.0.1.7: reply ERR 24: RPC Version mismatch (2-3)"
        );
        assert_eq!(
            reply(&[7, 1, SUNRPC_MSG_DENIED, SUNRPC_AUTH_ERROR, 5]),
            "10.0.0.2.2049 > 10.0.0.1.7: reply ERR 20: Auth Credentials are too weak"
        );
        assert!(reply(&[7, 1, 1, 1, 9]).ends_with("Auth Invalid failure code 9"));
        assert!(
            reply(&[7, 1, 1, 4])
                .ends_with("reply ERR 16: Unknown reason for rejecting rpc message 4")
        );
        assert!(reply(&[7, 1, 2]).ends_with("reply Unknown rpc response code=2 12"));
        // The checks of the original mark the cut.
        assert!(reply(&[7, 1, 1, 0, 2]).ends_with("reply ERR 20:  [|nfs]"));
        assert!(reply(&[7, 1, 1]).ends_with("reply ERR 12:  [|nfs]"));
        assert!(reply(&[7, 1]).ends_with(":  [|nfs]"));
        let back = ip4(true);
        let rp = be(&[7, 1, 0]);
        let named = with(
            |ndo| nfsreply_print(ndo, &rp, 12, &back),
            |ndo| ndo.nflag = 0,
        );
        assert!(named.starts_with("10.0.0.2"));
        assert!(named.contains(".nfs > "));
        let mut bad = ip4(true);
        bad[0] = 0x55;
        assert_eq!(
            with(|ndo| nfsreply_print(ndo, &rp, 12, &bad), |_| {}),
            "?.2049 > ?.7: reply ok 12"
        );
    }
}
