// Copyright: (c) 2000 United States Government as represented by the
//	Secretary of the Navy. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
//
//   1. Redistributions of source code must retain the above copyright
//      notice, this list of conditions and the following disclaimer.
//   2. Redistributions in binary form must reproduce the above copyright
//      notice, this list of conditions and the following disclaimer in
//      the documentation and/or other materials provided with the
//      distribution.
//   3. The names of the authors may not be used to endorse or promote
//      products derived from this software without specific prior
//      written permission.
//
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR
// IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED
// WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
//
// This code unmangles RX packets.  RX is the mutant form of RPC that AFS
// uses to communicate between clients and servers.
//
// In this code, I mainly concern myself with decoding the AFS calls, not
// with the guts of RX, per se.
//
// Bah.  If I never look at rx_packet.h again, it will be too soon.
//
// Ken Hornstein <kenh@cmf.nrl.navy.mil>

//! AFS RX printer.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::addrtostr;
use crate::extract::{get_be_u16, get_be_u32, get_be_u64, get_bytes, get_u8, ttest_len};
use crate::netdissect::{Goto, Netdissect, PrintResult, Stop, nd_print, tcheck};
use crate::util_print::{fn_print_str, localtime, nd_format_time, nd_printn, tok2str_or_else};

const FS_RX_PORT: u16 = 7000;
const CB_RX_PORT: u16 = 7001;
const PROT_RX_PORT: u16 = 7002;
const VLDB_RX_PORT: u16 = 7003;
const KAUTH_RX_PORT: u16 = 7004;
const VOL_RX_PORT: u16 = 7005;
const BOS_RX_PORT: u16 = 7007;

const AFSOPAQUEMAX: u32 = 1024;
const AFSNAMEMAX: u32 = 256;
const PRNAMEMAX: usize = 64;
const VLNAMEMAX: usize = 65;
const KANAMEMAX: u32 = 64;
const BOSNAMEMAX: u32 = 256;
const USERNAMEMAX: usize = 1024;

const PRSFS_READ: i32 = 1;
const PRSFS_WRITE: i32 = 2;
const PRSFS_INSERT: i32 = 4;
const PRSFS_LOOKUP: i32 = 8;
const PRSFS_DELETE: i32 = 16;
const PRSFS_LOCK: i32 = 32;
const PRSFS_ADMINISTER: i32 = 64;

const RX_PACKET_TYPE_DATA: u8 = 1;
const RX_PACKET_TYPE_ACK: u8 = 2;
const RX_PACKET_TYPE_BUSY: u8 = 3;
const RX_PACKET_TYPE_ABORT: u8 = 4;
const RX_PACKET_TYPE_ACKALL: u8 = 5;
const RX_PACKET_TYPE_CHALLENGE: u8 = 6;
const RX_PACKET_TYPE_RESPONSE: u8 = 7;
const RX_PACKET_TYPE_DEBUG: u8 = 8;
const RX_PACKET_TYPE_PARAMS: u8 = 9;
const RX_PACKET_TYPE_VERSION: u8 = 13;

const RX_CLIENT_INITIATED: u8 = 1;
const RX_REQUEST_ACK: u8 = 2;
const RX_LAST_PACKET: u8 = 4;
const RX_MORE_PACKETS: u8 = 8;
const RX_FREE_PACKET: u8 = 16;
const RX_SLOW_START_OK: u8 = 32;
const RX_JUMBO_PACKET: u8 = 32;

const NUM_RX_FLAGS: usize = 7;

const RX_ACK_TYPE_NACK: u8 = 0;
const RX_ACK_TYPE_ACK: u8 = 1;

const VOTE_LOW: u32 = 10000;
const VOTE_HIGH: u32 = 10007;
const DISK_LOW: u32 = 20000;
const DISK_HIGH: u32 = 20013;

const RX_CACHE_SIZE: usize = 64;

/// The size of struct rx_header.
const RX_HEADER_SIZE: u32 = 28;
/// The size of struct rx_ackPacket without the acknowledgements.
const RX_ACKPACKET_SIZE: usize = 18;

/// The arguments of a call start after the header and the opcode.
const HDR: usize = RX_HEADER_SIZE as usize;

/// The fields of struct rx_header.
mod rx_header {
    pub const CID: usize = 4;
    pub const CALL_NUMBER: usize = 8;
    pub const SEQ: usize = 12;
    pub const SERIAL: usize = 16;
    pub const TYPE: usize = 20;
    pub const FLAGS: usize = 21;
    pub const SECURITY_INDEX: usize = 23;
    pub const SERVICE_ID: usize = 26;
}

/// The fields of struct rx_ackPacket.
mod rx_ack_packet {
    pub const BUFFER_SPACE: usize = 0;
    pub const MAX_SKEW: usize = 2;
    pub const FIRST_PACKET: usize = 4;
    pub const SERIAL: usize = 12;
    pub const REASON: usize = 16;
    pub const N_ACKS: usize = 17;
}

/// The source and destination addresses in the IP header. The original
/// reads them through struct ip for IPv6 too.
mod ip_header {
    pub const SRC: usize = 12;
    pub const DST: usize = 16;
}

const RX_TYPES: &[(u8, &str)] = &[
    (RX_PACKET_TYPE_DATA, "data"),
    (RX_PACKET_TYPE_ACK, "ack"),
    (RX_PACKET_TYPE_BUSY, "busy"),
    (RX_PACKET_TYPE_ABORT, "abort"),
    (RX_PACKET_TYPE_ACKALL, "ackall"),
    (RX_PACKET_TYPE_CHALLENGE, "challenge"),
    (RX_PACKET_TYPE_RESPONSE, "response"),
    (RX_PACKET_TYPE_DEBUG, "debug"),
    (RX_PACKET_TYPE_PARAMS, "params"),
    (RX_PACKET_TYPE_VERSION, "version"),
];

/// The flag, the packet type it applies to (0 for all) and its name.
const RX_FLAGS: [(u8, u8, &str); NUM_RX_FLAGS] = [
    (RX_CLIENT_INITIATED, 0, "client-init"),
    (RX_REQUEST_ACK, 0, "req-ack"),
    (RX_LAST_PACKET, 0, "last-pckt"),
    (RX_MORE_PACKETS, 0, "more-pckts"),
    (RX_FREE_PACKET, 0, "free-pckt"),
    (RX_SLOW_START_OK, RX_PACKET_TYPE_ACK, "slow-start"),
    (RX_JUMBO_PACKET, RX_PACKET_TYPE_DATA, "jumbogram"),
];

const FS_REQ: &[(u32, &str)] = &[
    (130, "fetch-data"),
    (131, "fetch-acl"),
    (132, "fetch-status"),
    (133, "store-data"),
    (134, "store-acl"),
    (135, "store-status"),
    (136, "remove-file"),
    (137, "create-file"),
    (138, "rename"),
    (139, "symlink"),
    (140, "link"),
    (141, "makedir"),
    (142, "rmdir"),
    (143, "oldsetlock"),
    (144, "oldextlock"),
    (145, "oldrellock"),
    (146, "get-stats"),
    (147, "give-cbs"),
    (148, "get-vlinfo"),
    (149, "get-vlstats"),
    (150, "set-vlstats"),
    (151, "get-rootvl"),
    (152, "check-token"),
    (153, "get-time"),
    (154, "nget-vlinfo"),
    (155, "bulk-stat"),
    (156, "setlock"),
    (157, "extlock"),
    (158, "rellock"),
    (159, "xstat-ver"),
    (160, "get-xstat"),
    (161, "dfs-lookup"),
    (162, "dfs-flushcps"),
    (163, "dfs-symlink"),
    (220, "residency"),
    (65536, "inline-bulk-status"),
    (65537, "fetch-data-64"),
    (65538, "store-data-64"),
    (65539, "give-up-all-cbs"),
    (65540, "get-caps"),
    (65541, "cb-rx-conn-addr"),
];

const CB_REQ: &[(u32, &str)] = &[
    (204, "callback"),
    (205, "initcb"),
    (206, "probe"),
    (207, "getlock"),
    (208, "getce"),
    (209, "xstatver"),
    (210, "getxstat"),
    (211, "initcb2"),
    (212, "whoareyou"),
    (213, "initcb3"),
    (214, "probeuuid"),
    (215, "getsrvprefs"),
    (216, "getcellservdb"),
    (217, "getlocalcell"),
    (218, "getcacheconf"),
    (65536, "getce64"),
    (65537, "getcellbynum"),
    (65538, "tellmeaboutyourself"),
];

const PT_REQ: &[(u32, &str)] = &[
    (500, "new-user"),
    (501, "where-is-it"),
    (502, "dump-entry"),
    (503, "add-to-group"),
    (504, "name-to-id"),
    (505, "id-to-name"),
    (506, "delete"),
    (507, "remove-from-group"),
    (508, "get-cps"),
    (509, "new-entry"),
    (510, "list-max"),
    (511, "set-max"),
    (512, "list-entry"),
    (513, "change-entry"),
    (514, "list-elements"),
    (515, "same-mbr-of"),
    (516, "set-fld-sentry"),
    (517, "list-owned"),
    (518, "get-cps2"),
    (519, "get-host-cps"),
    (520, "update-entry"),
    (521, "list-entries"),
    (530, "list-super-groups"),
];

const VLDB_REQ: &[(u32, &str)] = &[
    (501, "create-entry"),
    (502, "delete-entry"),
    (503, "get-entry-by-id"),
    (504, "get-entry-by-name"),
    (505, "get-new-volume-id"),
    (506, "replace-entry"),
    (507, "update-entry"),
    (508, "setlock"),
    (509, "releaselock"),
    (510, "list-entry"),
    (511, "list-attrib"),
    (512, "linked-list"),
    (513, "get-stats"),
    (514, "probe"),
    (515, "get-addrs"),
    (516, "change-addr"),
    (517, "create-entry-n"),
    (518, "get-entry-by-id-n"),
    (519, "get-entry-by-name-n"),
    (520, "replace-entry-n"),
    (521, "list-entry-n"),
    (522, "list-attrib-n"),
    (523, "linked-list-n"),
    (524, "update-entry-by-name"),
    (525, "create-entry-u"),
    (526, "get-entry-by-id-u"),
    (527, "get-entry-by-name-u"),
    (528, "replace-entry-u"),
    (529, "list-entry-u"),
    (530, "list-attrib-u"),
    (531, "linked-list-u"),
    (532, "regaddr"),
    (533, "get-addrs-u"),
    (534, "list-attrib-n2"),
];

const KAUTH_REQ: &[(u32, &str)] = &[
    (1, "auth-old"),
    (21, "authenticate"),
    (22, "authenticate-v2"),
    (2, "change-pw"),
    (3, "get-ticket-old"),
    (23, "get-ticket"),
    (4, "set-pw"),
    (5, "set-fields"),
    (6, "create-user"),
    (7, "delete-user"),
    (8, "get-entry"),
    (9, "list-entry"),
    (10, "get-stats"),
    (11, "debug"),
    (12, "get-pw"),
    (13, "get-random-key"),
    (14, "unlock"),
    (15, "lock-status"),
];

const VOL_REQ: &[(u32, &str)] = &[
    (100, "create-volume"),
    (101, "delete-volume"),
    (102, "restore"),
    (103, "forward"),
    (104, "end-trans"),
    (105, "clone"),
    (106, "set-flags"),
    (107, "get-flags"),
    (108, "trans-create"),
    (109, "dump"),
    (110, "get-nth-volume"),
    (111, "set-forwarding"),
    (112, "get-name"),
    (113, "get-status"),
    (114, "sig-restore"),
    (115, "list-partitions"),
    (116, "list-volumes"),
    (117, "set-id-types"),
    (118, "monitor"),
    (119, "partition-info"),
    (120, "reclone"),
    (121, "list-one-volume"),
    (122, "nuke"),
    (123, "set-date"),
    (124, "x-list-volumes"),
    (125, "x-list-one-volume"),
    (126, "set-info"),
    (127, "x-list-partitions"),
    (128, "forward-multiple"),
    (65536, "convert-ro"),
    (65537, "get-size"),
    (65538, "dump-v2"),
];

const BOS_REQ: &[(u32, &str)] = &[
    (80, "create-bnode"),
    (81, "delete-bnode"),
    (82, "set-status"),
    (83, "get-status"),
    (84, "enumerate-instance"),
    (85, "get-instance-info"),
    (86, "get-instance-parm"),
    (87, "add-superuser"),
    (88, "delete-superuser"),
    (89, "list-superusers"),
    (90, "list-keys"),
    (91, "add-key"),
    (92, "delete-key"),
    (93, "set-cell-name"),
    (94, "get-cell-name"),
    (95, "get-cell-host"),
    (96, "add-cell-host"),
    (97, "delete-cell-host"),
    (98, "set-t-status"),
    (99, "shutdown-all"),
    (100, "restart-all"),
    (101, "startup-all"),
    (102, "set-noauth-flag"),
    (103, "re-bozo"),
    (104, "restart"),
    (105, "start-bozo-install"),
    (106, "uninstall"),
    (107, "get-dates"),
    (108, "exec"),
    (109, "prune"),
    (110, "set-restart-time"),
    (111, "get-restart-time"),
    (112, "start-bozo-log"),
    (113, "wait-all"),
    (114, "get-instance-strings"),
    (115, "get-restricted"),
    (116, "set-restricted"),
];

const UBIK_REQ: &[(u32, &str)] = &[
    (10000, "vote-beacon"),
    (10001, "vote-debug-old"),
    (10002, "vote-sdebug-old"),
    (10003, "vote-getsyncsite"),
    (10004, "vote-debug"),
    (10005, "vote-sdebug"),
    (10006, "vote-xdebug"),
    (10007, "vote-xsdebug"),
    (20000, "disk-begin"),
    (20001, "disk-commit"),
    (20002, "disk-lock"),
    (20003, "disk-write"),
    (20004, "disk-getversion"),
    (20005, "disk-getfile"),
    (20006, "disk-sendfile"),
    (20007, "disk-abort"),
    (20008, "disk-releaselocks"),
    (20009, "disk-truncate"),
    (20010, "disk-probe"),
    (20011, "disk-writev"),
    (20012, "disk-interfaceaddr"),
    (20013, "disk-setversion"),
];

// The original also has the tables cb_types and ubik_lock_types. It looks
// the values up and drops the names, so the port only reads the values.

const VOLTYPE: [&str; 3] = ["read-write", "read-only", "backup"];

/// The error codes of the file server. -100 is listed as an unsigned
/// value, as in the original.
const AFS_FS_ERRORS: &[(u32, &str)] = &[
    (101, "salvage volume"),
    (102, "no such vnode"),
    (103, "no such volume"),
    (104, "volume exist"),
    (105, "no service"),
    (106, "volume offline"),
    (107, "voline online"),
    (108, "diskfull"),
    (109, "diskquota exceeded"),
    (110, "volume busy"),
    (111, "volume moved"),
    (112, "AFS IO error"),
    (0xffff_ff9c, "restarting fileserver"),
];

const RX_ACK_REASONS: &[(u8, &str)] = &[
    (1, "ack requested"),
    (2, "duplicate packet"),
    (3, "out of sequence"),
    (4, "exceeds window"),
    (5, "no buffer space"),
    (6, "ping"),
    (7, "ping response"),
    (8, "delay"),
    (9, "idle"),
];

/// A call that a reply may answer. struct rx_cache_entry.
#[derive(Clone, Copy, Default)]
struct RxCacheEntry {
    callnum: u32,
    client: u32,
    server: u32,
    dport: u16,
    service_id: u16,
    opcode: u32,
}

/// The recent calls, which tell how to print their replies. The static
/// rx_cache, rx_cache_next and rx_cache_hint of print-rx.c. The entries
/// start zeroed like the static array, and a reply may match one of them.
pub(crate) struct RxCache {
    entries: [RxCacheEntry; RX_CACHE_SIZE],
    next: usize,
    hint: usize,
}

impl RxCache {
    pub(crate) fn new() -> Self {
        RxCache {
            entries: [RxCacheEntry::default(); RX_CACHE_SIZE],
            next: 0,
            hint: 0,
        }
    }
}

/// A step of a printer with the label `trunc`.
type Step = Result<(), Goto>;

/// Runs a printer whose label `trunc` prints ` [|name]` and returns.
fn trunc_as(
    ndo: &mut Netdissect,
    name: &str,
    print: impl FnOnce(&mut Netdissect) -> Step,
) -> PrintResult {
    match print(ndo) {
        Ok(()) => Ok(()),
        Err(Goto::Trunc) => nd_print!(ndo, " [|{name}]"),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

fn op_name(table: &[(u32, &'static str)], op: u32) -> String {
    tok2str_or_else(table, op, |op| format!("op#{op}"))
}

/// The arguments of a call or a reply, read in turn like the macros
/// FIDOUT, STROUT and the others of print-rx.c move `bp`. Each method
/// prints `label` first, like the ND_PRINT before the macro, so a cut
/// value still leaves its label in the output.
struct Args<'a> {
    bp: &'a [u8],
    off: usize,
}

impl Args<'_> {
    fn u32(&mut self) -> Result<u32, Goto> {
        let value = get_be_u32(self.bp, self.off)?;
        self.off += 4;
        Ok(value)
    }

    fn skip(&mut self, len: usize) {
        self.off = self.off.saturating_add(len);
    }

    /// `ND_TCHECK_LEN`.
    fn check(&self, len: usize) -> Step {
        tcheck(self.bp, self.off, len)
    }

    /// FIDOUT.
    fn fid(&mut self, ndo: &mut Netdissect, label: &str) -> Step {
        nd_print!(ndo, "{label}")?;
        self.check(12)?;
        let (volume, vnode, unique) = (self.u32()?, self.u32()?, self.u32()?);
        nd_print!(ndo, " fid {volume}/{vnode}/{unique}")?;
        Ok(())
    }

    /// STROUT, a counted string of at most `max` bytes padded to 4 bytes.
    fn string(&mut self, ndo: &mut Netdissect, label: &str, max: u32) -> Step {
        nd_print!(ndo, "{label}")?;
        let len = get_be_u32(self.bp, self.off)?;
        if len > max {
            return Err(Goto::Trunc);
        }
        self.off += 4;
        nd_print!(ndo, " \"")?;
        if !nd_printn(ndo, self.bp, self.off, len)? {
            return Err(Goto::Trunc);
        }
        nd_print!(ndo, "\"")?;
        self.skip(len.div_ceil(4) as usize * 4);
        Ok(())
    }

    /// INTOUT.
    fn int(&mut self, ndo: &mut Netdissect, label: &str) -> Step {
        nd_print!(ndo, "{label}")?;
        let value = self.u32()? as i32;
        nd_print!(ndo, " {value}")?;
        Ok(())
    }

    /// UINTOUT.
    fn uint(&mut self, ndo: &mut Netdissect, label: &str) -> Step {
        nd_print!(ndo, "{label}")?;
        let value = self.u32()?;
        nd_print!(ndo, " {value}")?;
        Ok(())
    }

    /// UINT64OUT.
    fn uint64(&mut self, ndo: &mut Netdissect, label: &str) -> Step {
        nd_print!(ndo, "{label}")?;
        let value = get_be_u64(self.bp, self.off)?;
        self.off += 8;
        nd_print!(ndo, " {value}")?;
        Ok(())
    }

    /// DATEOUT, in local time.
    fn date(&mut self, ndo: &mut Netdissect, label: &str) -> Step {
        nd_print!(ndo, "{label}")?;
        let time = i64::from(self.u32()? as i32);
        let text = nd_format_time("%Y-%m-%d %H:%M:%S", localtime(time).as_ref());
        nd_print!(ndo, " {text}")?;
        Ok(())
    }

    /// STOREATTROUT.
    fn store_attr(&mut self, ndo: &mut Netdissect) -> Step {
        self.check(24)?;
        let mask = self.u32()?;
        if mask != 0 {
            nd_print!(ndo, " StoreStatus")?;
        }
        if mask & 1 != 0 {
            self.date(ndo, " date")?;
        } else {
            self.skip(4);
        }
        let owner = self.u32()?;
        if mask & 2 != 0 {
            nd_print!(ndo, " owner {owner}")?;
        }
        let group = self.u32()?;
        if mask & 4 != 0 {
            nd_print!(ndo, " group {group}")?;
        }
        let mode = self.u32()?;
        if mask & 8 != 0 {
            nd_print!(ndo, " mode {:o}", mode & 0o7777)?;
        }
        let segsize = self.u32()?;
        if mask & 16 != 0 {
            nd_print!(ndo, " segsize {segsize}")?;
        }
        // Undocumented in the AFS 3.3 documentation.
        if mask & 1024 != 0 {
            nd_print!(ndo, " fsync")?;
        }
        Ok(())
    }

    /// UBIK_VERSIONOUT.
    fn ubik_version(&mut self, ndo: &mut Netdissect, label: &str) -> Step {
        nd_print!(ndo, "{label}")?;
        self.check(8)?;
        let (epoch, counter) = (self.u32()?, self.u32()?);
        nd_print!(ndo, " {epoch}.{counter}")?;
        Ok(())
    }

    /// AFSUUIDOUT.
    fn afsuuid(&mut self, ndo: &mut Netdissect, label: &str) -> Step {
        nd_print!(ndo, "{label}")?;
        self.check(44)?;
        nd_print!(ndo, " {:08x}", self.u32()?)?;
        nd_print!(ndo, "{:04x}", self.u32()?)?;
        nd_print!(ndo, "{:04x}", self.u32()?)?;
        for _ in 0..8 {
            nd_print!(ndo, "{:02x}", self.u32()? as u8)?;
        }
        Ok(())
    }

    /// VECOUT, a string of `max` characters with one in each 32-bit word.
    fn vector(&mut self, ndo: &mut Netdissect, label: &str, max: usize) -> Step {
        nd_print!(ndo, "{label}")?;
        self.check(max * 4)?;
        let mut text = Vec::with_capacity(max);
        for _ in 0..max {
            text.push(self.u32()? as u8);
        }
        nd_print!(ndo, " \"")?;
        fn_print_str(ndo, &text)?;
        nd_print!(ndo, "\"")?;
        Ok(())
    }

    /// DESTSERVEROUT.
    fn dest_server(&mut self, ndo: &mut Netdissect) -> Step {
        self.check(12)?;
        let (a, b, c) = (self.u32()?, self.u32()?, self.u32()?);
        nd_print!(ndo, " server {a}:{b}:{c}")?;
        Ok(())
    }

    /// A count and that many FIDOUT, separated with commas.
    fn fids(&mut self, ndo: &mut Netdissect) -> Step {
        let count = self.u32()?;
        for i in 0..count {
            self.fid(ndo, "")?;
            if i != count - 1 {
                nd_print!(ndo, ",")?;
            }
        }
        if count == 0 {
            nd_print!(ndo, " <none!>")?;
        }
        Ok(())
    }

    /// A count and that many INTOUT.
    fn ints(&mut self, ndo: &mut Netdissect) -> Step {
        let count = self.u32()?;
        for _ in 0..count {
            self.int(ndo, "")?;
        }
        if count == 0 {
            nd_print!(ndo, " <none!>")?;
        }
        Ok(())
    }

    /// A count and that many VECOUT.
    fn vectors(&mut self, ndo: &mut Netdissect, max: usize) -> Step {
        let count = self.u32()?;
        for _ in 0..count {
            self.vector(ndo, "", max)?;
        }
        if count == 0 {
            nd_print!(ndo, " <none!>")?;
        }
        Ok(())
    }

    /// A counted ACL string of at most AFSOPAQUEMAX bytes, which ends at a
    /// NUL like the copy that strncpy makes.
    fn acl(&mut self, ndo: &mut Netdissect) -> Step {
        let len = self.u32()?;
        self.check(len as usize)?;
        let text = get_bytes(self.bp, self.off, len.min(AFSOPAQUEMAX) as usize)?;
        let text = text.split(|&c| c == 0).next().unwrap_or_default();
        acl_print(ndo, text)?;
        Ok(())
    }

    /// The volume type of the VLDB calls, printed when it is known.
    fn voltype(&mut self, ndo: &mut Netdissect) -> Step {
        let kind = self.u32()?;
        if let Some(name) = VOLTYPE.get(kind as usize) {
            nd_print!(ndo, " type {name}")?;
        }
        Ok(())
    }
}

/// Prints an RX packet `bp` of `length` bytes from the IP packet `ip`,
/// with the AFS call inside when the port tells the service.
/// print-rx.c, rx_print.
pub fn rx_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    sport: u16,
    dport: u16,
    ip: &[u8],
) -> PrintResult {
    ndo.protocol = "rx";
    if !ttest_len(bp, 0, HDR) {
        return nd_print!(ndo, " [|rx] ({length})");
    }

    let kind = get_u8(bp, rx_header::TYPE)?;
    nd_print!(
        ndo,
        " rx {}",
        tok2str_or_else(RX_TYPES, kind, |kind| format!("type {kind}"))
    )?;

    let flags = get_u8(bp, rx_header::FLAGS)?;
    if ndo.vflag != 0 {
        if ndo.vflag > 1 {
            nd_print!(
                ndo,
                " cid {:08x} call# {}",
                get_be_u32(bp, rx_header::CID)?,
                get_be_u32(bp, rx_header::CALL_NUMBER)?
            )?;
        }
        nd_print!(
            ndo,
            " seq {} ser {}",
            get_be_u32(bp, rx_header::SEQ)?,
            get_be_u32(bp, rx_header::SERIAL)?
        )?;
        if ndo.vflag > 2 {
            nd_print!(
                ndo,
                " secindex {} serviceid {}",
                get_u8(bp, rx_header::SECURITY_INDEX)?,
                get_be_u16(bp, rx_header::SERVICE_ID)?
            )?;
        }
        if ndo.vflag > 1 {
            let mut first = true;
            for (flag, packet_type, name) in RX_FLAGS {
                if flags & flag != 0 && (packet_type == 0 || kind == packet_type) {
                    nd_print!(ndo, "{}<{name}>", if first { " " } else { "," })?;
                    first = false;
                }
            }
        }
    }

    // A call is a data packet with the sequence number 1 and the flag of
    // the client. A reply has no such flag, and the call cache tells its
    // opcode. Aborts count as replies, for their error code.
    let first_data = kind == RX_PACKET_TYPE_DATA && get_be_u32(bp, rx_header::SEQ)? == 1;
    let from_client = flags & RX_CLIENT_INITIATED != 0;
    if first_data && from_client {
        rx_cache_insert(ndo, bp, ip, dport)?;
        match dport {
            FS_RX_PORT => fs_print(ndo, bp, length)?,
            CB_RX_PORT => cb_print(ndo, bp, length)?,
            PROT_RX_PORT => prot_print(ndo, bp, length)?,
            VLDB_RX_PORT => vldb_print(ndo, bp, length)?,
            KAUTH_RX_PORT => kauth_print(ndo, bp, length)?,
            VOL_RX_PORT => vol_print(ndo, bp, length)?,
            BOS_RX_PORT => bos_print(ndo, bp, length)?,
            _ => {}
        }
    } else if let Some(opcode) = if (first_data || kind == RX_PACKET_TYPE_ABORT) && !from_client {
        rx_cache_find(ndo, bp, ip, sport)?
    } else {
        None
    } {
        match sport {
            FS_RX_PORT => fs_reply_print(ndo, bp, length, opcode)?,
            CB_RX_PORT => cb_reply_print(ndo, bp, length, opcode)?,
            PROT_RX_PORT => prot_reply_print(ndo, bp, length, opcode)?,
            VLDB_RX_PORT => vldb_reply_print(ndo, bp, length, opcode)?,
            KAUTH_RX_PORT => kauth_reply_print(ndo, bp, length, opcode)?,
            VOL_RX_PORT => vol_reply_print(ndo, bp, length, opcode)?,
            BOS_RX_PORT => bos_reply_print(ndo, bp, length, opcode)?,
            _ => {}
        }
    } else if kind == RX_PACKET_TYPE_ACK {
        rx_ack_print(ndo, bp, length)?;
    }

    nd_print!(ndo, " ({length})")
}

/// Remembers the call `bp` sent to `dport`. print-rx.c, rx_cache_insert.
fn rx_cache_insert(ndo: &mut Netdissect, bp: &[u8], ip: &[u8], dport: u16) -> PrintResult {
    if !ttest_len(bp, HDR, 4) {
        return Ok(());
    }
    let entry = RxCacheEntry {
        callnum: get_be_u32(bp, rx_header::CALL_NUMBER)?,
        client: get_be_u32(ip, ip_header::SRC)?,
        server: get_be_u32(ip, ip_header::DST)?,
        dport,
        service_id: get_be_u16(bp, rx_header::SERVICE_ID)?,
        opcode: get_be_u32(bp, HDR)?,
    };
    let cache = &mut ndo.rx_cache;
    if let Some(slot) = cache.entries.get_mut(cache.next) {
        *slot = entry;
    }
    cache.next = (cache.next + 1) % RX_CACHE_SIZE;
    Ok(())
}

/// The opcode of the call that the reply `bp` from `sport` answers. The
/// search starts at the last match. print-rx.c, rx_cache_find.
fn rx_cache_find(
    ndo: &mut Netdissect,
    bp: &[u8],
    ip: &[u8],
    sport: u16,
) -> Result<Option<u32>, Stop> {
    let client = get_be_u32(ip, ip_header::DST)?;
    let server = get_be_u32(ip, ip_header::SRC)?;
    let callnum = get_be_u32(bp, rx_header::CALL_NUMBER)?;
    let service_id = get_be_u16(bp, rx_header::SERVICE_ID)?;
    let cache = &mut ndo.rx_cache;
    let mut i = cache.hint;
    loop {
        if let Some(entry) = cache.entries.get(i)
            && entry.callnum == callnum
            && entry.client == client
            && entry.server == server
            && entry.service_id == service_id
            && entry.dport == sport
        {
            cache.hint = i;
            return Ok(Some(entry.opcode));
        }
        i = (i + 1) % RX_CACHE_SIZE;
        if i == cache.hint {
            return Ok(None);
        }
    }
}

/// A call to the AFS file service. print-rx.c, fs_print.
fn fs_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    // The table comes from fsint/afsint.xg.
    let fs_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " fs call {}", op_name(FS_REQ, fs_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "fs", |ndo| {
        match fs_op {
            // Fetch data.
            130 => {
                a.fid(ndo, "")?;
                a.uint(ndo, " offset")?;
                a.uint(ndo, " length")?;
            }
            // Fetch ACL, fetch status, and the old and new lock calls.
            131 | 132 | 143 | 144 | 145 | 156 | 157 | 158 => a.fid(ndo, "")?,
            // Store status.
            135 => {
                a.fid(ndo, "")?;
                a.store_attr(ndo)?;
            }
            // Store data.
            133 => {
                a.fid(ndo, "")?;
                a.store_attr(ndo)?;
                a.uint(ndo, " offset")?;
                a.uint(ndo, " length")?;
                a.uint(ndo, " flen")?;
            }
            // Store ACL.
            134 => {
                a.fid(ndo, "")?;
                a.acl(ndo)?;
            }
            // Create file and make directory.
            137 | 141 => {
                a.fid(ndo, "")?;
                a.string(ndo, "", AFSNAMEMAX)?;
                a.store_attr(ndo)?;
            }
            // Remove file and remove directory.
            136 | 142 => {
                a.fid(ndo, "")?;
                a.string(ndo, "", AFSNAMEMAX)?;
            }
            // Rename.
            138 => {
                a.fid(ndo, " old")?;
                a.string(ndo, "", AFSNAMEMAX)?;
                a.fid(ndo, " new")?;
                a.string(ndo, "", AFSNAMEMAX)?;
            }
            // Symlink.
            139 => {
                a.fid(ndo, "")?;
                a.string(ndo, "", AFSNAMEMAX)?;
                a.string(ndo, " link to", AFSNAMEMAX)?;
            }
            // Link.
            140 => {
                a.fid(ndo, "")?;
                a.string(ndo, "", AFSNAMEMAX)?;
                a.fid(ndo, " link to")?;
            }
            // Get volume info.
            148 => a.string(ndo, "", AFSNAMEMAX)?,
            // Get and set volume stats.
            149 | 150 => a.uint(ndo, " volid")?,
            // New get volume info.
            154 => a.string(ndo, " volname", AFSNAMEMAX)?,
            // Bulk stat and inline bulk stat.
            155 | 65536 => a.fids(ndo)?,
            // Fetch data 64.
            65537 => {
                a.fid(ndo, "")?;
                a.uint64(ndo, " offset")?;
                a.uint64(ndo, " length")?;
            }
            // Store data 64.
            65538 => {
                a.fid(ndo, "")?;
                a.store_attr(ndo)?;
                a.uint64(ndo, " offset")?;
                a.uint64(ndo, " length")?;
                a.uint64(ndo, " flen")?;
            }
            // Callback RX connection address.
            65541 => a.uint(ndo, " addr")?,
            _ => {}
        }
        Ok(())
    })
}

/// A reply of the AFS file service. print-rx.c, fs_reply_print.
fn fs_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " fs reply {}", op_name(FS_REQ, opcode))?;
    let kind = get_u8(bp, rx_header::TYPE)?;
    let mut a = Args { bp, off: HDR };
    trunc_as(ndo, "fs", |ndo| {
        match kind {
            RX_PACKET_TYPE_DATA => match opcode {
                // Fetch ACL.
                131 => a.acl(ndo)?,
                // Create file and make directory.
                137 | 141 => a.fid(ndo, " new")?,
                // Get root volume.
                151 => a.string(ndo, " root volume", AFSNAMEMAX)?,
                // Get time.
                153 => a.date(ndo, "")?,
                _ => {}
            },
            RX_PACKET_TYPE_ABORT => {
                let errcode = a.u32()?;
                let name =
                    tok2str_or_else(AFS_FS_ERRORS, errcode, |code| format!("#{}", code as i32));
                nd_print!(ndo, " error {name}")?;
            }
            _ => nd_print!(ndo, " strange fs reply of type {kind}")?,
        }
        Ok(())
    })
}

/// Reads the next number of an ACL like `%d` of sscanf.
fn scan_int(s: &[u8], pos: &mut usize) -> Option<i32> {
    skip_space(s, pos);
    let mut at = *pos;
    let negative = match s.get(at) {
        Some(b'-') => {
            at += 1;
            true
        }
        Some(b'+') => {
            at += 1;
            false
        }
        _ => false,
    };
    let digits = at;
    // glibc reads a long, which saturates, and stores its low 32 bits.
    let mut value: i128 = 0;
    while let Some(&c) = s.get(at).filter(|c| c.is_ascii_digit()) {
        value = (value * 10 + i128::from(c - b'0')).min(1 << 64);
        at += 1;
    }
    if at == digits {
        return None;
    }
    *pos = at;
    let value = if negative { -value } else { value };
    let value = value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    Some(value as i32)
}

/// Reads the next word of at most `max` bytes like `%s` of sscanf.
fn scan_word<'a>(s: &'a [u8], pos: &mut usize, max: usize) -> Option<&'a [u8]> {
    skip_space(s, pos);
    let rest = s.get(*pos..).unwrap_or_default();
    let len = rest.iter().take(max).take_while(|&&c| !is_space(c)).count();
    let word = rest.get(..len).filter(|word| !word.is_empty())?;
    *pos += len;
    Some(word)
}

/// A white space directive of sscanf.
fn skip_space(s: &[u8], pos: &mut usize) {
    while s.get(*pos).is_some_and(|&c| is_space(c)) {
        *pos += 1;
    }
}

/// `isspace` in the C locale.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Prints an AFS ACL, which is text of the form
///
/// ```text
/// <positive> <negative>
/// <uid1> <aclbits1>
/// ....
/// ```
///
/// with the numbers of positive and negative entries, then a name and the
/// bits of each entry. print-rx.c, acl_print.
fn acl_print(ndo: &mut Netdissect, s: &[u8]) -> PrintResult {
    let mut pos = 0;
    let Some(positive) = scan_int(s, &mut pos) else {
        return Ok(());
    };
    let Some(negative) = scan_int(s, &mut pos) else {
        return Ok(());
    };
    skip_space(s, &mut pos);
    // The original stops when the text runs past its end, which sscanf
    // never lets happen.
    for (sign, count) in [('+', positive), ('-', negative)] {
        for _ in 0..count {
            let Some(user) = scan_word(s, &mut pos, USERNAMEMAX) else {
                return Ok(());
            };
            let Some(acl) = scan_int(s, &mut pos) else {
                return Ok(());
            };
            skip_space(s, &mut pos);
            nd_print!(ndo, " {sign}{{")?;
            fn_print_str(ndo, user)?;
            nd_print!(ndo, " ")?;
            // This order is the one of the fs command.
            for (bit, letter) in [
                (PRSFS_READ, "r"),
                (PRSFS_LOOKUP, "l"),
                (PRSFS_INSERT, "i"),
                (PRSFS_DELETE, "d"),
                (PRSFS_WRITE, "w"),
                (PRSFS_LOCK, "k"),
                (PRSFS_ADMINISTER, "a"),
            ] {
                if acl & bit != 0 {
                    nd_print!(ndo, "{letter}")?;
                }
            }
            nd_print!(ndo, "}}")?;
        }
    }
    Ok(())
}

/// A call to the AFS callback service. print-rx.c, cb_print.
fn cb_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    // The table comes from fsint/afscbint.xg.
    let cb_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " cb call {}", op_name(CB_REQ, cb_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "cb", |ndo| {
        match cb_op {
            // Callback.
            204 => {
                a.fids(ndo)?;
                let count = a.u32()?;
                if count != 0 {
                    nd_print!(ndo, ";")?;
                }
                for _ in 0..count {
                    a.int(ndo, " ver")?;
                    a.date(ndo, " expires")?;
                    // The type, which the original looks up in cb_types
                    // and does not print.
                    a.u32()?;
                }
            }
            214 => a.afsuuid(ndo, " afsuuid")?,
            _ => {}
        }
        Ok(())
    })
}

/// A reply of the AFS callback service. print-rx.c, cb_reply_print.
fn cb_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " cb reply {}", op_name(CB_REQ, opcode))?;
    let kind = get_u8(bp, rx_header::TYPE)?;
    let mut a = Args { bp, off: HDR };
    trunc_as(ndo, "cb", |ndo| {
        if kind == RX_PACKET_TYPE_DATA {
            // InitCallBackState3.
            if opcode == 213 {
                a.afsuuid(ndo, "")?;
            }
        } else {
            a.int(ndo, " errcode")?;
        }
        Ok(())
    })
}

/// A call to the AFS protection database. print-rx.c, prot_print.
fn prot_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    // The table comes from ptserver/ptint.xg.
    let pt_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " pt")?;
    if is_ubik(pt_op) {
        return ubik_print(ndo, bp);
    }
    nd_print!(ndo, " call {}", op_name(PT_REQ, pt_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "pt", |ndo| {
        match pt_op {
            // New user.
            500 => {
                a.string(ndo, "", PRNAMEMAX as u32)?;
                a.int(ndo, " id")?;
                a.int(ndo, " oldid")?;
            }
            // Where is it, delete, get CPS, list entry, list elements,
            // list owned, get CPS2, get host CPS and list super groups.
            501 | 506 | 508 | 512 | 514 | 517 | 518 | 519 | 530 => a.int(ndo, " id")?,
            // Dump entry.
            502 => a.int(ndo, " pos")?,
            // Add to group, remove from group and is a member of.
            503 | 507 | 515 => {
                a.int(ndo, " uid")?;
                a.int(ndo, " gid")?;
            }
            // Name to ID, with each character in a 32-bit word.
            504 => a.vectors(ndo, PRNAMEMAX)?,
            // ID to name.
            505 => {
                nd_print!(ndo, " ids:")?;
                a.ints(ndo)?;
            }
            // New entry.
            509 => {
                a.string(ndo, "", PRNAMEMAX as u32)?;
                a.int(ndo, " flag")?;
                a.int(ndo, " oid")?;
            }
            // Set max.
            511 => {
                a.int(ndo, " id")?;
                a.int(ndo, " gflag")?;
            }
            // Change entry.
            513 => {
                a.int(ndo, " id")?;
                a.string(ndo, "", PRNAMEMAX as u32)?;
                a.int(ndo, " oldid")?;
                a.int(ndo, " newid")?;
            }
            // Update entry.
            520 => {
                a.int(ndo, " id")?;
                a.string(ndo, "", PRNAMEMAX as u32)?;
            }
            _ => {}
        }
        Ok(())
    })
}

/// A reply of the AFS protection database. print-rx.c, prot_reply_print.
fn prot_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length < RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " pt")?;
    if is_ubik(opcode) {
        return ubik_reply_print(ndo, bp, length, opcode);
    }
    nd_print!(ndo, " reply {}", op_name(PT_REQ, opcode))?;
    let kind = get_u8(bp, rx_header::TYPE)?;
    let mut a = Args { bp, off: HDR };
    trunc_as(ndo, "pt", |ndo| {
        if kind == RX_PACKET_TYPE_DATA {
            match opcode {
                // Name to ID.
                504 => {
                    nd_print!(ndo, " ids:")?;
                    a.ints(ndo)?;
                }
                // ID to name.
                505 => a.vectors(ndo, PRNAMEMAX)?,
                // Get CPS, list elements, list owned, get CPS2 and get
                // host CPS.
                508 | 514 | 517 | 518 | 519 => a.ints(ndo)?,
                // List max.
                510 => {
                    a.int(ndo, " maxuid")?;
                    a.int(ndo, " maxgid")?;
                }
                _ => {}
            }
        } else {
            a.int(ndo, " errcode")?;
        }
        Ok(())
    })
}

/// A call to the AFS volume location database. print-rx.c, vldb_print.
fn vldb_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    // The table comes from vlserver/vldbint.xg.
    let vldb_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " vldb")?;
    if is_ubik(vldb_op) {
        return ubik_print(ndo, bp);
    }
    nd_print!(ndo, " call {}", op_name(VLDB_REQ, vldb_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "vldb", |ndo| {
        match vldb_op {
            // Create entry and create entry N.
            501 | 517 => a.vector(ndo, "", VLNAMEMAX)?,
            // Delete entry, get entry by ID, update entry, set lock,
            // release lock and get entry by ID N.
            502 | 503 | 507 | 508 | 509 | 518 => {
                a.int(ndo, " volid")?;
                a.voltype(ndo)?;
            }
            // Get entry by name, by name N and by name U, and update
            // entry by name.
            504 | 519 | 524 | 527 => a.string(ndo, "", VLNAMEMAX as u32)?,
            // Get new volume ID.
            505 => a.int(ndo, " bump")?,
            // Replace entry and replace entry N.
            506 | 520 => {
                a.int(ndo, " volid")?;
                a.voltype(ndo)?;
                a.vector(ndo, "", VLNAMEMAX)?;
            }
            // List entry and list entry N.
            510 | 521 => a.int(ndo, " index")?,
            _ => {}
        }
        Ok(())
    })
}

/// A reply of the AFS volume location database. print-rx.c,
/// vldb_reply_print.
fn vldb_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length < RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " vldb")?;
    if is_ubik(opcode) {
        return ubik_reply_print(ndo, bp, length, opcode);
    }
    nd_print!(ndo, " reply {}", op_name(VLDB_REQ, opcode))?;
    let kind = get_u8(bp, rx_header::TYPE)?;
    let mut a = Args { bp, off: HDR };
    trunc_as(ndo, "vldb", |ndo| {
        if kind != RX_PACKET_TYPE_DATA {
            return a.int(ndo, " errcode");
        }
        match opcode {
            // List entry, then the entry like get entry by ID or name.
            510 => {
                a.int(ndo, " count")?;
                a.int(ndo, " nextindex")?;
                vldb_entry(ndo, &mut a, 8, true)?;
            }
            // Get entry by ID and by name.
            503 | 504 => vldb_entry(ndo, &mut a, 8, true)?,
            // Get new volume ID.
            505 => a.uint(ndo, " newvol")?,
            // List entry N and list entry U, then the entry like get
            // entry by ID N or by name N.
            521 | 529 => {
                a.int(ndo, " count")?;
                a.int(ndo, " nextindex")?;
                vldb_entry(ndo, &mut a, 13, false)?;
            }
            // Get entry by ID N and by name N.
            518 | 519 => vldb_entry(ndo, &mut a, 13, false)?,
            // Get entry by ID U and by name U.
            526 | 527 => {
                a.vector(ndo, "", VLNAMEMAX)?;
                nd_print!(ndo, " numservers")?;
                let nservers = a.u32()?;
                nd_print!(ndo, " {nservers} servers")?;
                for i in 0..13 {
                    if i < nservers {
                        a.afsuuid(ndo, " afsuuid")?;
                    } else {
                        a.check(44)?;
                        a.skip(44);
                    }
                }
                a.check(4 * 13)?;
                a.skip(4 * 13);
                vldb_partitions(ndo, &mut a, 13, nservers)?;
            }
            _ => {}
        }
        Ok(())
    })
}

/// A VLDB entry with the addresses of `slots` servers. The entry of the
/// older calls has a word before the number of servers.
fn vldb_entry(ndo: &mut Netdissect, a: &mut Args, slots: u32, spare: bool) -> Step {
    a.vector(ndo, "", VLNAMEMAX)?;
    if spare {
        a.check(4)?;
        a.skip(4);
    }
    // The label goes out before the number is read, as in print-rx.c,
    // vldb_reply_print.
    nd_print!(ndo, " numservers")?;
    let nservers = a.u32()?;
    nd_print!(ndo, " {nservers} servers")?;
    for i in 0..slots {
        a.check(4)?;
        if i < nservers {
            let addr = get_be_u32(a.bp, a.off)?;
            nd_print!(ndo, " {}", addrtostr(addr.to_be_bytes()))?;
        }
        a.skip(4);
    }
    vldb_partitions(ndo, a, slots, nservers)
}

/// The partitions of the servers of a VLDB entry and the volume IDs.
fn vldb_partitions(ndo: &mut Netdissect, a: &mut Args, slots: u32, nservers: u32) -> Step {
    nd_print!(ndo, " partitions")?;
    for i in 0..slots {
        let partition = a.u32()?;
        if i < nservers {
            match u8::try_from(partition) {
                Ok(letter @ 0..=26) => nd_print!(ndo, " {}", char::from(b'a' + letter))?,
                _ => nd_print!(ndo, " {partition}")?,
            }
        }
    }
    a.check(slots as usize * 4)?;
    a.skip(slots as usize * 4);
    a.uint(ndo, " rwvol")?;
    a.uint(ndo, " rovol")?;
    a.uint(ndo, " backup")
}

/// A call to the AFS Kerberos authentication service. print-rx.c,
/// kauth_print.
fn kauth_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    // The table comes from kauth/kauth.rg.
    let kauth_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " kauth")?;
    if is_ubik(kauth_op) {
        return ubik_print(ndo, bp);
    }
    nd_print!(ndo, " call {}", op_name(KAUTH_REQ, kauth_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "kauth", |ndo| {
        match kauth_op {
            // Authenticate old, authenticate, authenticate V2, change
            // password, set fields, create user, delete user, get entry,
            // unlock and lock status.
            1 | 21 | 22 | 2 | 5 | 6 | 7 | 8 | 14 | 15 => {
                a.string(ndo, " principal", KANAMEMAX)?;
                a.string(ndo, "", KANAMEMAX)?;
            }
            // Get ticket old and get ticket.
            3 | 23 => {
                a.int(ndo, " kvno")?;
                a.string(ndo, " domain", KANAMEMAX)?;
                let len = a.u32()?;
                a.check(len as usize)?;
                a.skip(len as usize);
                a.string(ndo, " principal", KANAMEMAX)?;
                a.string(ndo, "", KANAMEMAX)?;
            }
            // Set password.
            4 => {
                a.string(ndo, " principal", KANAMEMAX)?;
                a.string(ndo, "", KANAMEMAX)?;
                a.int(ndo, " kvno")?;
            }
            // Get password.
            12 => a.string(ndo, " name", KANAMEMAX)?,
            _ => {}
        }
        Ok(())
    })
}

/// A reply of the AFS Kerberos authentication service. The original
/// leaves the data of a reply undecoded. print-rx.c, kauth_reply_print.
fn kauth_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " kauth")?;
    if is_ubik(opcode) {
        return ubik_reply_print(ndo, bp, length, opcode);
    }
    nd_print!(ndo, " reply {}", op_name(KAUTH_REQ, opcode))?;
    errcode_print(ndo, bp)
}

/// The error code of a reply that is no data packet. The replies of kauth
/// and bos have no label `trunc`, so only a failed read stops them.
fn errcode_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    if get_u8(bp, rx_header::TYPE)? != RX_PACKET_TYPE_DATA {
        nd_print!(ndo, " errcode")?;
        let errcode = get_be_u32(bp, HDR)? as i32;
        nd_print!(ndo, " {errcode}")?;
    }
    Ok(())
}

/// A call to the AFS volume service. print-rx.c, vol_print.
fn vol_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    // The table comes from volser/volint.xg.
    let vol_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " vol call {}", op_name(VOL_REQ, vol_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "vol", |ndo| {
        match vol_op {
            // Create volume.
            100 => {
                a.uint(ndo, " partition")?;
                a.string(ndo, " name", AFSNAMEMAX)?;
                a.uint(ndo, " type")?;
                a.uint(ndo, " parent")?;
            }
            // Delete volume, get flags and end transaction.
            101 | 107 | 104 => a.uint(ndo, " trans")?,
            // Restore.
            102 => {
                a.uint(ndo, " totrans")?;
                a.uint(ndo, " flags")?;
            }
            // Forward.
            103 => {
                a.uint(ndo, " fromtrans")?;
                a.date(ndo, " fromdate")?;
                a.dest_server(ndo)?;
                a.int(ndo, " desttrans")?;
            }
            // Clone.
            105 => {
                a.uint(ndo, " trans")?;
                a.uint(ndo, " purgevol")?;
                a.uint(ndo, " newtype")?;
                a.string(ndo, " newname", AFSNAMEMAX)?;
            }
            // Set flags.
            106 => {
                a.uint(ndo, " trans")?;
                a.uint(ndo, " flags")?;
            }
            // Transaction create.
            108 => {
                a.uint(ndo, " vol")?;
                a.uint(ndo, " partition")?;
                a.uint(ndo, " flags")?;
            }
            // Dump, and get size with the opcode misspelt in the
            // original.
            109 | 655_537 => {
                a.uint(ndo, " fromtrans")?;
                a.date(ndo, " fromdate")?;
            }
            // Get n-th volume.
            110 => a.uint(ndo, " index")?,
            // Set forwarding.
            111 => {
                a.uint(ndo, " tid")?;
                a.uint(ndo, " newsite")?;
            }
            // Get name and get status.
            112 | 113 => nd_print!(ndo, " tid")?,
            // Signal restore.
            114 => {
                a.string(ndo, " name", AFSNAMEMAX)?;
                a.uint(ndo, " type")?;
                a.uint(ndo, " pid")?;
                a.uint(ndo, " cloneid")?;
            }
            // List volumes.
            116 => {
                a.uint(ndo, " partition")?;
                a.uint(ndo, " flags")?;
            }
            // Set ID types.
            117 => {
                a.uint(ndo, " tid")?;
                a.string(ndo, " name", AFSNAMEMAX)?;
                a.uint(ndo, " type")?;
                a.uint(ndo, " pid")?;
                a.uint(ndo, " clone")?;
                a.uint(ndo, " backup")?;
            }
            // Partition info.
            119 => a.string(ndo, " name", AFSNAMEMAX)?,
            // Reclone and set info.
            120 | 126 => a.uint(ndo, " tid")?,
            // List one volume, nuke volume, the extended lists and
            // convert RO to RW.
            121 | 122 | 124 | 125 | 65536 => {
                a.uint(ndo, " partid")?;
                a.uint(ndo, " volid")?;
            }
            // Set date.
            123 => {
                a.uint(ndo, " tid")?;
                a.date(ndo, " date")?;
            }
            // Forward multiple.
            128 => {
                a.uint(ndo, " fromtrans")?;
                a.date(ndo, " fromdate")?;
                let count = a.u32()?;
                for i in 0..count {
                    a.dest_server(ndo)?;
                    if i != count - 1 {
                        nd_print!(ndo, ",")?;
                    }
                }
                if count == 0 {
                    nd_print!(ndo, " <none!>")?;
                }
            }
            // Dump version 2.
            65538 => {
                a.uint(ndo, " fromtrans")?;
                a.date(ndo, " fromdate")?;
                a.uint(ndo, " flags")?;
            }
            _ => {}
        }
        Ok(())
    })
}

/// A reply of the AFS volume service. print-rx.c, vol_reply_print.
fn vol_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " vol reply {}", op_name(VOL_REQ, opcode))?;
    let kind = get_u8(bp, rx_header::TYPE)?;
    let mut a = Args { bp, off: HDR };
    trunc_as(ndo, "vol", |ndo| {
        if kind != RX_PACKET_TYPE_DATA {
            return a.int(ndo, " errcode");
        }
        match opcode {
            // Create volume.
            100 => {
                a.uint(ndo, " volid")?;
                a.uint(ndo, " trans")?;
            }
            // End transaction and get flags.
            104 | 107 => a.uint(ndo, "")?,
            // Clone.
            105 => a.uint(ndo, " newvol")?,
            // Transaction create.
            108 => a.uint(ndo, " trans")?,
            // Get n-th volume.
            110 => {
                a.uint(ndo, " volume")?;
                a.uint(ndo, " partition")?;
            }
            // Get name.
            112 => a.string(ndo, "", AFSNAMEMAX)?,
            // Get status.
            113 => {
                for label in [
                    " volid",
                    " nextuniq",
                    " type",
                    " parentid",
                    " clone",
                    " backup",
                    " restore",
                    " maxquota",
                    " minquota",
                    " owner",
                ] {
                    a.uint(ndo, label)?;
                }
                for label in [
                    " create", " access", " update", " expire", " backup", " copy",
                ] {
                    a.date(ndo, label)?;
                }
            }
            // List volumes and list one volume.
            116 | 121 => {
                let count = a.u32()?;
                for i in 0..count {
                    a.vector(ndo, " name", 32)?;
                    a.uint(ndo, " volid")?;
                    nd_print!(ndo, " type")?;
                    a.skip(4 * 21);
                    if i != count - 1 {
                        nd_print!(ndo, ",")?;
                    }
                }
                if count == 0 {
                    nd_print!(ndo, " <none!>")?;
                }
            }
            _ => {}
        }
        Ok(())
    })
}

/// A call to the AFS basic overseer service. print-rx.c, bos_print.
fn bos_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    // The table comes from bozo/bosint.xg.
    let bos_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " bos call {}", op_name(BOS_REQ, bos_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "bos", |ndo| {
        match bos_op {
            // Create bnode.
            80 => {
                a.string(ndo, " type", BOSNAMEMAX)?;
                a.string(ndo, " instance", BOSNAMEMAX)?;
            }
            // The calls with a name only.
            81 | 83 | 85 | 87 | 88 | 93 | 96 | 97 | 104 | 106 | 108 | 112 | 114 => {
                a.string(ndo, "", BOSNAMEMAX)?;
            }
            // Set status and set temporary status.
            82 | 98 => {
                a.string(ndo, "", BOSNAMEMAX)?;
                a.int(ndo, " status")?;
            }
            // Get instance parameter.
            86 => {
                a.string(ndo, "", BOSNAMEMAX)?;
                a.int(ndo, " num")?;
            }
            // Enumerate instance, list super users, list keys, add key,
            // delete key and get cell host.
            84 | 89 | 90 | 91 | 92 | 95 => a.int(ndo, "")?,
            // Install.
            105 => {
                a.string(ndo, "", BOSNAMEMAX)?;
                a.int(ndo, " size")?;
                a.int(ndo, " flags")?;
                a.int(ndo, " date")?;
            }
            _ => {}
        }
        Ok(())
    })
}

/// A reply of the AFS basic overseer service. The original leaves the
/// data of a reply undecoded. print-rx.c, bos_reply_print.
fn bos_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length <= RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " bos reply {}", op_name(BOS_REQ, opcode))?;
    errcode_print(ndo, bp)
}

/// Whether `opcode` belongs to Ubik. print-rx.c, is_ubik.
fn is_ubik(opcode: u32) -> bool {
    (VOTE_LOW..=VOTE_HIGH).contains(&opcode) || (DISK_LOW..=DISK_HIGH).contains(&opcode)
}

/// A Ubik call to one of the replicated databases. Its callers have read
/// the opcode already. print-rx.c, ubik_print.
fn ubik_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    // The table comes from ubik/ubik_int.xg.
    let ubik_op = get_be_u32(bp, HDR)?;
    nd_print!(ndo, " ubik call {}", op_name(UBIK_REQ, ubik_op))?;
    let mut a = Args { bp, off: HDR + 4 };
    trunc_as(ndo, "ubik", |ndo| {
        match ubik_op {
            // Beacon.
            10000 => {
                let syncsite = a.u32()?;
                nd_print!(
                    ndo,
                    " syncsite {}",
                    if syncsite != 0 { "yes" } else { "no" }
                )?;
                a.date(ndo, " votestart")?;
                a.ubik_version(ndo, " dbversion")?;
                a.ubik_version(ndo, " tid")?;
            }
            // Get sync site.
            10003 => a.uint(ndo, " site")?,
            // Begin, commit, abort, release locks and writev.
            20000 | 20001 | 20007 | 20008 | 20010 => a.ubik_version(ndo, " tid")?,
            // Lock.
            20002 => {
                a.ubik_version(ndo, " tid")?;
                a.int(ndo, " file")?;
                a.int(ndo, " pos")?;
                a.int(ndo, " length")?;
                // The type, which the original looks up in
                // ubik_lock_types and does not print.
                a.u32()?;
            }
            // Write.
            20003 => {
                a.ubik_version(ndo, " tid")?;
                a.int(ndo, " file")?;
                a.int(ndo, " pos")?;
            }
            // Get file.
            20005 => a.int(ndo, " file")?,
            // Send file.
            20006 => {
                a.int(ndo, " file")?;
                a.int(ndo, " length")?;
                a.ubik_version(ndo, " dbversion")?;
            }
            // Truncate.
            20009 => {
                a.ubik_version(ndo, " tid")?;
                a.int(ndo, " file")?;
                a.int(ndo, " length")?;
            }
            // Set version.
            20012 => {
                a.ubik_version(ndo, " tid")?;
                a.ubik_version(ndo, " oldversion")?;
                a.ubik_version(ndo, " newversion")?;
            }
            _ => {}
        }
        Ok(())
    })
}

/// A Ubik reply from one of the replicated databases. print-rx.c,
/// ubik_reply_print.
fn ubik_reply_print(ndo: &mut Netdissect, bp: &[u8], length: u32, opcode: u32) -> PrintResult {
    if length < RX_HEADER_SIZE {
        return Ok(());
    }
    nd_print!(ndo, " ubik reply {}", op_name(UBIK_REQ, opcode))?;
    let kind = get_u8(bp, rx_header::TYPE)?;
    let mut a = Args { bp, off: HDR };
    trunc_as(ndo, "ubik", |ndo| {
        match (kind == RX_PACKET_TYPE_DATA, opcode) {
            (true, 10000) => nd_print!(ndo, " vote no")?,
            (true, 20004) => a.ubik_version(ndo, " dbversion")?,
            (true, _) => {}
            // A yes vote comes back as an error packet.
            (false, 10000) => a.date(ndo, " vote yes until")?,
            (false, _) => a.int(ndo, " errcode")?,
        }
        Ok(())
    })
}

/// An RX acknowledgement. print-rx.c, rx_ack_print.
fn rx_ack_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    if length < RX_HEADER_SIZE {
        return Ok(());
    }
    trunc_as(ndo, "ack", |ndo| {
        use rx_ack_packet::*;
        tcheck(bp, HDR, RX_ACKPACKET_SIZE)?;
        let at = |field| HDR + field;
        if ndo.vflag > 2 {
            nd_print!(
                ndo,
                " bufspace {} maxskew {}",
                get_be_u16(bp, at(BUFFER_SPACE))?,
                get_be_u16(bp, at(MAX_SKEW))?
            )?;
        }
        let first = get_be_u32(bp, at(FIRST_PACKET))?;
        let reason = get_u8(bp, at(REASON))?;
        nd_print!(
            ndo,
            " first {first} serial {} reason {}",
            get_be_u32(bp, at(SERIAL))?,
            tok2str_or_else(RX_ACK_REASONS, reason, |reason| format!("#{reason}"))
        )?;

        // The acknowledgements follow the fixed fields directly. The
        // structure of AFS lists RX_MAXACKS of them, and the optional
        // fields come after the ones that are there.
        let mut off = HDR + RX_ACKPACKET_SIZE;
        let n_acks = usize::from(get_u8(bp, at(N_ACKS))?);
        if n_acks != 0 {
            tcheck(bp, off, n_acks)?;
            let acks = get_bytes(bp, off, n_acks)?;
            ack_ranges(ndo, acks, first, RX_ACK_TYPE_ACK, " acked")?;
            ack_ranges(ndo, acks, first, RX_ACK_TYPE_NACK, " nacked")?;
            off += n_acks;
        }
        // Padding.
        off += 3;

        // The optional fields, which depend on the version of AFS.
        if ndo.vflag > 1 {
            for label in [" ifmtu", " maxmtu", " rwind", " maxpackets"] {
                // TRUNCRET, which gives up quietly at the end of the data.
                if bp.len().saturating_sub(off) < 4 {
                    return Ok(());
                }
                let value = get_be_u32(bp, off)?;
                off += 4;
                nd_print!(ndo, "{label} {value}")?;
            }
        }
        Ok(())
    })
}

/// The packets that `acks` marks with `kind`, counted from `first`, with
/// runs of them collapsed into ranges.
fn ack_ranges(ndo: &mut Netdissect, acks: &[u8], first: u32, kind: u8, label: &str) -> PrintResult {
    let number = |i: i32| first.wrapping_add(i as u32);
    let (mut start, mut last) = (-2, -2);
    let mut i = 0;
    for &ack in acks {
        if ack == kind {
            if last == -2 {
                nd_print!(ndo, "{label} {}", number(i))?;
                start = i;
            } else if last != i - 1 {
                nd_print!(ndo, ",{}", number(i))?;
                start = i;
            }
            last = i;
        } else if last == i - 1 && start != last {
            // The end of a run.
            nd_print!(ndo, "-{}", number(i - 1))?;
        }
        i += 1;
    }
    if last == i - 1 && start != last {
        nd_print!(ndo, "-{}", number(i - 1))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{
        c_constants, c_struct_size, c_table_values, eval, module_constants, read, values,
    };

    const CLIENT: [u8; 4] = [10, 0, 0, 1];
    const SERVER: [u8; 4] = [10, 0, 0, 2];

    /// An IPv4 header from `src` to `dst`.
    fn ip(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        [&[0x45; 12][..], &src, &dst].concat()
    }

    /// An RX header of the type `kind` with the flags `flags`, the call
    /// number 7, the sequence number `seq` and the service 1.
    fn header(kind: u8, flags: u8, seq: u32) -> Vec<u8> {
        let mut data = vec![0; 8];
        data.extend_from_slice(&7u32.to_be_bytes());
        data.extend_from_slice(&seq.to_be_bytes());
        data.extend_from_slice(&2u32.to_be_bytes());
        data.extend_from_slice(&[kind, flags, 0, 3, 0, 0, 0, 1]);
        data
    }

    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    /// The first `len` bytes of `data`.
    fn head(data: &[u8], len: usize) -> &[u8] {
        data.get(..len).expect("length")
    }

    /// A call with the opcode `op` and the arguments `args`.
    fn call(op: u32, args: &[u8]) -> Vec<u8> {
        [header(1, 1, 1), op.to_be_bytes().to_vec(), args.to_vec()].concat()
    }

    /// A packet from the client to the server port or from the server
    /// port back to the client.
    struct Packet<'a> {
        to_server: bool,
        port: u16,
        data: &'a [u8],
    }

    fn to(port: u16, data: &[u8]) -> Packet<'_> {
        Packet {
            to_server: true,
            port,
            data,
        }
    }

    fn from(port: u16, data: &[u8]) -> Packet<'_> {
        Packet {
            to_server: false,
            port,
            data,
        }
    }

    /// The output of the packets in turn, which share the call cache.
    fn print(vflag: u32, packets: &[Packet]) -> String {
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            for packet in packets {
                let (ip, sport, dport) = if packet.to_server {
                    (ip(CLIENT, SERVER), 1000, packet.port)
                } else {
                    (ip(SERVER, CLIENT), packet.port, 1000)
                };
                let length = u32::try_from(packet.data.len()).expect("length");
                let result = rx_print(&mut ndo, packet.data, length, sport, dport, &ip);
                assert!(result.is_ok());
            }
        }
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn constants_tables_and_structures_match_the_original() {
        let source = read("print-rx.c");
        let defines = c_constants(&[&source]);
        // c_struct_size reads fixed fields only.
        let mut structs = String::new();
        let mut skip = false;
        for line in source.lines() {
            match line.trim() {
                "#if 0" => skip = true,
                "#endif" => skip = false,
                _ if !skip => {
                    structs.push_str(line);
                    structs.push('\n');
                }
                _ => {}
            }
        }
        let constants = module_constants(include_str!("print_rx.rs"));
        for (&name, &value) in &constants {
            let size = match name {
                "RX_HEADER_SIZE" => c_struct_size(&structs, "rx_header"),
                "RX_ACKPACKET_SIZE" => c_struct_size(&structs, "rx_ackPacket"),
                _ => {
                    assert_eq!(defines.get(name), Some(&value), "{name}");
                    continue;
                }
            };
            assert_eq!(u64::from(size), value, "{name}");
        }
        assert_eq!(constants.len(), 48);

        for (table, port) in [
            ("rx_types", values(RX_TYPES)),
            ("rx_ack_reasons", values(RX_ACK_REASONS)),
            ("fs_req", values(FS_REQ)),
            ("cb_req", values(CB_REQ)),
            ("pt_req", values(PT_REQ)),
            ("vldb_req", values(VLDB_REQ)),
            ("kauth_req", values(KAUTH_REQ)),
            ("vol_req", values(VOL_REQ)),
            ("bos_req", values(BOS_REQ)),
            ("ubik_req", values(UBIK_REQ)),
            ("afs_fs_errors", values(AFS_FS_ERRORS)),
        ] {
            assert_eq!(c_table_values(&source, table, &defines), port, "{table}");
        }
        let [rw, ro, backup] = VOLTYPE;
        assert!(source.contains(&format!(
            "voltype[] = {{ \"{rw}\", \"{ro}\", \"{backup}\" }};"
        )));

        // The rows of rx_flags have three fields.
        let body = source.split_once("} rx_flags[] = {").expect("rx_flags").1;
        let rows: Vec<(u64, u64, &str)> = body
            .lines()
            .map(str::trim)
            .take_while(|line| !line.starts_with("};"))
            .filter_map(|line| {
                let mut fields = line.strip_prefix('{')?.split(',');
                let flag = eval(fields.next()?.trim(), &defines);
                let kind = eval(fields.next()?.trim(), &defines);
                Some((flag, kind, fields.next()?.split('"').nth(1)?))
            })
            .collect();
        let port: Vec<_> = RX_FLAGS
            .iter()
            .map(|&(flag, kind, name)| (u64::from(flag), u64::from(kind), name))
            .collect();
        assert_eq!(rows, port);
    }

    #[test]
    fn header_fields_and_cuts() {
        let data = header(1, 1 | 32, 1);
        assert_eq!(print(0, &[to(9, head(&data, 10))]), " [|rx] (10)");
        assert_eq!(print(0, &[to(9, &data)]), " rx data (28)");
        assert_eq!(
            print(3, &[to(9, &data)]),
            " rx data cid 00000000 call# 7 seq 1 ser 2 secindex 3 serviceid 1 \
             <client-init>,<jumbogram> (28)"
        );
        let ack = header(2, 2 | 32, 0);
        assert_eq!(
            print(2, &[to(9, &ack)]),
            " rx ack cid 00000000 call# 7 seq 0 ser 2 <req-ack>,<slow-start> [|ack] (28)"
        );
        assert_eq!(
            print(1, &[to(9, &header(99, 0, 4))]),
            " rx type 99 seq 4 ser 2 (28)"
        );
    }

    #[test]
    fn calls_and_their_replies() {
        let fetch = call(132, &words(&[1, 2, 3]));
        let reply = [header(1, 0, 1), vec![0; 4]].concat();
        let abort = |code: u32| [header(4, 0, 5), words(&[code])].concat();
        assert_eq!(
            print(
                0,
                &[
                    to(FS_RX_PORT, &fetch),
                    from(FS_RX_PORT, &reply),
                    from(FS_RX_PORT, &abort(103)),
                    from(FS_RX_PORT, &abort(0xffff_ff9c)),
                    from(FS_RX_PORT, &abort(0xffff_fffb)),
                ]
            ),
            " rx data fs call fetch-status fid 1/2/3 (44)\
             \x20rx data fs reply fetch-status (32)\
             \x20rx abort fs reply fetch-status error no such volume (32)\
             \x20rx abort fs reply fetch-status error restarting fileserver (32)\
             \x20rx abort fs reply fetch-status error #-5 (32)"
        );
        // A reply from another port answers no call.
        assert_eq!(
            print(0, &[to(FS_RX_PORT, &fetch), from(CB_RX_PORT, &reply)]),
            " rx data fs call fetch-status fid 1/2/3 (44) rx data (32)"
        );
        // The zeroed entries of the cache match a reply from address 0 to
        // port 0, as in rx_serviceid_oobr.out.
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            let mut data = abort(1);
            data.splice(8..12, [0; 4]);
            data.splice(26..28, [0; 2]);
            let result = rx_print(&mut ndo, &data, 32, KAUTH_RX_PORT, 0, &[0; 20]);
            assert!(result.is_ok());
            let result = rx_print(&mut ndo, &data, 32, 0, 0, &[0; 20]);
            assert!(result.is_ok());
        }
        assert_eq!(
            String::from_utf8(out).expect("text"),
            " rx abort (32) rx abort (32)"
        );
    }

    #[test]
    fn error_codes_of_kauth_and_bos() {
        for (port, op, text) in [
            (KAUTH_RX_PORT, 10, "kauth reply get-stats"),
            (BOS_RX_PORT, 99, "bos reply shutdown-all"),
        ] {
            let request = call(op, &[]);
            let abort = [header(4, 0, 5), words(&[0xffff_fffb])].concat();
            let mut out = Vec::new();
            {
                let mut ndo = Netdissect::new(&mut out);
                let (to, back) = (ip(CLIENT, SERVER), ip(SERVER, CLIENT));
                assert!(rx_print(&mut ndo, &request, 32, 1000, port, &to).is_ok());
                assert!(rx_print(&mut ndo, &abort, 32, port, 1000, &back).is_ok());
                // The label comes before the read, like the ND_PRINT before
                // INTOUT.
                let result = rx_print(&mut ndo, head(&abort, 30), 32, port, 1000, &back);
                assert!(matches!(result, Err(Stop::Truncated)));
            }
            let out = String::from_utf8(out).expect("text");
            let (_, replies) = out.split_once(" rx abort").expect("reply");
            assert_eq!(
                replies,
                format!(" {text} errcode -5 (32) rx abort {text} errcode")
            );
        }
    }

    #[test]
    fn strings_and_their_limits() {
        let name = [words(&[3]), b"abc\0".to_vec(), words(&[9])].concat();
        assert_eq!(
            print(0, &[to(BOS_RX_PORT, &call(86, &name))]),
            " rx data bos call get-instance-parm \"abc\" num 9 (44)"
        );
        let long = words(&[AFSNAMEMAX + 1]);
        assert_eq!(
            print(0, &[to(FS_RX_PORT, &call(148, &long))]),
            " rx data fs call get-vlinfo [|fs] (36)"
        );
        let cut = [words(&[8]), b"abc".to_vec()].concat();
        assert_eq!(
            print(0, &[to(FS_RX_PORT, &call(148, &cut))]),
            " rx data fs call get-vlinfo \"abc [|fs] (39)"
        );
        // A read past the data ends the packet, which the caller marks. The
        // label comes before the read, like the ND_PRINT before UINTOUT.
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            let data = call(149, &[]);
            let ip = ip(CLIENT, SERVER);
            let result = rx_print(&mut ndo, &data, 32, 1000, FS_RX_PORT, &ip);
            assert!(matches!(result, Err(Stop::Truncated)));
        }
        assert_eq!(
            String::from_utf8(out).expect("text"),
            " rx data fs call get-vlstats volid"
        );
    }

    #[test]
    fn access_lists() {
        let text = b"2 1\nalice 9\n bob 127\neve 64\n";
        let len = u32::try_from(text.len()).expect("length");
        let acl = [words(&[1, 2, 3, len]), text.to_vec()].concat();
        assert_eq!(
            print(0, &[to(FS_RX_PORT, &call(134, &acl))]),
            format!(
                " rx data fs call store-acl fid 1/2/3 +{{alice rl}} +{{bob rlidwka}} -{{eve a}} ({})",
                32 + acl.len()
            )
        );
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            for text in [
                &b"1 0\nx 99999999999999999999"[..],
                b"1 0 y 4294967298",
                b"3",
                b"1 1 z",
                b"1 0 w -",
            ] {
                acl_print(&mut ndo, text).expect("print");
                nd_print!(ndo, "|").expect("print");
            }
        }
        // A number past the range of long saturates, and the low 32 bits
        // of a smaller one remain.
        assert_eq!(
            String::from_utf8(out).expect("text"),
            " +{x rlidwka}| +{y w}||||"
        );
    }

    #[test]
    fn ubik_calls_of_the_databases() {
        let getfile = call(20005, &words(&[3]));
        let beacon = call(10000, &words(&[1, 0, 1, 2, 3, 4]));
        let yes = [header(4, 0, 1), words(&[0])].concat();
        assert_eq!(
            print(
                0,
                &[
                    to(PROT_RX_PORT, &getfile),
                    to(VLDB_RX_PORT, &beacon),
                    from(VLDB_RX_PORT, &yes),
                ]
            ),
            " rx data pt ubik call disk-getfile file 3 (36)\
             \x20rx data vldb ubik call vote-beacon syncsite yes votestart 1970-01-01 00:00:00 \
             dbversion 1.2 tid 3.4 (56)\
             \x20rx abort vldb ubik reply vote-beacon vote yes until 1970-01-01 00:00:00 (32)"
        );
    }

    #[test]
    fn volume_location_entries() {
        let mut name = vec![0; 65];
        name.splice(..3, [u32::from(b'v'), u32::from(b'o'), u32::from(b'l')]);
        let mut entry = words(&name);
        entry.extend_from_slice(&words(&[0, 2, 0x0a00_0001, 0x0a00_0002]));
        entry.extend_from_slice(&words(&[0; 6]));
        entry.extend_from_slice(&words(&[1, 30, 9, 9, 9, 9, 9, 9]));
        entry.extend_from_slice(&words(&[0; 8]));
        entry.extend_from_slice(&words(&[5, 6, 7]));
        let reply = [header(1, 0, 1), entry].concat();
        let request = call(503, &words(&[5, 1]));
        assert_eq!(
            print(0, &[to(VLDB_RX_PORT, &request), from(VLDB_RX_PORT, &reply)]),
            format!(
                " rx data vldb call get-entry-by-id volid 5 type read-only (40)\
                 \x20rx data vldb reply get-entry-by-id \"vol\" numservers 2 servers \
                 10.0.0.1 10.0.0.2 partitions b 30 rwvol 5 rovol 6 backup 7 ({})",
                reply.len()
            )
        );
        // A reply cut before the number of servers keeps the label, which
        // the original prints before the read.
        let cut = reply.get(..header(1, 0, 1).len() + 66 * 4).expect("cut");
        let mut out = Vec::new();
        {
            let mut ndo = Netdissect::new(&mut out);
            let length = u32::try_from(request.len()).expect("length");
            let ip_to = ip(CLIENT, SERVER);
            assert!(rx_print(&mut ndo, &request, length, 1000, VLDB_RX_PORT, &ip_to).is_ok());
            let length = u32::try_from(reply.len()).expect("length");
            let ip_from = ip(SERVER, CLIENT);
            let result = rx_print(&mut ndo, cut, length, VLDB_RX_PORT, 1000, &ip_from);
            assert!(matches!(result, Err(Stop::Truncated)));
        }
        assert!(
            String::from_utf8(out)
                .expect("text")
                .ends_with(" reply get-entry-by-id \"vol\" numservers")
        );
    }

    #[test]
    fn acknowledgements() {
        let mut ack = header(2, 0, 0);
        ack.extend_from_slice(&[0, 4, 0, 5]);
        ack.extend_from_slice(&words(&[10, 0, 5]));
        ack.extend_from_slice(&[6, 7, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0]);
        ack.extend_from_slice(&words(&[1500]));
        ack.extend_from_slice(&[0; 3]);
        let length = ack.len();
        assert_eq!(
            print(0, &[to(9, &ack)]),
            format!(
                " rx ack first 10 serial 5 reason ping acked 10-11,13,16 nacked 12,14-15 ({length})"
            )
        );
        // The optional fields stop at the first one that is cut.
        assert_eq!(
            print(3, &[to(9, &ack)]),
            format!(
                " rx ack cid 00000000 call# 7 seq 0 ser 2 secindex 3 serviceid 1 bufspace 4 \
                 maxskew 5 first 10 serial 5 reason ping acked 10-11,13,16 nacked 12,14-15 \
                 ifmtu 1500 ({length})"
            )
        );
        assert_eq!(
            print(0, &[to(9, head(&ack, 50))]),
            " rx ack first 10 serial 5 reason ping [|ack] (50)"
        );
        let unknown = [head(&ack, 44), &[200, 0]].concat();
        assert_eq!(
            print(0, &[to(9, &unknown)]),
            " rx ack first 10 serial 5 reason #200 (46)"
        );
    }
}
