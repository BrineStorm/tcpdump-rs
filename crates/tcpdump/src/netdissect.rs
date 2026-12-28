// Copyright (c) 1988-1997
//	The Regents of the University of California.  All rights reserved.
//
// Copyright (c) 1998-2012  Michael Richardson <mcr@tcpdump.org>
//      The TCPDUMP project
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

//! The state of the printers, after netdissect.h.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Write};
use std::rc::Rc;

use crate::pcap::{Timeval, TstampPrecision};
use crate::print_esp::SaList;
use crate::print_isakmp::CookieCache;
use crate::print_nfs::XidMap;
use crate::print_rx::RxCache;
use crate::print_sl::SlipState;
use crate::print_tcp::TcpSeqHash;
#[cfg(feature = "smb")]
use crate::smbutil::SmbState;

/// The length of a MAC-48 address.
pub const MAC_ADDR_LEN: usize = 6;

/// A printer reached the end of the captured data. The original jumps out
/// of the printer with longjmp and `ND_TRUNCATED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Truncated;

/// Why a printer stopped early.
#[derive(Debug)]
pub enum Stop {
    /// The packet ends before the data the printer needs.
    Truncated,
    /// The output could not be written. ndo_printf in print.c ends the
    /// program in this case.
    Write(io::Error),
    /// A printer ends the program with an exit status and a message.
    /// print.c, ndo_error.
    Fatal(u8, Vec<u8>),
}

impl From<Truncated> for Stop {
    fn from(_: Truncated) -> Self {
        Stop::Truncated
    }
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Stop::Write(e)
    }
}

pub type PrintResult = Result<(), Stop>;

/// A jump to the label `invalid` of a printer of the original, or a stop.
#[derive(Debug)]
pub enum Invalid {
    Jump,
    Stop(Stop),
}

impl From<Stop> for Invalid {
    fn from(stop: Stop) -> Self {
        Invalid::Stop(stop)
    }
}

impl From<Truncated> for Invalid {
    fn from(_: Truncated) -> Self {
        Invalid::Stop(Stop::Truncated)
    }
}

/// The end of a printer that the original reaches with `goto`, as in
/// ip_print and ip6_print.
pub enum End {
    Done,
    /// The `trunc:` label.
    Trunc,
    /// The `invalid:` label.
    Invalid,
}

/// A jump to the label `trunc` of a printer of the original, or a stop.
#[derive(Debug)]
pub enum Goto {
    /// `goto trunc`, a failed `ND_TCHECK`. The printer marks the cut and
    /// returns normally.
    Trunc,
    /// A failed `GET_` macro, which leaves the printer with longjmp, or an
    /// error of the output.
    Stop(Stop),
}

impl From<Stop> for Goto {
    fn from(stop: Stop) -> Self {
        Goto::Stop(stop)
    }
}

impl From<Truncated> for Goto {
    fn from(_: Truncated) -> Self {
        Goto::Stop(Stop::Truncated)
    }
}

/// `ND_TCHECK_LEN`, which jumps to the label `trunc`.
pub fn tcheck(data: &[u8], offset: usize, len: usize) -> Result<(), Goto> {
    crate::extract::get_bytes(data, offset, len)
        .map(|_| ())
        .map_err(|_| Goto::Trunc)
}

/// Runs a printer whose label `trunc` marks the cut with
/// `nd_print_trunc` and returns to its caller.
pub fn trunc_here(
    ndo: &mut Netdissect,
    print: impl FnOnce(&mut Netdissect) -> Result<(), Goto>,
) -> PrintResult {
    match print(ndo) {
        Ok(()) => Ok(()),
        Err(Goto::Trunc) => crate::util_print::nd_print_trunc(ndo),
        Err(Goto::Stop(stop)) => Err(stop),
    }
}

/// The comparisons that `ND_ICHECKMSG_U` makes in the printers.
#[derive(Debug, Clone, Copy)]
pub enum Cmp {
    Lt,
    Gt,
    Ne,
}

/// Prints ` [message value op bound]` and jumps to the label `invalid`
/// when `value op bound` holds. netdissect.h, ND_ICHECKMSG_U.
pub fn nd_icheckmsg_u(
    ndo: &mut Netdissect,
    message: &str,
    value: u32,
    op: Cmp,
    bound: u32,
) -> Result<(), Invalid> {
    let (bad, symbol) = match op {
        Cmp::Lt => (value < bound, "<"),
        Cmp::Gt => (value > bound, ">"),
        Cmp::Ne => (value != bound, "!="),
    };
    if bad {
        ndo.print(format_args!(" [{message} {value} {symbol} {bound}]"))?;
        return Err(Invalid::Jump);
    }
    Ok(())
}

/// Prints formatted text, `ND_PRINT` of the original.
macro_rules! nd_print {
    ($ndo:expr, $($arg:tt)*) => {
        $ndo.print(format_args!($($arg)*))
    };
}
pub(crate) use nd_print;

/// A link-layer address that a printer of the payload may print, with the
/// function that formats it. netdissect.h, struct lladdr_info.
#[derive(Clone, Copy)]
pub struct LladdrInfo<'a> {
    pub addr_string: fn(&Netdissect, &[u8], usize) -> Result<String, Truncated>,
    /// The packet bytes from the address on.
    pub addr: &'a [u8],
}

impl LladdrInfo<'_> {
    /// The address as text, `(src->addr_string)(ndo, src->addr)`.
    pub fn string(&self, ndo: &Netdissect) -> Result<String, Truncated> {
        (self.addr_string)(ndo, self.addr, 0)
    }
}

/// The protocol that `-T` forces on the packets, the `PT_` values of
/// netdissect.h.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    Vat,
    Wb,
    Rpc,
    Rtp,
    Rtcp,
    Snmp,
    Cnfp,
    Tftp,
    Aodv,
    Carp,
    Radius,
    Zmtp1,
    Vxlan,
    Pgm,
    PgmZmtp1,
    Lmp,
    Resp,
    Ptp,
    Someip,
    Domain,
}

/// `netdissect_options`, the options and the state of the printers.
pub struct Netdissect<'a> {
    pub out: &'a mut dyn Write,
    /// `-b`, 4-byte AS numbers in the dotted notation.
    pub bflag: u32,
    /// `-e`, the link-level header.
    pub eflag: u32,
    /// `-f`, foreign addresses left as numbers.
    pub fflag: u32,
    /// `-g`, verbose IP output on one line.
    pub gflag: u32,
    /// `-H`, the 802.11s draft mesh header.
    pub big_hflag: u32,
    /// `-K`, checksums left unchecked.
    pub big_kflag: u32,
    /// `-n`, addresses left as numbers.
    pub nflag: u32,
    /// `-N`, domains removed from host names.
    pub big_nflag: u32,
    /// `-q`, shorter output.
    pub qflag: u32,
    /// `-S`, absolute TCP sequence numbers.
    pub big_sflag: u32,
    /// `-u`, undecoded NFS handles.
    pub uflag: u32,
    /// `-v`, counted.
    pub vflag: u32,
    /// Raised by `-q`, `-x` and `-X`. The printers skip the default dump of
    /// an unknown payload when it is set.
    pub suppress_default_print: u32,
    /// `-T`.
    pub packettype: Option<PacketType>,
    /// `-t`, counted. 0 prints the time of day, 1 no time stamp, 2 Unix
    /// time, 3 the delta to the previous packet, 4 the date, 5 the delta to
    /// the first packet.
    pub tflag: u32,
    pub tstamp_precision: TstampPrecision,
    /// The last second that a time stamp printed, with the date and local
    /// flags and its text. Packets come many to a second, and converting
    /// the time anew for each one was a large part of the printing.
    pub(crate) last_second: Option<(i64, bool, bool, String)>,
    /// `-#`.
    pub packet_number: bool,
    /// `-x`, counted.
    pub xflag: u32,
    /// `-X`, counted.
    pub big_xflag: u32,
    /// `-A`, counted.
    pub aflag: u32,
    /// `-M`, the secret of TCP-MD5 and of the HMAC-MD5 signatures.
    pub sigsecret: Option<Vec<u8>>,
    /// `-E`, the secrets of ESP until the first ESP or ISAKMP packet reads
    /// them into `sa_list`.
    pub espsecret: Option<Vec<u8>>,
    pub(crate) sa_list: SaList,
    /// The warnings for the standard error, which the program writes after
    /// the packet. print.c, ndo_warning.
    pub warnings: Vec<Vec<u8>>,
    /// The name of the protocol that is printed, for the truncation marker.
    pub protocol: &'static str,
    /// The length of the link-layer header, which `-x` and `-X` skip.
    pub ll_hdr_len: u32,
    /// The time stamp that `-ttt` and `-ttttt` count from, the static
    /// `tv_ref` of ts_print in util-print.c.
    pub(crate) tv_ref: Timeval,
    /// The TCP conversations for the relative sequence numbers.
    pub(crate) tcp_seq_hash: TcpSeqHash,
    /// The initiators of ISAKMP exchanges, which tell the sides apart.
    pub(crate) isakmp_cookies: CookieCache,
    /// The recent NFS requests, which tell how to print their replies.
    pub(crate) nfs_xid_map: XidMap,
    /// The recent AFS calls, which tell how to print their replies.
    pub(crate) rx_cache: RxCache,
    /// The compressed SLIP connections.
    pub(crate) sl: SlipState,
    /// What the SMB printers keep from one packet to the next.
    #[cfg(feature = "smb")]
    pub(crate) smb: SmbState,
    /// The network and the mask of the interface with `-f`. Addresses
    /// outside it keep their numbers. Both are 0 otherwise, which takes in
    /// every address. f_localnet and f_netmask of addrtoname.c, in the
    /// byte order of the packet.
    pub(crate) f_localnet: u32,
    pub(crate) f_netmask: u32,
    /// The text of every IPv4 address printed so far, hnametable of
    /// addrtoname.c. A name is looked up once.
    pub(crate) ipv4_names: RefCell<HashMap<[u8; 4], String>>,
    /// The same for IPv6, h6nametable of addrtoname.c.
    pub(crate) ipv6_names: RefCell<HashMap<[u8; 16], String>>,
    /// The names of MAC addresses, enametable of addrtoname.c.
    pub(crate) ether_names: RefCell<HashMap<[u8; 6], String>>,
    /// The names of TCP and UDP ports from the services file, tporttable
    /// and uporttable of addrtoname.c. Empty with `-n`.
    pub(crate) tcp_ports: HashMap<u16, String>,
    pub(crate) udp_ports: HashMap<u16, String>,
    /// The resolver of the system. The program sets it when it runs without
    /// `-n`, so unit tests never wait on it and may put their own in.
    pub(crate) host_name: fn(&[u8; 4]) -> Option<Vec<u8>>,
    pub(crate) host_name6: fn(&[u8; 16]) -> Option<Vec<u8>>,
    /// `ether_ntohost` of the system, set like `host_name`.
    pub(crate) ether_name: fn(&[u8; 6]) -> Option<Vec<u8>>,
    /// `getrpcbynumber` of the system, set like `host_name`.
    pub(crate) rpc_name: fn(u32) -> Option<Vec<u8>>,
    /// `if_indextoname` of the system for SLL2. The program sets it, and
    /// unit tests may put their own in.
    pub(crate) interface_name: fn(u32) -> Option<Vec<u8>>,
    /// The captured packet that the printers see. A printer may reach
    /// past the end of the data it received, up to an end saved in
    /// `snapends`.
    pub(crate) packet: Rc<[u8]>,
    /// The end of the data before each cut of the snapshot, innermost
    /// last, as an offset into `packet`. `None` stands for a buffer of its
    /// own. ndo_packet_info_stack of the original.
    pub(crate) snapends: Vec<Option<usize>>,
    /// The text of the packet being printed, when [`Netdissect::buffered`]
    /// made this context. It goes to `out` at the end of the packet in one
    /// write, which spares a call through `out` for every piece of text.
    pending: Option<Vec<u8>>,
    /// The bytes of the unescaped PPP frames that are being printed, one
    /// frame inside another.
    pub(crate) hdlc_bytes: usize,
}

/// The most bytes that `hdlc_bytes` may count.
pub(crate) const MAX_HDLC_BYTES: usize = 1 << 30;

impl<'a> Netdissect<'a> {
    pub fn new(out: &'a mut dyn Write) -> Self {
        Netdissect {
            out,
            bflag: 0,
            eflag: 0,
            fflag: 0,
            gflag: 0,
            big_hflag: 0,
            big_kflag: 0,
            nflag: 0,
            big_nflag: 0,
            qflag: 0,
            big_sflag: 0,
            uflag: 0,
            vflag: 0,
            suppress_default_print: 0,
            packettype: None,
            tflag: 0,
            tstamp_precision: TstampPrecision::Micro,
            last_second: None,
            hdlc_bytes: 0,
            packet_number: false,
            xflag: 0,
            big_xflag: 0,
            aflag: 0,
            sigsecret: None,
            espsecret: None,
            sa_list: SaList::default(),
            warnings: Vec::new(),
            pending: None,
            protocol: "",
            ll_hdr_len: 0,
            tv_ref: Timeval { sec: 0, usec: 0 },
            tcp_seq_hash: TcpSeqHash::new(),
            isakmp_cookies: CookieCache::new(),
            nfs_xid_map: XidMap::new(),
            rx_cache: RxCache::new(),
            sl: SlipState::new(),
            #[cfg(feature = "smb")]
            smb: SmbState::default(),
            f_localnet: 0,
            f_netmask: 0,
            ipv4_names: RefCell::new(HashMap::new()),
            ipv6_names: RefCell::new(HashMap::new()),
            ether_names: RefCell::new(HashMap::new()),
            tcp_ports: HashMap::new(),
            udp_ports: HashMap::new(),
            host_name: |_| None,
            host_name6: |_| None,
            rpc_name: |_| None,
            ether_name: |_| None,
            interface_name: |_| None,
            packet: Rc::from([]),
            snapends: Vec::new(),
        }
    }

    /// The offset of `data` in `packet`, when it lies there.
    pub fn packet_offset(&self, data: &[u8]) -> Option<usize> {
        let start = data
            .as_ptr()
            .addr()
            .checked_sub(self.packet.as_ptr().addr())?;
        (start.checked_add(data.len())? <= self.packet.len()).then_some(start)
    }

    /// Saves the end of `data` before a printer cuts it. netdissect.c,
    /// nd_push_snaplen.
    pub fn push_snaplen(&mut self, data: &[u8]) {
        let end = self.packet_offset(data).map(|start| start + data.len());
        self.snapends.push(end);
    }

    /// Notes that the printers inside see a buffer of their own.
    /// netdissect.c, nd_push_buffer.
    pub fn push_buffer(&mut self) {
        self.snapends.push(None);
    }

    /// netdissect.c, nd_pop_packet_info.
    pub fn pop_packet_info(&mut self) {
        self.snapends.pop();
    }

    /// print.c, ndo_warning.
    pub fn warning(&mut self, message: impl Into<Vec<u8>>) {
        self.warnings.push(message.into());
    }

    /// A context that keeps the text of each packet until
    /// [`Netdissect::write_pending`]. The program prints this way, and the
    /// tests of the printers read `out` straight after a call.
    pub fn buffered(out: &'a mut dyn Write) -> Self {
        let mut ndo = Netdissect::new(out);
        ndo.pending = Some(Vec::with_capacity(4096));
        ndo
    }

    /// Writes the kept text of the packet to `out`.
    pub fn write_pending(&mut self) -> PrintResult {
        if let Some(pending) = self.pending.as_mut().filter(|p| !p.is_empty()) {
            let result = self.out.write_all(pending);
            pending.clear();
            result?;
        }
        Ok(())
    }

    /// Writes bytes that a printer has put together as they are, for the
    /// dumps that would cost one formatted write per byte otherwise.
    pub fn write_raw(&mut self, bytes: &[u8]) -> PrintResult {
        match self.pending.as_mut() {
            Some(pending) => pending.extend_from_slice(bytes),
            None => self.out.write_all(bytes)?,
        }
        Ok(())
    }

    /// Writes the text with the characters of [`name_text`] back as the
    /// bytes they stand for.
    pub fn print(&mut self, args: fmt::Arguments) -> PrintResult {
        // Text without arguments needs no formatter.
        if let Some(text) = args.as_str()
            && !text.as_bytes().contains(&0xf4)
        {
            return self.write_raw(text.as_bytes());
        }
        let formatted = match self.pending.as_mut() {
            Some(pending) => fmt::write(&mut RawBytes(pending), args),
            None => {
                let mut text = Vec::new();
                let formatted = fmt::write(&mut RawBytes(&mut text), args);
                self.out.write_all(&text)?;
                formatted
            }
        };
        // Only a Display of the port itself can fail, and none does.
        formatted.map_err(|_| io::Error::other("formatter error"))?;
        Ok(())
    }
}

/// The first of the private characters that stand for the bytes 0x80 to
/// 0xFF of a name. They are the last 128 characters of Unicode.
const RAW_BYTE_BASE: u32 = 0x10_FF00;

/// A name from a file or from the system as text that prints as its bytes.
/// The original prints such names with `%s`, so bytes outside UTF-8 go out
/// unchanged, and a width counts bytes. Each byte above 0x7F becomes one
/// private character here, so both stay as in C.
pub fn name_text(name: &[u8]) -> String {
    name.iter()
        .map(|&b| {
            if b.is_ascii() {
                char::from(b)
            } else {
                char::from_u32(RAW_BYTE_BASE + u32::from(b)).unwrap_or('?')
            }
        })
        .collect()
}

/// The text of [`Netdissect::print`].
struct RawBytes<'b>(&'b mut Vec<u8>);

impl fmt::Write for RawBytes<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // UTF-8 starts the characters of the last plane with 0xF4.
        if s.as_bytes().contains(&0xf4) {
            for c in s.chars() {
                match u32::from(c).checked_sub(RAW_BYTE_BASE) {
                    Some(b @ 0x80..=0xff) => self.0.push(b as u8),
                    _ => self
                        .0
                        .extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
                }
            }
        } else {
            self.0.extend_from_slice(s.as_bytes());
        }
        Ok(())
    }
}

/// Splits the bytes from a position to the end of the captured data into
/// the `length` bytes that a printer wants and whether some are missing.
/// `ND_BYTES_AVAILABLE_AFTER` with the check that the dump functions do.
pub fn available(data: &[u8], length: u32) -> (&[u8], bool) {
    match usize::try_from(length) {
        Ok(length) if length <= data.len() => (data.split_at(length).0, false),
        _ => (data, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffered_text_waits_for_the_end_of_the_packet() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::buffered(&mut out);
        nd_print!(ndo, "IP {} > ", name_text(b"h\xe9")).unwrap();
        ndo.write_raw(b"x\n").unwrap();
        ndo.write_pending().unwrap();
        nd_print!(ndo, "kept").unwrap();
        drop(ndo);
        // A name prints as its bytes, as %s does in the original.
        assert_eq!(out, b"IP h\xe9 > x\n");
    }

    #[test]
    fn unbuffered_text_goes_out_at_once() {
        let mut out = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        nd_print!(ndo, "{}", name_text(b"\xff")).unwrap();
        drop(ndo);
        assert_eq!(out, b"\xff");
    }
}
