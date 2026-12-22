/*
 * Copyright (c) 2011 Jakub Zawadzki
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote
 * products derived from this software without specific prior written
 * permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

//! Capture from the log groups and the queues of netfilter, the devices
//! `nflog` and `nfqueue`, without libpcap. It follows pcap-netfilter-linux.c
//! of libpcap 1.11.1, so the link-layer types, the messages to the kernel,
//! the errors and the counters are those of libpcap.

use std::ffi::{c_int, c_void};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::capture::Own;
use crate::pcap_linux::{
    AF_INET, AF_NETLINK, EINTR, EPERM, MAXIMUM_SNAPLEN, PCAP_ERROR_NOT_ACTIVATED, SOCK_RAW,
    SOL_SOCKET, Settings, Wait, errmsg, errno, interrupt, new_event, recv_into, set_option,
    socket_of, statustostr, wait_readable,
};
use crate::{Header, Next, PCAP_ERROR, PCAP_ERROR_PERM_DENIED, Stats, Userland};

// pcap/dlt.h.
const DLT_IPV4: i32 = 228;
const DLT_NFLOG: i32 = 239;

// pcap/pcap.h.
const PCAP_ERROR_RFMON_NOTSUP: i32 = -6;
const PCAP_ERROR_TSTAMP_PRECISION_NOTSUP: i32 = -12;
const PCAP_TSTAMP_HOST: i32 = 0;
const PCAP_WARNING_TSTAMP_TYPE_NOTSUP: i32 = 3;

// errno.h and sys/socket.h.
const ENOBUFS: i32 = 105;
const EBADMSG: i32 = 74;
const EINVAL: i32 = 22;
const AF_UNSPEC: u8 = 0;
const SO_RCVBUF: c_int = 8;

// linux/netlink.h.
const NETLINK_NETFILTER: c_int = 12;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_MULTI: u16 = 0x02;
const NLM_F_ACK: u16 = 0x04;

// linux/netfilter/nfnetlink.h and linux/netfilter.h.
const NFNETLINK_V0: u8 = 0;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFNL_SUBSYS_ULOG: u16 = 4;
const NF_ACCEPT: u32 = 1;

// linux/netfilter/nfnetlink_log.h.
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_CFG_CMD_PF_BIND: u8 = 3;
const NFULNL_CFG_CMD_PF_UNBIND: u8 = 4;
const NFULNL_COPY_PACKET: u8 = 0x02;

// linux/netfilter/nfnetlink_queue.h.
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_PF_BIND: u8 = 3;
const NFQNL_CFG_CMD_PF_UNBIND: u8 = 4;
const NFQNL_COPY_PACKET: u8 = 2;

// pcap-netfilter-linux.c.
const MAX_GROUP: usize = 32;
/// The netlink header with the header of netfilter, HDR_LENGTH.
const HDR_LENGTH: u32 = 20;
/// struct nlmsghdr, NLMSG_SPACE(0).
const NLMSG_HDRLEN: u32 = 16;
/// struct nlmsgerr, the error and the header of the request.
const NLMSGERR_LEN: u32 = 20;
/// struct sockaddr_nl.
pub(crate) const SOCKADDR_NL_LEN: u32 = 12;

/// linux/netlink.h, struct sockaddr_nl.
#[repr(C)]
#[derive(Default)]
pub(crate) struct SockaddrNl {
    pub(crate) family: u16,
    pub(crate) pad: u16,
    pub(crate) pid: u32,
    pub(crate) groups: u32,
}

unsafe extern "C" {
    pub(crate) fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const SockaddrNl,
        addrlen: u32,
    ) -> isize;
    pub(crate) fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut SockaddrNl,
        addrlen: *mut u32,
    ) -> isize;
}

/// The kind of a device, nftype_t.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Nflog,
    Nfqueue,
}

/// netfilter_create, whether the device is a log group or a queue of
/// netfilter: `nflog` or `nfqueue`, alone or with `:` and the groups.
pub(crate) fn is_netfilter(device: &[u8]) -> bool {
    [&b"nflog"[..], b"nfqueue"].iter().any(|prefix| {
        device
            .strip_prefix(*prefix)
            .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b':'))
    })
}

/// strtol with the base 0, the value and the number of bytes it takes, 0
/// when there is no number. The value saturates as in glibc.
fn strtol(text: &[u8]) -> (i64, usize) {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let mut at = text.iter().take_while(|b| space(b)).count();
    let negative = text.get(at) == Some(&b'-');
    if matches!(text.get(at), Some(b'-' | b'+')) {
        at += 1;
    }
    let digit = |at: usize, radix: u32| text.get(at).and_then(|&b| char::from(b).to_digit(radix));
    let mut radix = 10;
    if text.get(at) == Some(&b'0') {
        radix = 8;
        // "0x" with no digit after it is the number 0 and the letter x.
        if matches!(text.get(at + 1), Some(b'x' | b'X')) && digit(at + 2, 16).is_some() {
            radix = 16;
            at += 2;
        }
    }
    let start = at;
    let mut value: u64 = 0;
    let mut overflow = false;
    while let Some(d) = digit(at, radix) {
        match value
            .checked_mul(u64::from(radix))
            .and_then(|v| v.checked_add(u64::from(d)))
        {
            Some(v) => value = v,
            None => overflow = true,
        }
        at += 1;
    }
    if at == start {
        return (0, 0);
    }
    let limit = if negative {
        i64::MIN.unsigned_abs()
    } else {
        i64::MAX.unsigned_abs()
    };
    let value = if overflow || value > limit {
        limit
    } else {
        value
    };
    let value = if negative {
        0i64.wrapping_sub_unsigned(value)
    } else {
        i64::try_from(value).unwrap_or(i64::MAX)
    };
    (value, at)
}

/// netfilter_activate, the kind and the groups of a device such as
/// `nflog:5,6`. Group 0 when the name has none.
fn parse_device(device: &[u8]) -> Result<(Kind, Vec<u16>), String> {
    let name = String::from_utf8_lossy(device);
    let (kind, mut rest) = if let Some(rest) = device.strip_prefix(b"nflog") {
        (Some(Kind::Nflog), rest)
    } else if let Some(rest) = device.strip_prefix(b"nfqueue") {
        (Some(Kind::Nfqueue), rest)
    } else {
        (None, device)
    };
    let mut groups = Vec::new();
    if let (Some(_), Some(list)) = (kind, rest.strip_prefix(b":")) {
        rest = list;
        while !rest.is_empty() {
            if groups.len() == MAX_GROUP {
                return Err(format!("Maximum {MAX_GROUP} netfilter groups! dev: {name}"));
            }
            let (group, len) = strtol(rest);
            if len != 0 {
                let group = u16::try_from(group)
                    .map_err(|_| format!("Netfilter group range from 0 to 65535 (got {group})"))?;
                groups.push(group);
                rest = rest.get(len..).unwrap_or_default();
            }
            match rest.strip_prefix(b",") {
                Some(after) => rest = after,
                None => break,
            }
        }
    }
    let Some(kind) = kind.filter(|_| rest.is_empty()) else {
        return Err(format!("Can't get netfilter group(s) index from {name}"));
    };
    if groups.is_empty() {
        groups.push(0);
    }
    Ok((kind, groups))
}

/// The number of netfilter_send_config_msg, which libpcap keeps for all
/// its captures and starts at the time.
static SEQ_ID: AtomicU32 = AtomicU32::new(0);

fn next_seq_id() -> u32 {
    let start = || {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        // time(NULL) narrowed to an unsigned int.
        now.map_or(0, |d| d.as_secs() as u32)
    };
    let mut seq = SEQ_ID.load(Ordering::Relaxed);
    if seq == 0 {
        seq = start();
    }
    seq = seq.wrapping_add(1);
    SEQ_ID.store(seq, Ordering::Relaxed);
    seq
}

/// A message of netfilter_send_config_msg in a buffer of 1024 bytes, with
/// its length: the netlink header, struct nfgenmsg and one attribute.
fn config_msg(
    msg_type: u16,
    ack: bool,
    family: u8,
    res_id: u16,
    attr: (u16, &[u8]),
    seq: u32,
) -> ([u8; 1024], usize) {
    let mut buf = [0u8; 1024];
    let (attr_type, data) = attr;
    // NFA_LENGTH of the data, then NLMSG_ALIGN and NFA_ALIGN.
    let nfa_len = 4 + data.len();
    let len = HDR_LENGTH as usize + ((nfa_len + 3) & !3);
    let flags = NLM_F_REQUEST | if ack { NLM_F_ACK } else { 0 };
    let mut msg = Vec::with_capacity(len);
    msg.extend((len as u32).to_ne_bytes());
    msg.extend(msg_type.to_ne_bytes());
    msg.extend(flags.to_ne_bytes());
    msg.extend(seq.to_ne_bytes());
    msg.extend(0u32.to_ne_bytes());
    msg.extend([family, NFNETLINK_V0]);
    msg.extend(res_id.to_be_bytes());
    msg.extend((nfa_len as u16).to_ne_bytes());
    msg.extend(attr_type.to_ne_bytes());
    msg.extend(data);
    buf.iter_mut().zip(msg).for_each(|(out, b)| *out = b);
    (buf, len)
}

/// netfilter_send_config_msg. With `ack` it waits for the answer of the
/// kernel. The error is an errno.
fn send_config_msg(
    fd: RawFd,
    msg_type: u16,
    ack: bool,
    family: u8,
    res_id: u16,
    attr: (u16, &[u8]),
) -> Result<(), i32> {
    let seq = next_seq_id();
    let (mut buf, len) = config_msg(msg_type, ack, family, res_id, attr, seq);
    let mut snl = SockaddrNl {
        family: AF_NETLINK as u16,
        ..SockaddrNl::default()
    };
    // SAFETY: the buffer has more than `len` bytes, and the address is a
    // struct sockaddr_nl.
    let sent = unsafe { sendto(fd, buf.as_ptr().cast(), len, 0, &snl, SOCKADDR_NL_LEN) };
    if sent == -1 {
        return Err(errno());
    }
    if !ack {
        return Ok(());
    }
    loop {
        let mut addrlen = SOCKADDR_NL_LEN;
        let received = loop {
            // SAFETY: the buffer and the address have the sizes that are
            // passed. The answer goes into the buffer of the request, as in
            // the original.
            let n = unsafe {
                recvfrom(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    0,
                    &mut snl,
                    &mut addrlen,
                )
            };
            if n != -1 || errno() != EINTR {
                break n;
            }
        };
        // The original takes an empty answer for a success.
        if received == 0 {
            return Ok(());
        }
        let Ok(received) = u32::try_from(received) else {
            return Err(errno());
        };
        if addrlen != SOCKADDR_NL_LEN || snl.family != AF_NETLINK as u16 {
            return Err(EINVAL);
        }
        // An answer that is not from the kernel or not to this request.
        if snl.pid != 0 || seq != u32_at(&buf, 8) {
            continue;
        }
        if let Some(status) = ack_status(&buf, received) {
            return status;
        }
    }
}

/// The status of the error or the end in the answer of the kernel, the
/// loop of netfilter_send_config_msg over its messages. None when the
/// answer has neither.
fn ack_status(buf: &[u8], received: u32) -> Option<Result<(), i32>> {
    let mut at = 0usize;
    let mut len = received;
    // NLMSG_OK.
    while len >= NLMSG_HDRLEN {
        let nlmsg_len = u32_at(buf, at);
        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > len {
            break;
        }
        let msg_type = u16_at(buf, at + 4);
        let flags = u16_at(buf, at + 6);
        if msg_type == NLMSG_ERROR || (msg_type == NLMSG_DONE && flags & NLM_F_MULTI != 0) {
            if nlmsg_len < NLMSGERR_LEN {
                return Some(Err(EBADMSG));
            }
            let error = i32::from_ne_bytes(u32_at(buf, at + 16).to_ne_bytes());
            return Some(if error == 0 {
                Ok(())
            } else {
                Err(error.wrapping_neg())
            });
        }
        // NLMSG_NEXT.
        let step = align4(nlmsg_len);
        len = len.saturating_sub(step);
        at += step as usize;
    }
    None
}

/// netfilter_handle_send_msg_error.
fn send_msg_error(errno: i32, tag: &str) -> (i32, String) {
    if errno == EPERM {
        (
            PCAP_ERROR_PERM_DENIED,
            format!("{tag} failed - CAP_NET_ADMIN may be required"),
        )
    } else {
        (PCAP_ERROR, errmsg(errno, tag))
    }
}

/// NLMSG_ALIGN and NFA_ALIGN.
fn align4(len: u32) -> u32 {
    len.wrapping_add(3) & !3
}

fn u32_at(buf: &[u8], at: usize) -> u32 {
    buf.get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_ne_bytes)
}

fn u16_at(buf: &[u8], at: usize) -> u16 {
    buf.get(at..at + 2)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u16::from_ne_bytes)
}

/// What one netlink message of the buffer gives, the loop body of
/// netfilter_read_linux.
#[derive(Debug, PartialEq, Eq)]
struct Message {
    /// The start and the length of the packet in the buffer.
    payload: Option<(usize, u32)>,
    /// The queue and the number of a packet of a queue, which gets its
    /// verdict.
    verdict: Option<(u16, u32)>,
    /// Where the next message starts.
    next: usize,
}

/// netfilter_read_linux, the message at `at` of a buffer whose first `end`
/// bytes came from the kernel. `cc` is what the original checks the length
/// against. None when less than a netlink header is left.
fn parse_message(
    buf: &[u8],
    at: usize,
    end: usize,
    cc: u32,
    linktype: i32,
) -> Result<Option<Message>, String> {
    let left = end.saturating_sub(at);
    if left < NLMSG_HDRLEN as usize {
        return Ok(None);
    }
    let nlmsg_len = u32_at(buf, at);
    if nlmsg_len < NLMSG_HDRLEN || cc < nlmsg_len {
        return Err(format!(
            "Message truncated: (got: {cc}) (nlmsg_len: {nlmsg_len})"
        ));
    }
    let nlmsg_type = u16_at(buf, at + 4);
    let kind = match (nlmsg_type >> 8, nlmsg_type & 0xff) {
        (NFNL_SUBSYS_ULOG, NFULNL_MSG_PACKET) => Some(Kind::Nflog),
        (NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET) => Some(Kind::Nfqueue),
        _ => None,
    };
    let mut message = Message {
        payload: None,
        verdict: None,
        // The length runs to the end of the data at most.
        next: at + (align4(nlmsg_len) as usize).min(left),
    };
    let Some(kind) = kind else {
        return Ok(Some(message));
    };
    if linktype == DLT_NFLOG {
        // The message after the netlink header, as DLT_NFLOG has it.
        message.payload = Some((at + NLMSG_HDRLEN as usize, nlmsg_len - NLMSG_HDRLEN));
        return Ok(Some(message));
    }
    if nlmsg_len < HDR_LENGTH {
        return Err(format!("Malformed message: (nlmsg_len: {nlmsg_len})"));
    }
    let mut id = 0;
    if nlmsg_len > HDR_LENGTH {
        // The attributes after struct nfgenmsg, NFA_OK and NFA_NEXT.
        let mut attr = at + HDR_LENGTH as usize;
        let mut len = i64::from(nlmsg_len - HDR_LENGTH);
        while len >= 4 {
            let nfa_len = u16_at(buf, attr);
            if nfa_len < 4 || i64::from(nfa_len) > len {
                break;
            }
            let data = (attr + 4, u32::from(nfa_len) - 4);
            match (kind, u16_at(buf, attr + 2) & 0x7fff) {
                (Kind::Nfqueue, NFQA_PACKET_HDR) => id = u32::from_be(u32_at(buf, attr + 4)),
                (Kind::Nfqueue, NFQA_PAYLOAD) | (Kind::Nflog, NFULA_PAYLOAD) => {
                    message.payload = Some(data);
                }
                _ => {}
            }
            let step = align4(u32::from(nfa_len));
            len -= i64::from(step);
            attr += step as usize;
        }
    }
    if kind == Kind::Nfqueue {
        // res_id of struct nfgenmsg.
        let queue = u16::from_be(u16_at(buf, at + 18));
        message.verdict = Some((queue, id));
    }
    Ok(Some(message))
}

/// A capture from netfilter before and after its activation.
pub(crate) struct Netfilter {
    device: Vec<u8>,
    settings: Settings,
    errbuf: String,
    active: Option<Active>,
}

/// The state of an activated capture, with struct pcap_netfilter.
struct Active {
    fd: OwnedFd,
    /// Written by `break_loop` to wake the wait.
    event: OwnedFd,
    linktype: i32,
    dlt_list: Vec<i32>,
    snapshot: i32,
    /// The buffer of `bufsize` bytes, which keeps the bytes of earlier
    /// reads past the end of the last one, as the buffer of libpcap does.
    buf: Vec<u8>,
    /// The bytes of the last read and where the next message starts.
    cc: usize,
    at: usize,
    filter: Option<Userland>,
    packets_read: u32,
    packets_nobufs: u32,
}

impl Netfilter {
    pub(crate) fn new(device: &[u8]) -> Netfilter {
        Netfilter {
            device: device.to_vec(),
            settings: Settings::default(),
            errbuf: String::new(),
            active: None,
        }
    }

    /// netfilter_activate.
    fn try_activate(&mut self) -> Result<Active, (i32, String)> {
        let (kind, groups) = parse_device(&self.device).map_err(|text| (PCAP_ERROR, text))?;
        let snaplen = self.settings.snaplen;
        let snapshot = if snaplen <= 0 || snaplen > MAXIMUM_SNAPLEN {
            MAXIMUM_SNAPLEN
        } else {
            snaplen
        };
        let fd = socket_of(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER)
            .map_err(|e| (PCAP_ERROR, errmsg(e, "Can't create raw socket")))?;
        let event = new_event().map_err(|e| (PCAP_ERROR, errmsg(e, "could not open eventfd")))?;
        let (linktype, dlt_list) = match kind {
            Kind::Nflog => (DLT_NFLOG, vec![DLT_NFLOG, DLT_IPV4]),
            Kind::Nfqueue => (DLT_IPV4, Vec::new()),
        };
        configure(fd.as_raw_fd(), kind, &groups, snapshot)?;
        if self.settings.rfmon {
            return Err((PCAP_ERROR_RFMON_NOTSUP, String::new()));
        }
        // pcap_set_buffer_size ignores what is not above 0.
        if let Some(size) = self.settings.buffer_size.filter(|&size| size > 0) {
            set_option(fd.as_raw_fd(), SOL_SOCKET, SO_RCVBUF, &size)
                .map_err(|e| (PCAP_ERROR, errmsg(e, "SO_RCVBUF")))?;
        }
        Ok(Active {
            fd,
            event,
            linktype,
            dlt_list,
            snapshot,
            buf: vec![0; 128 + snapshot as usize],
            cc: 0,
            at: 0,
            filter: None,
            packets_read: 0,
            packets_nobufs: 0,
        })
    }
}

/// The messages of netfilter_activate that bind the socket to the groups
/// and set the copy of the packets.
fn configure(fd: RawFd, kind: Kind, groups: &[u16], snapshot: i32) -> Result<(), (i32, String)> {
    let (subsys, msg, cmd_type, mode_type) = match kind {
        Kind::Nflog => (
            NFNL_SUBSYS_ULOG,
            NFULNL_MSG_CONFIG,
            NFULA_CFG_CMD,
            NFULA_CFG_MODE,
        ),
        Kind::Nfqueue => (
            NFNL_SUBSYS_QUEUE,
            NFQNL_MSG_CONFIG,
            NFQA_CFG_CMD,
            NFQA_CFG_PARAMS,
        ),
    };
    let msg_type = (subsys << 8) | msg;
    let (unbind, bind, group_bind, copy) = match kind {
        Kind::Nflog => (
            (NFULNL_CFG_CMD_PF_UNBIND, "NFULNL_CFG_CMD_PF_UNBIND"),
            (NFULNL_CFG_CMD_PF_BIND, "NFULNL_CFG_CMD_PF_BIND"),
            NFULNL_CFG_CMD_BIND,
            (NFULNL_COPY_PACKET, "NFULNL_COPY_PACKET"),
        ),
        Kind::Nfqueue => (
            (NFQNL_CFG_CMD_PF_UNBIND, "NFQNL_CFG_CMD_PF_UNBIND"),
            (NFQNL_CFG_CMD_PF_BIND, "NFQNL_CFG_CMD_PF_BIND"),
            NFQNL_CFG_CMD_BIND,
            (NFQNL_COPY_PACKET, "NFQNL_COPY_PACKET"),
        ),
    };
    let family = AF_INET as u8;
    // nflog_send_config_cmd sends the family in struct nfgenmsg and
    // nfqueue_send_config_cmd in struct nfqnl_msg_config_cmd.
    let send_cmd = |group: u16, cmd: u8, pf: u8| -> Result<(), i32> {
        match kind {
            Kind::Nflog => send_config_msg(fd, msg_type, true, pf, group, (cmd_type, &[cmd])),
            Kind::Nfqueue => {
                let body = [cmd, 0, 0, pf];
                send_config_msg(fd, msg_type, true, AF_UNSPEC, group, (cmd_type, &body))
            }
        }
    };
    for (cmd, tag) in [unbind, bind] {
        send_cmd(0, cmd, family).map_err(|e| send_msg_error(e, tag))?;
    }
    let range = (snapshot as u32).to_be_bytes();
    for &group in groups {
        send_cmd(group, group_bind, AF_UNSPEC)
            .map_err(|e| send_msg_error(e, "Can't listen on group index"))?;
        // struct nfulnl_msg_config_mode has a pad byte that struct
        // nfqnl_msg_config_params lacks.
        let (mode, tag) = copy;
        let mut body = range.to_vec();
        body.push(mode);
        if kind == Kind::Nflog {
            body.push(0);
        }
        send_config_msg(fd, msg_type, true, AF_UNSPEC, group, (mode_type, &body))
            .map_err(|e| send_msg_error(e, tag))?;
    }
    Ok(())
}

/// nfqueue_send_verdict, which lets the packet go on. Its error is not
/// checked, as in the original.
fn send_verdict(fd: RawFd, queue: u16, id: u32) {
    let msg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    let body = [NF_ACCEPT.to_be_bytes(), id.to_be_bytes()].concat();
    let _ = send_config_msg(
        fd,
        msg_type,
        false,
        AF_UNSPEC,
        queue,
        (NFQA_VERDICT_HDR, &body),
    );
}

impl Own for Netfilter {
    fn settings(&mut self) -> &mut Settings {
        &mut self.settings
    }

    fn geterr(&self) -> String {
        self.errbuf.clone()
    }

    /// pcap.c, pcap_set_tstamp_precision with no precisions in the list,
    /// which allows microseconds only.
    fn set_tstamp_precision(&mut self, nano: bool) -> i32 {
        if nano {
            return PCAP_ERROR_TSTAMP_PRECISION_NOTSUP;
        }
        self.settings.nano = false;
        0
    }

    /// pcap.c, pcap_set_tstamp_type with no types in the list.
    fn set_tstamp_type(&mut self, tstamp_type: i32) -> i32 {
        if tstamp_type != PCAP_TSTAMP_HOST {
            return PCAP_WARNING_TSTAMP_TYPE_NOTSUP;
        }
        self.settings.tstamp_type = Some(tstamp_type);
        0
    }

    fn list_tstamp_types(&self) -> Vec<i32> {
        vec![PCAP_TSTAMP_HOST]
    }

    /// pcap_cant_set_rfmon.
    fn can_set_rfmon(&self) -> i32 {
        0
    }

    /// pcap.c, pcap_setdirection with no operation for the device.
    fn setdirection(&mut self, _direction: i32) -> i32 {
        if self.active.is_none() {
            self.errbuf = "This handle hasn't been activated yet".into();
            return PCAP_ERROR_NOT_ACTIVATED;
        }
        self.errbuf = "Setting direction is not supported on this device".into();
        PCAP_ERROR
    }

    /// pcap.c, pcap_activate, which puts the text of the status into an
    /// empty error buffer.
    fn activate(&mut self) -> i32 {
        match self.try_activate() {
            Ok(active) => {
                self.active = Some(active);
                0
            }
            Err((status, text)) => {
                self.errbuf = if text.is_empty() {
                    statustostr(status)
                } else {
                    text
                };
                status
            }
        }
    }

    fn datalink(&self) -> i32 {
        self.active
            .as_ref()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.linktype)
    }

    /// The kernel runs no programs for netfilter.
    fn bpf_codegen_flags(&self) -> u32 {
        0
    }

    fn snapshot(&self) -> i32 {
        self.active
            .as_ref()
            .map_or(PCAP_ERROR_NOT_ACTIVATED, |a| a.snapshot)
    }

    /// pcap.c, pcap_list_datalinks.
    fn list_datalinks(&self) -> Result<Vec<i32>, String> {
        match &self.active {
            None => Err(statustostr(PCAP_ERROR_NOT_ACTIVATED)),
            Some(a) if a.dlt_list.is_empty() => Ok(vec![a.linktype]),
            Some(a) => Ok(a.dlt_list.clone()),
        }
    }

    /// pcap.c, pcap_set_datalink, with netfilter_set_datalink.
    fn set_datalink(&mut self, dlt: i32, name: Option<&str>) -> i32 {
        let Some(a) = self.active.as_mut() else {
            return PCAP_ERROR_NOT_ACTIVATED;
        };
        let supported = if a.dlt_list.is_empty() {
            a.linktype == dlt
        } else {
            a.dlt_list.contains(&dlt)
        };
        if dlt < 0 || !supported {
            self.errbuf = match name {
                Some(name) => format!("{name} is not one of the DLTs supported by this device"),
                None => format!("DLT {dlt} is not one of the DLTs supported by this device"),
            };
            return PCAP_ERROR;
        }
        a.linktype = dlt;
        0
    }

    /// pcapint_install_bpf_program, a filter that the program runs.
    fn setfilter(
        &mut self,
        _program: &[(u16, u8, u8, u32)],
        userland: Userland,
    ) -> Result<(), String> {
        let Some(a) = self.active.as_mut() else {
            return Err(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        a.filter = Some(userland);
        Ok(())
    }

    /// netfilter_stats_linux.
    fn stats(&self) -> Result<Stats, String> {
        let Some(a) = &self.active else {
            return Err(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        Ok(Stats {
            recv: a.packets_read,
            drop: a.packets_nobufs,
            ifdrop: 0,
        })
    }

    fn break_on_interrupt(&self) {
        if let Some(a) = &self.active {
            interrupt::set(a.event.as_raw_fd());
        }
    }

    /// netfilter_read_linux, one packet at a time.
    fn next_packet(&mut self) -> Next<'_> {
        let Some(a) = self.active.as_mut() else {
            return Next::Error(statustostr(PCAP_ERROR_NOT_ACTIVATED));
        };
        let event = a.event.as_raw_fd();
        loop {
            if interrupt::take(event) {
                return Next::Break;
            }
            if crate::take_wake() {
                return Next::Wake;
            }
            if a.at >= a.cc {
                match a.refill() {
                    Ok(true) => {}
                    Ok(false) => return Next::Break,
                    Err(text) => return Next::Error(text),
                }
                continue;
            }
            let cc = u32::try_from(a.cc).unwrap_or(u32::MAX);
            let message = match parse_message(&a.buf, a.at, a.cc, cc, a.linktype) {
                Ok(Some(message)) => message,
                Ok(None) => {
                    a.at = a.cc;
                    continue;
                }
                Err(text) => {
                    // The original leaves the rest of the buffer to the
                    // next call.
                    a.cc = 0;
                    a.at = 0;
                    return Next::Error(text);
                }
            };
            a.at = message.next;
            let mut packet = None;
            if let Some((start, len)) = message.payload {
                // libpcap reads on past what recv gave when a batch of NFLOG
                // is cut, the bytes of its heap. The port stops at the end
                // of the data.
                let end = start.saturating_add(len as usize).min(a.cc);
                let data = a.buf.get(start..end).unwrap_or_default();
                let now = SystemTime::now().duration_since(UNIX_EPOCH);
                let now = now.unwrap_or_default();
                let accepted = a
                    .filter
                    .as_ref()
                    .is_none_or(|filter| filter(data, len, None));
                if accepted {
                    a.packets_read = a.packets_read.wrapping_add(1);
                    let header = Header {
                        sec: i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
                        frac: i64::from(now.subsec_micros()),
                        caplen: u32::try_from(data.len()).unwrap_or(u32::MAX),
                        len,
                    };
                    packet = Some((header, start, end));
                }
            }
            if let Some((queue, id)) = message.verdict {
                send_verdict(a.fd.as_raw_fd(), queue, id);
            }
            if let Some((header, start, end)) = packet {
                return Next::Packet(header, a.buf.get(start..end).unwrap_or_default());
            }
        }
    }
}

impl Active {
    /// The recv of netfilter_read_linux. False when the reading is to
    /// stop, which drops what it read, as in the original. True also when
    /// `wake` ends the wait, with nothing read.
    fn refill(&mut self) -> Result<bool, String> {
        let fd = self.fd.as_raw_fd();
        let event = self.event.as_raw_fd();
        loop {
            match wait_readable(fd, event) {
                Ok(Wait::Ready) => {}
                Ok(Wait::Break) => return Ok(false),
                Ok(Wait::Wake) => return Ok(true),
                Err(e) => return Err(errmsg(e, "Can't receive packet")),
            }
            match recv_into(fd, &mut self.buf) {
                Ok(n) => {
                    if interrupt::take(event) {
                        return Ok(false);
                    }
                    self.cc = n;
                    self.at = 0;
                    return Ok(true);
                }
                Err(ENOBUFS) => self.packets_nobufs = self.packets_nobufs.wrapping_add(1),
                Err(e) if e == EINTR || e == crate::pcap_linux::EAGAIN => {}
                Err(e) => return Err(errmsg(e, "Can't receive packet")),
            }
        }
    }
}

impl Drop for Netfilter {
    fn drop(&mut self) {
        if let Some(a) = &self.active {
            interrupt::clear(a.event.as_raw_fd());
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The layouts of the structures of netfilter for the C compiler.
    pub(crate) fn layout_asserts() -> String {
        let mut asserts = String::new();
        for (record, size) in [
            ("struct sockaddr_nl", size_of::<SockaddrNl>()),
            ("struct nlmsghdr", NLMSG_HDRLEN as usize),
            ("struct nlmsgerr", NLMSGERR_LEN as usize),
            ("struct nfgenmsg", 4),
            ("struct nfattr", 4),
            ("struct nfulnl_msg_config_cmd", 1),
            ("struct nfulnl_msg_config_mode", 6),
            ("struct nfqnl_msg_config_cmd", 4),
            ("struct nfqnl_msg_config_params", 5),
            ("struct nfqnl_msg_verdict_hdr", 8),
        ] {
            asserts += &format!("_Static_assert(sizeof({record}) == {size}, \"{record}\");\n");
        }
        for (record, field, at) in [
            ("struct nlmsghdr", "nlmsg_type", 4),
            ("struct nlmsghdr", "nlmsg_flags", 6),
            ("struct nlmsghdr", "nlmsg_seq", 8),
            ("struct nfgenmsg", "res_id", 2),
            ("struct nfqnl_msg_config_cmd", "pf", 2),
            ("struct nfqnl_msg_config_params", "copy_mode", 4),
            ("struct nfulnl_msg_config_mode", "copy_mode", 4),
            ("struct nfqnl_msg_verdict_hdr", "verdict", 0),
            ("struct nfqnl_msg_verdict_hdr", "id", 4),
            ("struct nfqnl_msg_packet_hdr", "packet_id", 0),
        ] {
            asserts += &format!(
                "_Static_assert(offsetof({record}, {field}) == {at}, \"{record} {field}\");\n"
            );
        }
        asserts
    }

    #[test]
    fn netfilter_devices_are_those_of_netfilter_create() {
        for name in ["nflog", "nflog:", "nflog:5", "nfqueue", "nfqueue:x"] {
            assert!(is_netfilter(name.as_bytes()), "{name}");
        }
        for name in ["nflog0", "nfqueues", "nflo", "any", "eth0", ""] {
            assert!(!is_netfilter(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn strtol_reads_as_glibc() {
        let cases: &[(&str, i64, usize)] = &[
            ("5", 5, 1),
            ("  12,", 12, 4),
            ("+7", 7, 2),
            ("-1", -1, 2),
            ("0x1f", 31, 4),
            ("0X1F", 31, 4),
            ("0x", 0, 1),
            ("0xg", 0, 1),
            ("017", 15, 3),
            ("08", 0, 1),
            ("x", 0, 0),
            ("-", 0, 0),
            ("", 0, 0),
            ("99999999999999999999", i64::MAX, 20),
            ("-99999999999999999999", i64::MIN, 21),
            ("9223372036854775807", i64::MAX, 19),
            ("-9223372036854775808", i64::MIN, 20),
        ];
        for &(text, value, len) in cases {
            assert_eq!(strtol(text.as_bytes()), (value, len), "{text}");
        }
    }

    /// The groups and the errors of netfilter_activate.
    #[test]
    fn groups_are_parsed_as_in_libpcap() {
        let ok: &[(&str, Kind, &[u16])] = &[
            ("nflog", Kind::Nflog, &[0]),
            ("nflog:", Kind::Nflog, &[0]),
            ("nflog:5", Kind::Nflog, &[5]),
            ("nflog:5,6", Kind::Nflog, &[5, 6]),
            ("nflog:5,", Kind::Nflog, &[5]),
            ("nflog:,5", Kind::Nflog, &[5]),
            ("nflog:0x10,010", Kind::Nflog, &[16, 8]),
            ("nfqueue:65535", Kind::Nfqueue, &[65535]),
            ("nfqueue: 7", Kind::Nfqueue, &[7]),
        ];
        for &(name, kind, groups) in ok {
            assert_eq!(
                parse_device(name.as_bytes()),
                Ok((kind, groups.to_vec())),
                "{name}"
            );
        }
        let thirty_two = (0..32).map(|n| n.to_string()).collect::<Vec<_>>().join(",");
        let max = format!("nflog:{thirty_two}");
        assert_eq!(parse_device(max.as_bytes()).unwrap().1.len(), 32);
        assert_eq!(
            parse_device(format!("{max},").as_bytes()).unwrap().1.len(),
            32
        );
        let errors = [
            (
                "nflog:x",
                "Can't get netfilter group(s) index from nflog:x".to_owned(),
            ),
            (
                "nflog:5x",
                "Can't get netfilter group(s) index from nflog:5x".into(),
            ),
            (
                "nflog5",
                "Can't get netfilter group(s) index from nflog5".into(),
            ),
            (
                "eth0",
                "Can't get netfilter group(s) index from eth0".into(),
            ),
            (
                "nflog:70000",
                "Netfilter group range from 0 to 65535 (got 70000)".into(),
            ),
            (
                "nflog:-1",
                "Netfilter group range from 0 to 65535 (got -1)".into(),
            ),
            (
                "nflog:99999999999999999999",
                "Netfilter group range from 0 to 65535 (got 9223372036854775807)".into(),
            ),
            (
                &*format!("{max},1"),
                format!("Maximum 32 netfilter groups! dev: {max},1"),
            ),
        ];
        for (name, text) in errors {
            assert_eq!(parse_device(name.as_bytes()), Err(text), "{name}");
        }
    }

    /// The bytes of netfilter_send_config_msg for a command of nflog.
    #[test]
    fn config_messages_have_the_layout_of_libpcap() {
        let msg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
        let (buf, len) = config_msg(msg_type, true, 2, 5, (NFULA_CFG_CMD, &[1]), 0x0102_0304);
        assert_eq!(len, 28);
        let mut want = Vec::new();
        want.extend(28u32.to_ne_bytes());
        want.extend(0x0401u16.to_ne_bytes());
        want.extend((NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        want.extend(0x0102_0304u32.to_ne_bytes());
        want.extend(0u32.to_ne_bytes());
        want.extend([2, 0, 0, 5]);
        want.extend(5u16.to_ne_bytes());
        want.extend(1u16.to_ne_bytes());
        want.extend([1, 0, 0, 0]);
        assert_eq!(buf.get(..len), Some(&want[..]));
        assert!(buf.iter().skip(len).all(|&b| b == 0));
    }

    /// A message of the kernel with its attributes.
    fn message(msg_type: u16, res_id: u16, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = vec![2, 0];
        body.extend(res_id.to_be_bytes());
        for (attr_type, data) in attrs {
            body.extend((4 + data.len() as u16).to_ne_bytes());
            body.extend(attr_type.to_ne_bytes());
            body.extend(*data);
            body.resize((body.len() + 3) & !3, 0);
        }
        let mut msg = Vec::new();
        msg.extend((16 + body.len() as u32).to_ne_bytes());
        msg.extend(msg_type.to_ne_bytes());
        msg.extend([0; 10]);
        msg.extend(body);
        msg
    }

    #[test]
    fn messages_give_packets_as_in_libpcap() {
        let log = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET;
        let queue = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
        let payload: &[u8] = &[0x45, 0, 0, 20, 1];
        let hdr = 0x0102_0304u32.to_be_bytes();

        // NFLOG gives the payload, or the message without its netlink
        // header for DLT_NFLOG.
        let msg = message(log, 5, &[(1, &[0; 4]), (NFULA_PAYLOAD | 0x8000, payload)]);
        let cc = msg.len() as u32;
        let parsed = parse_message(&msg, 0, msg.len(), cc, DLT_IPV4)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.payload, Some((32, 5)));
        assert_eq!(parsed.verdict, None);
        assert_eq!(parsed.next, msg.len());
        let parsed = parse_message(&msg, 0, msg.len(), cc, DLT_NFLOG)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.payload, Some((16, cc - 16)));

        // NFQUEUE gives the payload and a verdict for its queue.
        let msg = message(
            queue,
            7,
            &[(NFQA_PACKET_HDR, &hdr), (NFQA_PAYLOAD, payload)],
        );
        let cc = msg.len() as u32;
        let parsed = parse_message(&msg, 0, msg.len(), cc, DLT_IPV4)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.payload, Some((32, 5)));
        assert_eq!(parsed.verdict, Some((7, 0x0102_0304)));

        // Without a payload there is no packet, and a queue still gets its
        // verdict.
        let msg = message(queue, 7, &[(NFQA_PACKET_HDR, &hdr)]);
        let parsed = parse_message(&msg, 0, msg.len(), msg.len() as u32, DLT_IPV4);
        assert_eq!(parsed.unwrap().unwrap().payload, None);

        // Other messages are skipped.
        let msg = message(0x0102, 0, &[(NFULA_PAYLOAD, payload)]);
        let parsed = parse_message(&msg, 0, msg.len(), msg.len() as u32, DLT_IPV4);
        assert_eq!(
            parsed.unwrap().unwrap(),
            Message {
                payload: None,
                verdict: None,
                next: msg.len()
            }
        );

        // An attribute longer than the message ends the attributes.
        let mut msg = message(log, 0, &[(NFULA_PAYLOAD, payload)]);
        msg.splice(20..22, 40u16.to_ne_bytes());
        let parsed = parse_message(&msg, 0, msg.len(), msg.len() as u32, DLT_IPV4);
        assert_eq!(parsed.unwrap().unwrap().payload, None);
    }

    #[test]
    fn broken_messages_give_the_errors_of_libpcap() {
        let log = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET;
        let msg = message(log, 0, &[]);
        // Less than a header is left.
        assert_eq!(parse_message(&msg, 8, msg.len(), 20, DLT_IPV4), Ok(None));
        assert_eq!(
            parse_message(&msg, 0, msg.len(), 19, DLT_IPV4),
            Err("Message truncated: (got: 19) (nlmsg_len: 20)".into())
        );
        let mut short = msg.clone();
        short.splice(0..4, 12u32.to_ne_bytes());
        assert_eq!(
            parse_message(&short, 0, short.len(), 20, DLT_IPV4),
            Err("Message truncated: (got: 20) (nlmsg_len: 12)".into())
        );
        short.splice(0..4, 18u32.to_ne_bytes());
        assert_eq!(
            parse_message(&short, 0, short.len(), 20, DLT_IPV4),
            Err("Malformed message: (nlmsg_len: 18)".into())
        );
        // DLT_NFLOG takes a message of 18 bytes.
        let parsed = parse_message(&short, 0, short.len(), 20, DLT_NFLOG)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.payload, Some((16, 2)));
        // A length past the data moves to the end of the data.
        assert_eq!(parsed.next, 20);
    }

    #[test]
    fn answers_of_the_kernel_give_the_status_of_libpcap() {
        let answer = |msg_type: u16, flags: u16, len: u32, error: i32| {
            let mut buf = Vec::new();
            buf.extend(len.to_ne_bytes());
            buf.extend(msg_type.to_ne_bytes());
            buf.extend(flags.to_ne_bytes());
            buf.extend([0; 8]);
            buf.extend(error.to_ne_bytes());
            buf.resize(36, 0);
            buf
        };
        let ok = answer(NLMSG_ERROR, 0, 36, 0);
        assert_eq!(ack_status(&ok, 36), Some(Ok(())));
        let denied = answer(NLMSG_ERROR, 0, 36, -EPERM);
        assert_eq!(ack_status(&denied, 36), Some(Err(EPERM)));
        let short = answer(NLMSG_ERROR, 0, 16, 0);
        assert_eq!(ack_status(&short, 36), Some(Err(EBADMSG)));
        let done = answer(NLMSG_DONE, NLM_F_MULTI, 20, -EINVAL);
        assert_eq!(ack_status(&done, 20), Some(Err(EINVAL)));
        assert_eq!(ack_status(&answer(NLMSG_DONE, 0, 20, 0), 20), None);
        assert_eq!(ack_status(&ok, 30), None);
        assert_eq!(
            send_msg_error(EPERM, "NFULNL_CFG_CMD_PF_UNBIND"),
            (
                PCAP_ERROR_PERM_DENIED,
                "NFULNL_CFG_CMD_PF_UNBIND failed - CAP_NET_ADMIN may be required".into()
            )
        );
        assert_eq!(
            send_msg_error(EINVAL, "NFULNL_COPY_PACKET"),
            (PCAP_ERROR, "NFULNL_COPY_PACKET: Invalid argument".into())
        );
    }
}
