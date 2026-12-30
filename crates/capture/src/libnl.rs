//! A socket of generic netlink that behaves like the calls of libnl 3.7.0
//! that pcap-linux.c of libpcap 1.11.1 makes for monitor mode. The original
//! is built with libnl, so the requests, the order of the answers, the
//! numbers of the errors and their texts are those of libnl.
//!
//! libnl gives a request the next sequence number and asks the kernel for
//! an acknowledgement. Reading takes one datagram, and more only while a
//! dump goes on. An answer with a sequence number other than the expected
//! one is an error, and the expected number moves on with each
//! acknowledgement, error and end of a dump. So an acknowledgement that
//! nothing read stays in the socket and answers the next request.

use std::ffi::{c_int, c_void};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pcap_linux::{AF_NETLINK, EINTR, NETLINK_GENERIC, SOCK_RAW, SOL_SOCKET};
use crate::pcap_linux::{errno, set_option, socket_of};
use crate::pcap_netfilter_linux::{SOCKADDR_NL_LEN, SockaddrNl, recvfrom, sendto};

// include/netlink/errno.h of libnl.
pub(crate) const NLE_FAILURE: i32 = 1;
const NLE_INTR: i32 = 2;
const NLE_BAD_SOCK: i32 = 3;
pub(crate) const NLE_AGAIN: i32 = 4;
const NLE_NOMEM: i32 = 5;
const NLE_EXIST: i32 = 6;
const NLE_INVAL: i32 = 7;
const NLE_RANGE: i32 = 8;
pub(crate) const NLE_OPNOTSUPP: i32 = 10;
const NLE_AF_NOSUPPORT: i32 = 11;
const NLE_OBJ_NOTFOUND: i32 = 12;
const NLE_MISSING_ATTR: i32 = 14;
const NLE_SEQ_MISMATCH: i32 = 16;
const NLE_MSG_OVERFLOW: i32 = 17;
const NLE_MSG_TRUNC: i32 = 18;
const NLE_NOADDR: i32 = 19;
const NLE_MSG_TOOSHORT: i32 = 21;
const NLE_MSGTYPE_NOSUPPORT: i32 = 22;
const NLE_BUSY: i32 = 25;
const NLE_PROTO_MISMATCH: i32 = 26;
const NLE_NOACCESS: i32 = 27;
const NLE_PERM: i32 = 28;
const NLE_NODEV: i32 = 31;
const NLE_DUMP_INTR: i32 = 33;
const NLE_MAX: i32 = 34;

// include/netlink/handlers.h of libnl, what a callback asks for.
pub(crate) const NL_OK: i32 = 0;
pub(crate) const NL_SKIP: i32 = 1;
const NL_STOP: i32 = 2;

// lib/genl/ctrl.c of libnl.
const CTRL_VERSION: u8 = 0x0001;

// asm-generic/errno.h.
const ESRCH: i32 = 3;
const EBADF: i32 = 9;
const ENOMEM: i32 = 12;
const EACCES: i32 = 13;
const EFAULT: i32 = 14;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const EAGAIN: i32 = 11;
const EPERM: i32 = 1;
const ENOTSOCK: i32 = 88;
const ENOPROTOOPT: i32 = 92;
const EPROTONOSUPPORT: i32 = 93;
const EOPNOTSUPP: i32 = 95;
const EAFNOSUPPORT: i32 = 97;
const EADDRINUSE: i32 = 98;
const EADDRNOTAVAIL: i32 = 99;
const ENOBUFS: i32 = 105;

// asm-generic/socket.h and linux/socket.h.
const SO_SNDBUF: c_int = 7;
const SO_RCVBUF: c_int = 8;
const MSG_PEEK: c_int = 2;
const MSG_TRUNC: c_int = 0x20;

// linux/netlink.h.
const NLMSG_NOOP: u16 = 0x1;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const NLMSG_OVERRUN: u16 = 0x4;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_MULTI: u16 = 0x02;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLA_TYPE_MASK: u16 = 0x3fff;
/// struct nlmsghdr.
const NLMSG_HDRLEN: usize = 16;
/// struct nlmsgerr without the request.
const NLMSGERR_LEN: usize = 20;
/// struct nlattr.
const NLA_HDRLEN: usize = 4;

// linux/genetlink.h.
const GENL_ID_CTRL: u16 = 0x10;
const GENL_HDRLEN: usize = 4;
const GENL_NAMSIZ: usize = 16;
const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;
const CTRL_ATTR_HDRSIZE: u16 = 4;
const CTRL_ATTR_MAXATTR: u16 = 5;

/// lib/error.c of libnl, errmsg, by the number of the error.
const ERRMSG: [&str; 35] = [
    "Success",
    "Unspecific failure",
    "Interrupted system call",
    "Bad socket",
    "Try again",
    "Out of memory",
    "Object exists",
    "Invalid input data or parameter",
    "Input data out of range",
    "Message size not sufficient",
    "Operation not supported",
    "Address family not supported",
    "Object not found",
    "Attribute not available",
    "Missing attribute",
    "Address family mismatch",
    "Message sequence number mismatch",
    "Kernel reported message overflow",
    "Kernel reported truncated message",
    "Invalid address for specified address family",
    "Source based routing not supported",
    "Netlink message is too short",
    "Netlink message type is not supported",
    "Object type does not match cache",
    "Unknown or invalid cache type",
    "Object busy",
    "Protocol mismatch",
    "No Access",
    "Operation not permitted",
    "Unable to open packet location file",
    "Unable to parse object",
    "No such device",
    "Immutable attribute",
    "Dump inconsistency detected, interrupted",
    "Attribute max length exceeded",
];

/// lib/error.c, nl_geterror, the text of an error of libnl.
pub(crate) fn geterror(error: i32) -> &'static str {
    let error = error.saturating_abs();
    let error = if error > NLE_MAX { NLE_FAILURE } else { error };
    usize::try_from(error)
        .ok()
        .and_then(|at| ERRMSG.get(at))
        .copied()
        .unwrap_or_default()
}

/// lib/error.c, nl_syserr2nlerr, the error of libnl for an errno.
fn syserr2nlerr(error: i32) -> i32 {
    match error.saturating_abs() {
        EBADF | ENOTSOCK => NLE_BAD_SOCK,
        EADDRINUSE | EEXIST => NLE_EXIST,
        EADDRNOTAVAIL => NLE_NOADDR,
        ESRCH | ENOENT => NLE_OBJ_NOTFOUND,
        EINTR => NLE_INTR,
        EAGAIN => NLE_AGAIN,
        ENOPROTOOPT | EFAULT | EINVAL => NLE_INVAL,
        EACCES => NLE_NOACCESS,
        ENOBUFS | ENOMEM => NLE_NOMEM,
        EAFNOSUPPORT => NLE_AF_NOSUPPORT,
        EPROTONOSUPPORT => NLE_PROTO_MISMATCH,
        EOPNOTSUPP => NLE_OPNOTSUPP,
        EPERM => NLE_PERM,
        EBUSY => NLE_BUSY,
        ERANGE => NLE_RANGE,
        ENODEV => NLE_NODEV,
        _ => NLE_FAILURE,
    }
}

fn align4(len: usize) -> usize {
    len.saturating_add(3) & !3
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u16::from_ne_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_ne_bytes)
}

/// The length of a message as its header gives it.
fn nlmsg_len(msg: &[u8]) -> usize {
    usize::try_from(u32_at(msg, 0)).unwrap_or(usize::MAX)
}

/// A request of generic netlink, genlmsg_put with the attributes of
/// nla_put. The sequence number and the port go in when it is sent.
pub(crate) fn genlmsg(
    family: u16,
    flags: u16,
    cmd: u8,
    version: u8,
    attrs: &[(u16, &[u8])],
) -> Vec<u8> {
    let mut msg = vec![0; NLMSG_HDRLEN];
    msg.extend([cmd, version, 0, 0]);
    for (kind, data) in attrs {
        let len = u16::try_from(NLA_HDRLEN + data.len()).unwrap_or(u16::MAX);
        msg.extend(len.to_ne_bytes());
        msg.extend(kind.to_ne_bytes());
        msg.extend(*data);
        msg.resize(align4(msg.len()), 0);
    }
    let len = u32::try_from(msg.len()).unwrap_or(u32::MAX);
    msg.splice(0..8, [len.to_ne_bytes(), [0; 4]].concat());
    if let Some(slot) = msg.get_mut(4..8) {
        slot.copy_from_slice(&[family.to_ne_bytes(), flags.to_ne_bytes()].concat());
    }
    msg
}

/// The attributes of a message from an offset, nla_parse: the last one of
/// each type up to `maxtype`, with the flag bits taken off the type.
fn nla_parse(msg: &[u8], offset: usize, maxtype: u16) -> Vec<(u16, &[u8])> {
    let end = nlmsg_len(msg).min(msg.len());
    let mut rest = msg.get(offset..end).unwrap_or_default();
    let mut found: Vec<(u16, &[u8])> = Vec::new();
    loop {
        let len = usize::from(u16_at(rest, 0));
        if rest.len() < NLA_HDRLEN || len < NLA_HDRLEN || len > rest.len() {
            break;
        }
        let kind = u16_at(rest, 2) & NLA_TYPE_MASK;
        if kind <= maxtype {
            let data = rest.get(NLA_HDRLEN..len).unwrap_or_default();
            found.retain(|(other, _)| *other != kind);
            found.push((kind, data));
        }
        rest = rest.get(align4(len)..).unwrap_or_default();
    }
    found
}

/// The data of the attribute of a type in a message of generic netlink.
pub(crate) fn genl_attr(msg: &[u8], kind: u16) -> Option<&[u8]> {
    nla_parse(msg, NLMSG_HDRLEN + GENL_HDRLEN, u16::MAX)
        .into_iter()
        .find(|(other, _)| *other == kind)
        .map(|(_, data)| data)
}

/// The value of an attribute of 32 bits, nla_get_u32, which reads the
/// first 4 bytes of the data.
pub(crate) fn nla_get_u32(data: &[u8]) -> u32 {
    let mut value = [0; 4];
    value
        .iter_mut()
        .zip(data)
        .for_each(|(to, from)| *to = *from);
    u32::from_ne_bytes(value)
}

/// lib/genl/ctrl.c, ctrl_msg_parser with the policy of the attributes
/// that it reads, a family of the dump of the controller.
fn ctrl_family(msg: &[u8]) -> Result<(Vec<u8>, u16), i32> {
    // nl_cache_parse and cmd_msg_parser.
    if nlmsg_len(msg) < NLMSG_HDRLEN + GENL_HDRLEN {
        return Err(-NLE_MSG_TOOSHORT);
    }
    if u16_at(msg, 4) != GENL_ID_CTRL || msg.get(NLMSG_HDRLEN) != Some(&CTRL_CMD_NEWFAMILY) {
        return Err(-NLE_MSGTYPE_NOSUPPORT);
    }
    let attrs = nla_parse(msg, NLMSG_HDRLEN + GENL_HDRLEN, u16::MAX);
    // validate_nla, in the order of the attributes.
    for (kind, data) in &attrs {
        let valid = match *kind {
            CTRL_ATTR_FAMILY_ID => data.len() >= 2,
            CTRL_ATTR_FAMILY_NAME if data.last() != Some(&0) && !data.is_empty() => {
                if data.len() > GENL_NAMSIZ {
                    return Err(-NLE_RANGE);
                }
                return Err(-NLE_INVAL);
            }
            CTRL_ATTR_FAMILY_NAME => !data.is_empty() && data.len() <= GENL_NAMSIZ,
            CTRL_ATTR_VERSION | CTRL_ATTR_HDRSIZE | CTRL_ATTR_MAXATTR => data.len() >= 4,
            _ => true,
        };
        if !valid {
            return Err(-NLE_RANGE);
        }
    }
    let attr = |kind: u16| attrs.iter().find(|(other, _)| *other == kind).map(|a| a.1);
    let (Some(name), Some(id)) = (attr(CTRL_ATTR_FAMILY_NAME), attr(CTRL_ATTR_FAMILY_ID)) else {
        return Err(-NLE_MISSING_ATTR);
    };
    let name = name.split(|&b| b == 0).next().unwrap_or_default();
    Ok((name.to_vec(), u16_at(id, 0)))
}

/// A socket of generic netlink, struct nl_sock with its sequence numbers.
pub(crate) struct Sock {
    fd: OwnedFd,
    seq_next: u32,
    seq_expect: u32,
    /// The length of the address of the sender, that of netlink.
    addr_len: u32,
}

impl Sock {
    /// nl_socket_alloc and genl_connect. The error is that of libnl. The
    /// kernel gives the socket its port at the first request, where libnl
    /// binds a port of its own, which the kernel does not look at.
    pub(crate) fn connect() -> Result<Sock, i32> {
        let fd = socket_of(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC).map_err(|e| -syserr2nlerr(e))?;
        // nl_socket_set_buffer_size with its defaults.
        for name in [SO_SNDBUF, SO_RCVBUF] {
            set_option(fd.as_raw_fd(), SOL_SOCKET, name, &32768_i32)
                .map_err(|e| -syserr2nlerr(e))?;
        }
        // The sequence numbers start at the time in seconds.
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let seq = now.map_or(0, |d| d.as_secs() as u32);
        Ok(Sock {
            fd,
            seq_next: seq,
            seq_expect: seq,
            addr_len: SOCKADDR_NL_LEN,
        })
    }

    /// nl_send_auto, the number of bytes sent or an error of libnl.
    pub(crate) fn send_auto(&mut self, mut msg: Vec<u8>) -> i32 {
        // nl_complete_msg.
        let flags = u16_at(&msg, 6) | NLM_F_REQUEST | NLM_F_ACK;
        let seq = self.seq_next;
        self.seq_next = self.seq_next.wrapping_add(1);
        if let Some(slot) = msg.get_mut(6..12) {
            slot.copy_from_slice(&[&flags.to_ne_bytes()[..], &seq.to_ne_bytes()].concat());
        }
        let peer = SockaddrNl {
            family: AF_NETLINK as u16,
            ..SockaddrNl::default()
        };
        // SAFETY: the buffer has the length that is passed, and the address
        // is a struct sockaddr_nl.
        let sent = unsafe {
            sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                &peer,
                SOCKADDR_NL_LEN,
            )
        };
        if sent < 0 {
            return -syserr2nlerr(errno());
        }
        i32::try_from(sent).unwrap_or(i32::MAX)
    }

    /// One recvfrom with the address of the sender, again after a signal.
    fn recvfrom(&self, buf: &mut [u8], flags: c_int) -> Result<usize, i32> {
        loop {
            let mut addr = SockaddrNl::default();
            let mut addrlen = SOCKADDR_NL_LEN;
            // SAFETY: the buffer and the address have the sizes that are
            // passed.
            let n = unsafe {
                recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len(),
                    flags,
                    &mut addr,
                    &mut addrlen,
                )
            };
            match usize::try_from(n) {
                Ok(n) if n > 0 && addrlen != self.addr_len => return Err(-NLE_NOADDR),
                Ok(n) => return Ok(n),
                Err(_) if errno() == EINTR => {}
                Err(_) => return Err(-syserr2nlerr(errno())),
            }
        }
    }

    /// nl_recv, one datagram, empty at the end of the socket. libnl first
    /// peeks at the size of the datagram.
    fn recv(&self) -> Result<Vec<u8>, i32> {
        let mut buf = vec![0; 16384];
        let n = self.recvfrom(&mut buf, MSG_PEEK | MSG_TRUNC)?;
        if n == 0 {
            return Ok(Vec::new());
        }
        buf.resize(n.max(buf.len()), 0);
        let n = self.recvfrom(&mut buf, 0)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// recvmsgs of lib/nl.c with the default callbacks, `valid` for the
    /// messages of the protocol, and with `ack_stops` an acknowledgement
    /// that ends the reading, as nl_wait_for_ack sets. The number of
    /// messages read or an error of libnl.
    fn recvmsgs(&mut self, valid: &mut dyn FnMut(&[u8]) -> i32, ack_stops: bool) -> i32 {
        let mut nrecv = 0;
        let mut interrupted = false;
        // Stays set over the datagrams until NLMSG_DONE.
        let mut multipart = false;
        let err = 'out: loop {
            let buf = match self.recv() {
                Ok(buf) if buf.is_empty() => return 0,
                Ok(buf) => buf,
                Err(e) => return e,
            };
            let mut rest = &buf[..];
            // nlmsg_ok.
            while rest.len() >= NLMSG_HDRLEN
                && (NLMSG_HDRLEN..=rest.len()).contains(&nlmsg_len(rest))
            {
                let len = nlmsg_len(rest);
                let msg = rest.get(..len).unwrap_or_default();
                let (kind, flags, seq) = (u16_at(msg, 4), u16_at(msg, 6), u32_at(msg, 8));
                nrecv += 1;
                if seq != self.seq_expect {
                    break 'out -NLE_SEQ_MISMATCH;
                }
                if matches!(kind, NLMSG_DONE | NLMSG_ERROR | NLMSG_NOOP | NLMSG_OVERRUN) {
                    self.seq_expect = self.seq_expect.wrapping_add(1);
                }
                if flags & NLM_F_MULTI != 0 {
                    multipart = true;
                }
                if flags & NLM_F_DUMP_INTR != 0 {
                    interrupted = true;
                }
                let action = match kind {
                    NLMSG_DONE => {
                        multipart = false;
                        NL_OK
                    }
                    NLMSG_NOOP => NL_SKIP,
                    NLMSG_OVERRUN => break 'out -NLE_MSG_OVERFLOW,
                    NLMSG_ERROR if len < NLMSG_HDRLEN + NLMSGERR_LEN => break 'out -NLE_MSG_TRUNC,
                    NLMSG_ERROR => match u32_at(msg, NLMSG_HDRLEN) as i32 {
                        0 if ack_stops => NL_STOP,
                        0 => NL_OK,
                        error => break 'out -syserr2nlerr(error),
                    },
                    _ => valid(msg),
                };
                match action {
                    NL_OK | NL_SKIP => {}
                    NL_STOP => break 'out 0,
                    error => break 'out error,
                }
                rest = rest.get(align4(len)..).unwrap_or_default();
            }
            if !multipart {
                break 0;
            }
        };
        match (interrupted, err) {
            (true, _) => -NLE_DUMP_INTR,
            (false, 0) => nrecv,
            (false, err) => err,
        }
    }

    /// nl_recvmsgs with a callback for the messages of the protocol.
    pub(crate) fn recvmsgs_with(&mut self, valid: &mut dyn FnMut(&[u8]) -> i32) -> i32 {
        self.recvmsgs(valid, false).min(0)
    }

    /// nl_wait_for_ack.
    pub(crate) fn wait_for_ack(&mut self) -> i32 {
        self.recvmsgs(&mut |_| NL_OK, true).min(0)
    }

    /// nl_send_sync, a request and its acknowledgement.
    pub(crate) fn send_sync(&mut self, msg: Vec<u8>) -> i32 {
        let err = self.send_auto(msg);
        if err < 0 {
            return err;
        }
        self.wait_for_ack()
    }

    /// genl_ctrl_alloc_cache and genl_ctrl_search_by_name, the number of a
    /// family of generic netlink. `Ok(None)` when the kernel has no family
    /// of that name.
    pub(crate) fn family_id(&mut self, name: &[u8]) -> Result<Option<u16>, i32> {
        loop {
            let msg = genlmsg(
                GENL_ID_CTRL,
                NLM_F_DUMP,
                CTRL_CMD_GETFAMILY,
                CTRL_VERSION,
                &[],
            );
            let err = self.send_auto(msg);
            if err < 0 {
                return Err(err);
            }
            let mut families: Vec<(Vec<u8>, u16)> = Vec::new();
            let err = self.recvmsgs_with(&mut |msg| match ctrl_family(msg) {
                Ok(family) => {
                    // nl_cache_add keeps the first family of a name.
                    if !families.iter().any(|f| f.0 == family.0) {
                        families.push(family);
                    }
                    NL_OK
                }
                Err(e) => e,
            });
            // nl_cache_refill dumps again after a change in the middle.
            match err {
                e if e == -NLE_DUMP_INTR => continue,
                e if e < 0 => return Err(e),
                _ => return Ok(families.iter().find(|f| f.0 == name).map(|f| f.1)),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn read(path: &str) -> String {
        let path = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&path).expect(&path)
    }

    /// The texts and the mapping of the errors are those of lib/error.c.
    #[test]
    fn the_errors_are_those_of_libnl() {
        let source = read("upstream-libnl/lib/error.c");
        let header = read("upstream-libnl/include/netlink/errno.h");
        // NLE_MAX is the name of the last error.
        fn number(header: &str, name: &str) -> i32 {
            let line = header
                .lines()
                .find(|l| l.split_whitespace().nth(1) == Some(name));
            let value = line.expect(name).split_whitespace().nth(2).unwrap();
            value.parse().unwrap_or_else(|_| number(header, value))
        }
        let number = |name: &str| number(&header, name);
        let table = &source[source.find("errmsg[NLE_MAX+1]").unwrap()..];
        let table = &table[..table.find("};").unwrap()];
        let mut count = 0;
        for line in table.lines().filter(|l| l.starts_with('[')) {
            let name = &line[1..line.find(']').unwrap()];
            let text = line.split('"').nth(1).unwrap();
            assert_eq!(geterror(number(name)), text, "{name}");
            assert_eq!(geterror(-number(name)), text, "{name}");
            count += 1;
        }
        assert_eq!(count, ERRMSG.len());
        assert_eq!(number("NLE_MAX"), NLE_MAX);
        assert_eq!(geterror(NLE_MAX + 1), "Unspecific failure");
        assert_eq!(geterror(i32::MIN), "Unspecific failure");

        let start = source.find("int nl_syserr2nlerr(int error)").unwrap();
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        let errno_h = std::fs::read_to_string("/usr/include/asm-generic/errno-base.h").unwrap()
            + &std::fs::read_to_string("/usr/include/asm-generic/errno.h").unwrap();
        let errno_of = |name: &str| -> i32 {
            let line = errno_h
                .lines()
                .find(|l| l.split_whitespace().nth(1) == Some(name));
            line.expect(name)
                .split_whitespace()
                .nth(2)
                .unwrap()
                .parse()
                .unwrap()
        };
        let mut cases = Vec::new();
        let mut count = 0;
        for line in body.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["case", name, rest @ ..] => {
                    cases.push(errno_of(name.trim_end_matches(':')));
                    if let ["return", result] = rest {
                        let result = number(result.trim_end_matches(';'));
                        for errno in cases.drain(..) {
                            assert_eq!(syserr2nlerr(errno), result, "{errno}");
                            assert_eq!(syserr2nlerr(-errno), result, "{errno}");
                            count += 1;
                        }
                    }
                }
                ["default:", "return", "NLE_FAILURE;"] => {
                    assert_eq!(syserr2nlerr(1000), NLE_FAILURE)
                }
                _ => {}
            }
        }
        assert_eq!(count, 22);
    }

    /// The answers of a callback, an enum of netlink/handlers.h.
    #[test]
    fn the_answers_of_a_callback_are_those_of_libnl() {
        let header = read("upstream-libnl/include/netlink/handlers.h");
        let start = header.find("enum nl_cb_action {").unwrap();
        let body = &header[start..start + header[start..].find("};").unwrap()];
        let names: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_suffix(','))
            .collect();
        assert_eq!(names, ["NL_OK", "NL_SKIP", "NL_STOP"]);
        assert_eq!([NL_OK, NL_SKIP, NL_STOP], [0, 1, 2]);
    }

    /// A datagram of messages for a socket pair, each with its type, flags,
    /// sequence number and data.
    fn datagram(msgs: &[(u16, u16, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, flags, seq, data) in msgs {
            let len = u32::try_from(NLMSG_HDRLEN + data.len()).unwrap();
            out.extend(len.to_ne_bytes());
            out.extend(kind.to_ne_bytes());
            out.extend(flags.to_ne_bytes());
            out.extend(seq.to_ne_bytes());
            out.extend(0_u32.to_ne_bytes());
            out.extend(*data);
            out.resize(align4(out.len()), 0);
        }
        out
    }

    /// The error of an acknowledgement and the header of its request.
    fn nlmsgerr(error: i32) -> Vec<u8> {
        let mut data = error.to_ne_bytes().to_vec();
        data.resize(NLMSGERR_LEN, 0);
        data
    }

    /// A socket whose reading gets the datagrams that the test sends to
    /// the other end, as if from the kernel.
    fn pair(seq: u32) -> (Sock, OwnedFd) {
        use std::os::unix::net::UnixDatagram;
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        // The sender of a socket pair has no address.
        let sock = Sock {
            fd: OwnedFd::from(ours),
            seq_next: seq,
            seq_expect: seq,
            addr_len: 0,
        };
        (sock, OwnedFd::from(theirs))
    }

    fn send(fd: &OwnedFd, datagram: &[u8]) {
        use std::io::Write;
        let mut file = std::fs::File::from(fd.try_clone().unwrap());
        file.write_all(datagram).unwrap();
    }

    #[test]
    fn an_acknowledgement_that_nothing_read_answers_the_next_request() {
        let (mut sock, kernel) = pair(100);
        // nl_send_sync of NEW_INTERFACE: the answer, then the ACK.
        sock.seq_next = 101;
        send(&kernel, &datagram(&[(0x20, 0, 100, &[7, 0, 0, 0])]));
        send(&kernel, &datagram(&[(NLMSG_ERROR, 0, 100, &nlmsgerr(0))]));
        assert_eq!(sock.recvmsgs(&mut |_| NL_OK, true).min(0), 0);
        assert_eq!(sock.seq_expect, 100);
        // The next request reads the ACK of the first one.
        assert_eq!(sock.wait_for_ack(), 0);
        assert_eq!(sock.seq_expect, 101);
        // An error of the kernel.
        send(
            &kernel,
            &datagram(&[(NLMSG_ERROR, 0, 101, &nlmsgerr(-EEXIST))]),
        );
        assert_eq!(sock.wait_for_ack(), -NLE_EXIST);
        assert_eq!(geterror(NLE_EXIST), "Object exists");
        assert_eq!(sock.seq_expect, 102);
        // Another sequence number.
        send(&kernel, &datagram(&[(NLMSG_ERROR, 0, 7, &nlmsgerr(0))]));
        assert_eq!(sock.wait_for_ack(), -NLE_SEQ_MISMATCH);
        // A short error.
        send(&kernel, &datagram(&[(NLMSG_ERROR, 0, 102, &[0; 4])]));
        assert_eq!(sock.wait_for_ack(), -NLE_MSG_TRUNC);
        send(&kernel, &datagram(&[(NLMSG_OVERRUN, 0, 103, &[])]));
        assert_eq!(sock.wait_for_ack(), -NLE_MSG_OVERFLOW);
    }

    #[test]
    fn a_dump_reads_until_its_end() {
        let (mut sock, kernel) = pair(5);
        let family = |name: &[u8], id: u16| {
            let mut data = vec![CTRL_CMD_NEWFAMILY, 2, 0, 0];
            let mut name = name.to_vec();
            name.push(0);
            for (kind, value) in [
                (CTRL_ATTR_FAMILY_ID, &id.to_ne_bytes()[..]),
                (CTRL_ATTR_FAMILY_NAME, &name),
            ] {
                data.extend(
                    u16::try_from(NLA_HDRLEN + value.len())
                        .unwrap()
                        .to_ne_bytes(),
                );
                data.extend(kind.to_ne_bytes());
                data.extend(value);
                data.resize(align4(data.len()), 0);
            }
            data
        };
        let (nlctrl, nl80211) = (family(b"nlctrl", 0x10), family(b"nl80211", 0x22));
        send(
            &kernel,
            &datagram(&[(GENL_ID_CTRL, NLM_F_MULTI, 5, &nlctrl)]),
        );
        send(
            &kernel,
            &datagram(&[
                (GENL_ID_CTRL, NLM_F_MULTI, 5, &nl80211),
                (NLMSG_DONE, NLM_F_MULTI, 5, &[0; 4]),
            ]),
        );
        let mut names = Vec::new();
        let err = sock.recvmsgs(
            &mut |msg| {
                names.push(ctrl_family(msg).unwrap());
                NL_OK
            },
            false,
        );
        assert_eq!(err, 3);
        assert_eq!(
            names,
            [(b"nlctrl".to_vec(), 0x10), (b"nl80211".to_vec(), 0x22)]
        );
        assert_eq!(sock.seq_expect, 6);
        // A family without its number.
        let mut short = vec![CTRL_CMD_NEWFAMILY, 2, 0, 0];
        short.extend([12, 0, 2, 0]);
        short.extend(b"nl80211\0");
        let msg = datagram(&[(GENL_ID_CTRL, 0, 0, &short)]);
        assert_eq!(ctrl_family(&msg), Err(-NLE_MISSING_ATTR));
        assert_eq!(geterror(NLE_MISSING_ATTR), "Missing attribute");
        let msg = datagram(&[(GENL_ID_CTRL, 0, 0, &[CTRL_CMD_GETFAMILY, 2, 0, 0])]);
        assert_eq!(ctrl_family(&msg), Err(-NLE_MSGTYPE_NOSUPPORT));
    }

    #[test]
    fn a_request_has_the_layout_of_genlmsg_put() {
        let msg = genlmsg(0x22, 0, 7, 0, &[(3, &5_u32.to_ne_bytes()), (4, b"mon0\0")]);
        let mut expected = vec![];
        expected.extend(40_u32.to_ne_bytes());
        expected.extend(0x22_u16.to_ne_bytes());
        expected.extend([0; 10]);
        expected.extend([7, 0, 0, 0, 8, 0, 3, 0, 5, 0, 0, 0, 9, 0, 4, 0]);
        expected.extend(b"mon0\0\0\0\0");
        assert_eq!(msg, expected);
        assert_eq!(genl_attr(&msg, 4), Some(&b"mon0\0"[..]));
        assert_eq!(nla_get_u32(genl_attr(&msg, 3).unwrap()), 5);
        assert_eq!(genl_attr(&msg, 5), None);
    }
}
