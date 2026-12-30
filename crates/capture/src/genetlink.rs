//! Requests to the kernel through generic netlink, which nl80211 takes for
//! monitor mode. The messages are those that the documentation of the kernel
//! describes in Documentation/userspace-api/netlink/intro.rst, and the
//! numbers are those of linux/netlink.h and linux/genetlink.h.
//!
//! Each request asks for an acknowledgement. The kernel sends it after the
//! answers, so a request reads up to its own acknowledgement and leaves
//! nothing in the socket for the next one. The errors are those of errno.

use std::ffi::c_int;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::pcap_linux::{AF_NETLINK, EINTR, ENOENT, NETLINK_GENERIC, SOCK_RAW, errno, socket_of};
use crate::pcap_netfilter_linux::{SOCKADDR_NL_LEN, SockaddrNl, recvfrom, sendto};

// asm-generic/errno.h.
const EBADMSG: i32 = 74;
const EMSGSIZE: i32 = 90;

// linux/socket.h.
const MSG_TRUNC: c_int = 0x20;

// linux/netlink.h.
const NLMSG_ERROR: u16 = 0x2;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLA_TYPE_MASK: u16 = 0x3fff;
/// struct nlmsghdr.
const NLMSG_HDRLEN: usize = 16;
/// struct nlattr.
const NLA_HDRLEN: usize = 4;

// linux/genetlink.h.
const GENL_ID_CTRL: u16 = 0x10;
const GENL_HDRLEN: usize = 4;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

/// An attribute, its type and its data.
pub(crate) type Attr<'a> = (u16, &'a [u8]);

/// The errno of a request, and whether the request went out before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Send(i32),
    Answer(i32),
}

impl Failure {
    pub(crate) fn errno(self) -> i32 {
        match self {
            Failure::Send(e) | Failure::Answer(e) => e,
        }
    }
}

/// The first `len` bytes of a record and what follows its padding. None when
/// the length is shorter than the header or longer than the bytes.
fn split_record(bytes: &[u8], len: usize, header: usize) -> Option<(&[u8], &[u8])> {
    let record = bytes.get(..len).filter(|_| len >= header)?;
    let rest = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
    Some((record, rest))
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(*bytes.get(at..)?.first_chunk()?))
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// The attributes of a message, up to the first one that does not fit.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = Attr<'_>> {
    std::iter::from_fn(move || {
        let len = usize::from(u16_at(bytes, 0)?);
        let kind = u16_at(bytes, 2)? & NLA_TYPE_MASK;
        let (attr, rest) = split_record(bytes, len, NLA_HDRLEN)?;
        bytes = rest;
        Some((kind, attr.get(NLA_HDRLEN..)?))
    })
}

/// A request with the headers of netlink and of generic netlink.
fn request(family: u16, cmd: u8, seq: u32, attrs: &[Attr]) -> Vec<u8> {
    // The version, which the kernel does not look at, and two spare bytes.
    let mut body = vec![cmd, 1, 0, 0];
    for (kind, data) in attrs {
        let len = u16::try_from(NLA_HDRLEN + data.len()).unwrap_or(u16::MAX);
        body.extend(len.to_ne_bytes());
        body.extend(kind.to_ne_bytes());
        body.extend(*data);
        body.resize(body.len().next_multiple_of(4), 0);
    }
    let len = u32::try_from(NLMSG_HDRLEN + body.len()).unwrap_or(u32::MAX);
    let mut msg = len.to_ne_bytes().to_vec();
    msg.extend(family.to_ne_bytes());
    msg.extend((NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg.extend(seq.to_ne_bytes());
    // The port of the sender, which the kernel knows.
    msg.extend([0; 4]);
    msg.extend(body);
    msg
}

/// Looks for the end of a request in a datagram and gives the attributes of
/// its answers to `answer`. None when more datagrams follow.
fn read_answers(
    mut bytes: &[u8],
    family: u16,
    seq: u32,
    answer: &mut dyn FnMut(Attr),
) -> Option<Result<(), i32>> {
    while let Some(len) = u32_at(bytes, 0) {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let Some((msg, rest)) = split_record(bytes, len, NLMSG_HDRLEN) else {
            return Some(Err(EBADMSG));
        };
        bytes = rest;
        // An answer to an earlier request that failed halfway.
        if u32_at(msg, 8) != Some(seq) {
            continue;
        }
        let kind = u16_at(msg, 4);
        if kind == Some(NLMSG_ERROR) {
            // struct nlmsgerr starts with the error, 0 or below.
            return Some(match u32_at(msg, NLMSG_HDRLEN) {
                Some(0) => Ok(()),
                Some(error) => Err(error.wrapping_neg().cast_signed()),
                None => Err(EBADMSG),
            });
        }
        if kind == Some(family) {
            let attrs = msg.get(NLMSG_HDRLEN + GENL_HDRLEN..).unwrap_or_default();
            attributes(attrs).for_each(&mut *answer);
        }
    }
    None
}

/// A socket of generic netlink.
pub(crate) struct Genetlink {
    fd: OwnedFd,
    seq: u32,
}

impl Genetlink {
    pub(crate) fn open() -> Result<Genetlink, i32> {
        let fd = socket_of(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC)?;
        Ok(Genetlink { fd, seq: 0 })
    }

    /// Sends a request and gives the attributes of its answers to `answer`.
    pub(crate) fn request(
        &mut self,
        family: u16,
        cmd: u8,
        attrs: &[Attr],
        answer: &mut dyn FnMut(Attr),
    ) -> Result<(), Failure> {
        self.seq = self.seq.wrapping_add(1);
        self.send(&request(family, cmd, self.seq, attrs))
            .map_err(Failure::Send)?;
        self.answers(family, answer).map_err(Failure::Answer)
    }

    /// The number of a family. The error is ENOENT when the kernel has none
    /// of that name.
    pub(crate) fn family(&mut self, name: &[u8]) -> Result<u16, i32> {
        let mut name = name.to_vec();
        name.push(0);
        let mut id = None;
        self.request(
            GENL_ID_CTRL,
            CTRL_CMD_GETFAMILY,
            &[(CTRL_ATTR_FAMILY_NAME, &name)],
            &mut |(kind, data)| {
                if kind == CTRL_ATTR_FAMILY_ID {
                    id = u16_at(data, 0);
                }
            },
        )
        .map_err(Failure::errno)?;
        id.ok_or(ENOENT)
    }

    fn send(&self, msg: &[u8]) -> Result<(), i32> {
        // Port 0 is the kernel.
        let kernel = SockaddrNl {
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
                &kernel,
                SOCKADDR_NL_LEN,
            )
        };
        if sent < 0 { Err(errno()) } else { Ok(()) }
    }

    /// Reads datagrams up to the end of the latest request.
    fn answers(&self, family: u16, answer: &mut dyn FnMut(Attr)) -> Result<(), i32> {
        // The size that the documentation of the kernel recommends.
        let mut buf = vec![0_u8; 32768];
        loop {
            let mut sender = SockaddrNl::default();
            let mut sender_len = SOCKADDR_NL_LEN;
            // SAFETY: the buffer and the address have the sizes that are
            // passed.
            let n = unsafe {
                recvfrom(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    MSG_TRUNC,
                    &mut sender,
                    &mut sender_len,
                )
            };
            let Ok(n) = usize::try_from(n) else {
                match errno() {
                    EINTR => continue,
                    e => return Err(e),
                }
            };
            // Other programs may send to the socket too.
            if sender.pid != 0 {
                continue;
            }
            // MSG_TRUNC gives the whole length of a longer datagram.
            let datagram = buf.get(..n).ok_or(EMSGSIZE)?;
            if let Some(end) = read_answers(datagram, family, self.seq, answer) {
                return end;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    const FAMILY: u16 = 0x22;
    const EBUSY: i32 = 16;

    /// A message of the kernel with its type, sequence number and data.
    fn message(kind: u16, seq: u32, data: &[u8]) -> Vec<u8> {
        let mut msg = (16 + data.len() as u32).to_ne_bytes().to_vec();
        msg.extend(kind.to_ne_bytes());
        msg.extend([0; 2]);
        msg.extend(seq.to_ne_bytes());
        msg.extend([0; 4]);
        msg.extend(data);
        msg.resize(msg.len().next_multiple_of(4), 0);
        msg
    }

    /// struct nlmsgerr, the error and the header of the request.
    fn ack(seq: u32, error: i32) -> Vec<u8> {
        let mut data = error.to_ne_bytes().to_vec();
        data.resize(20, 0);
        message(NLMSG_ERROR, seq, &data)
    }

    /// An answer of a family with one attribute of 5 bytes and one of 4.
    fn answer_of(family: u16, seq: u32) -> Vec<u8> {
        let mut data = vec![7, 1, 0, 0];
        data.extend([9_u16.to_ne_bytes(), 4_u16.to_ne_bytes()].concat());
        data.extend(b"mon0\0\0\0\0");
        // The type has the flag NLA_F_NESTED.
        data.extend([8_u16.to_ne_bytes(), 0x8005_u16.to_ne_bytes()].concat());
        data.extend(6_u32.to_ne_bytes());
        message(family, seq, &data)
    }

    /// The types and the data of attributes.
    type Attrs = Vec<(u16, Vec<u8>)>;

    /// Reads the datagrams that the test sends as the kernel.
    fn read(seq: u32, datagrams: &[Vec<u8>]) -> (Result<(), i32>, Attrs) {
        let (ours, kernel) = UnixDatagram::pair().unwrap();
        for datagram in datagrams {
            kernel.send(datagram).unwrap();
        }
        // A reading that wants more than the test sent fails with EAGAIN.
        ours.set_nonblocking(true).unwrap();
        let sock = Genetlink {
            fd: ours.into(),
            seq,
        };
        let mut attrs = Vec::new();
        let end = sock.answers(FAMILY, &mut |(kind, data)| {
            attrs.push((kind, data.to_vec()))
        });
        (end, attrs)
    }

    fn expected() -> Attrs {
        vec![(4, b"mon0\0".to_vec()), (5, 6_u32.to_ne_bytes().to_vec())]
    }

    #[test]
    fn a_request_has_both_headers_and_padded_attributes() {
        let msg = request(FAMILY, 7, 9, &[(3, &5_u32.to_ne_bytes()), (4, b"mon0\0")]);
        let mut want = 40_u32.to_ne_bytes().to_vec();
        want.extend(FAMILY.to_ne_bytes());
        want.extend(5_u16.to_ne_bytes());
        want.extend(9_u32.to_ne_bytes());
        want.extend([0; 4]);
        want.extend([7, 1, 0, 0]);
        want.extend([8_u16.to_ne_bytes(), 3_u16.to_ne_bytes()].concat());
        want.extend(5_u32.to_ne_bytes());
        want.extend([9_u16.to_ne_bytes(), 4_u16.to_ne_bytes()].concat());
        want.extend(b"mon0\0\0\0\0");
        assert_eq!(msg, want);
    }

    #[test]
    fn a_request_reads_up_to_its_acknowledgement() {
        // In two datagrams and in one.
        let (answer, end) = (answer_of(FAMILY, 3), ack(3, 0));
        let together = [answer.clone(), end.clone()].concat();
        assert_eq!(read(3, &[answer, end]), (Ok(()), expected()));
        assert_eq!(read(3, &[together]), (Ok(()), expected()));
        // Without an acknowledgement the reading goes on.
        let (end, attrs) = read(3, &[answer_of(FAMILY, 3)]);
        assert_eq!(end, Err(crate::pcap_linux::EAGAIN));
        assert_eq!(attrs, expected());
    }

    #[test]
    fn answers_to_other_requests_and_of_other_families_are_skipped() {
        let datagrams = [
            answer_of(FAMILY, 2),
            ack(2, -EBUSY),
            answer_of(FAMILY + 1, 3),
            ack(3, 0),
        ];
        assert_eq!(read(3, &datagrams), (Ok(()), Vec::new()));
    }

    #[test]
    fn an_error_of_the_kernel_is_the_error_of_the_request() {
        assert_eq!(read(3, &[ack(3, -EBUSY)]).0, Err(EBUSY));
        // An error that is cut, and messages with a wrong length.
        assert_eq!(read(3, &[message(NLMSG_ERROR, 3, &[])]).0, Err(EBADMSG));
        for len in [0_u32, 15, 37, u32::MAX] {
            let mut msg = ack(3, 0);
            msg[..4].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(read(3, &[msg]).0, Err(EBADMSG), "{len}");
        }
        assert_eq!(read(3, &[vec![0; 32769]]).0, Err(EMSGSIZE));
    }

    #[test]
    fn attributes_end_at_the_first_one_that_does_not_fit() {
        let of = |bytes: &[u8]| attributes(bytes).map(|a| a.0).collect::<Vec<_>>();
        let good = [4_u16.to_ne_bytes(), 1_u16.to_ne_bytes()].concat();
        for len in [0_u16, 3, 5, u16::MAX] {
            let bad = [len.to_ne_bytes(), 2_u16.to_ne_bytes()].concat();
            assert_eq!(of(&[good.clone(), bad].concat()), [1], "{len}");
        }
        assert_eq!(of(&good[..3]), []);
        assert_eq!(of(&[good.clone(), good].concat()), [1, 1]);
    }

    /// The kernel names the family of its own controller.
    #[test]
    fn the_kernel_answers_for_its_families() {
        let mut sock = Genetlink::open().unwrap();
        assert_eq!(sock.family(b"nlctrl"), Ok(GENL_ID_CTRL));
        assert_eq!(sock.family(b"no such family"), Err(ENOENT));
        // The error left nothing in the socket.
        assert_eq!(sock.family(b"nlctrl"), Ok(GENL_ID_CTRL));
    }
}
