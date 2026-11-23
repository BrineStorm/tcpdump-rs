// Oracle
//
// Specification:
// Per-Packet Information Header Specification - Version 1.0.7
// https://web.archive.org/web/20160328114748/http://www.cacetech.com/documents/PPI%20Header%20format%201.0.7.pdf

//! The Per-Packet Information header, which wraps a packet of another link
//! type. print-ppi.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_le_u16, get_le_u32, get_u8};
use crate::netdissect::{Netdissect, PrintResult, nd_print};
use crate::pcap::PacketHeader;
use crate::pcap::dlt::pcap_datalink_val_to_name;
use crate::print::{lookup_printer, nd_default_print};
use crate::util_print::{nd_print_invalid, nd_print_trunc};

// The offsets in struct ppi_header. The fields are little-endian.
const PPI_VER: usize = 0;
const PPI_LEN: usize = 2;
const PPI_DLT: usize = 4;

const PPI_HDRLEN: u32 = 8;
/// The largest length of the whole header that the specification allows.
const PPI_MAX_LEN: u32 = 65532;

/// print-ppi.c, ppi_header_print.
fn ppi_header_print(ndo: &mut Netdissect, bp: &[u8], length: u32) -> PrintResult {
    let len = get_le_u16(bp, PPI_LEN)?;
    let dlt = get_le_u32(bp, PPI_DLT)?;
    let dltname = pcap_datalink_val_to_name(dlt).unwrap_or("UNKNOWN");
    if ndo.qflag == 0 {
        let ver = get_u8(bp, PPI_VER)?;
        nd_print!(ndo, "V.{ver} DLT {dltname} ({dlt}) len {len}")?;
    } else {
        nd_print!(ndo, "{dltname}")?;
    }
    nd_print!(ndo, ", length {length}: ")
}

/// Prints the PPI header and the packet after it with the printer of its
/// link type. print-ppi.c, ppi_if_print.
pub fn ppi_if_print(ndo: &mut Netdissect, h: &PacketHeader, p: &[u8]) -> PrintResult {
    let mut caplen = h.caplen;
    let mut length = h.len;
    ndo.protocol = "ppi";
    if caplen < PPI_HDRLEN {
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return nd_print_trunc(ndo);
    }
    let len = u32::from(get_le_u16(p, PPI_LEN)?);
    if !(PPI_HDRLEN..=PPI_MAX_LEN).contains(&len) {
        nd_print!(ndo, " [length {len} < {PPI_HDRLEN} or > {PPI_MAX_LEN}]")?;
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return nd_print_invalid(ndo);
    }
    if caplen < len {
        // The original gives up on a header that is not all there.
        ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(caplen);
        return nd_print_trunc(ndo);
    }
    let dlt = get_le_u32(p, PPI_DLT)?;
    if ndo.eflag != 0 {
        ppi_header_print(ndo, p, length)?;
    }
    length = length.wrapping_sub(len);
    caplen -= len;
    let packet = after(p, len as usize);

    let hdrlen = match lookup_printer(dlt) {
        Some(printer) => {
            let nhdr = PacketHeader {
                caplen,
                len: length,
                ..*h
            };
            printer.print(ndo, &nhdr, packet)?;
            // The original adds the whole length so far once more.
            ndo.ll_hdr_len
        }
        None => {
            if ndo.eflag == 0 {
                ppi_header_print(ndo, p, length.wrapping_add(len))?;
            }
            if ndo.suppress_default_print == 0 {
                nd_default_print(ndo, packet, caplen)?;
            }
            0
        }
    };
    ndo.ll_hdr_len = ndo.ll_hdr_len.wrapping_add(len.wrapping_add(hdrlen));
    Ok(())
}
