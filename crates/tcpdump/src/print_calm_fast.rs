// Copyright (c) 2013 The TCPDUMP project
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code
// distributions retain the above copyright notice and this paragraph
// in its entirety, and (2) distributions including binary code include
// the above copyright notice and this paragraph in its entirety in
// the documentation or other materials provided with the distribution.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND
// WITHOUT ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, WITHOUT
// LIMITATION, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
// FOR A PARTICULAR PURPOSE.
//
// Original code by Ola Martin Lykkja (ola.lykkja@q-free.com)

//! ISO 29281 CALM FAST, the non-IP networking of CALM. print-calm-fast.c.

#![deny(clippy::indexing_slicing)]

use crate::extract::{after, get_u8, tcheck_len_longjmp};
use crate::netdissect::{LladdrInfo, Netdissect, PrintResult, nd_print};
use crate::print::nd_default_print;
use crate::util_print::nd_print_invalid;

/// Prints the CALM FAST packet of `length` bytes at `bp`, sent from the
/// link-layer address `src`. print-calm-fast.c, calm_fast_print.
pub fn calm_fast_print(
    ndo: &mut Netdissect,
    bp: &[u8],
    length: u32,
    src: Option<&LladdrInfo>,
) -> PrintResult {
    ndo.protocol = "calm_fast";
    nd_print!(ndo, "CALM FAST")?;
    if let Some(src) = src {
        let src = src.string(ndo)?;
        nd_print!(ndo, " src:{src}")?;
    }
    nd_print!(ndo, "; ")?;
    if length < 2 {
        nd_print!(ndo, " (length {length} < 2)")?;
        nd_print_invalid(ndo)?;
        return Ok(tcheck_len_longjmp(bp, 0, length as usize)?);
    }
    let src_nwref = get_u8(bp, 0)?;
    nd_print!(ndo, "SrcNwref:{src_nwref}; ")?;
    let dst_nwref = get_u8(bp, 1)?;
    nd_print!(ndo, "DstNwref:{dst_nwref}; ")?;
    if ndo.vflag != 0 {
        nd_default_print(ndo, after(bp, 2), length - 2)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;

    fn print(data: &[u8], length: u32, vflag: u32) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.vflag = vflag;
            result = calm_fast_print(&mut ndo, data, length, None);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn packets() {
        let (text, result) = print(&[3, 4], 2, 0);
        assert!(result.is_ok());
        assert_eq!(text, "CALM FAST; SrcNwref:3; DstNwref:4; ");
        let (text, _) = print(&[3, 4, 0xab], 3, 1);
        assert!(
            text.starts_with("CALM FAST; SrcNwref:3; DstNwref:4; \n\t0x0000:  ab "),
            "{text}"
        );
        let (text, result) = print(&[3], 1, 0);
        assert_eq!(text, "CALM FAST;  (length 1 < 2) (invalid)");
        assert!(result.is_ok());
        let (_, result) = print(&[], 1, 0);
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
