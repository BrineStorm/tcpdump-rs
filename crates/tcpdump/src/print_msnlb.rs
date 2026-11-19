// Copyright (c) 2013 Romain Francoise <romain@orebokech.com>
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

//! MS Network Load Balancing heartbeats. print-msnlb.c.

#![deny(clippy::indexing_slicing)]

use crate::addrtoname::get_ipaddr_string;
use crate::extract::get_le_u32;
use crate::netdissect::{Netdissect, PrintResult, nd_print};

// Offsets in struct msnlb_heartbeat_pkt. The protocol is undocumented, and
// the original leaves the rest out.
const HOST_PRIO: usize = 8;
const VIRTUAL_IP: usize = 12;
const HOST_IP: usize = 16;

/// print-msnlb.c, msnlb_print.
pub fn msnlb_print(ndo: &mut Netdissect, bp: &[u8]) -> PrintResult {
    ndo.protocol = "msnlb";
    nd_print!(ndo, "MS NLB heartbeat")?;
    let prio = get_le_u32(bp, HOST_PRIO)?;
    nd_print!(ndo, ", host priority: {prio}")?;
    let cluster = get_ipaddr_string(ndo, bp, VIRTUAL_IP)?;
    nd_print!(ndo, ", cluster IP: {cluster}")?;
    let host = get_ipaddr_string(ndo, bp, HOST_IP)?;
    nd_print!(ndo, ", host IP: {host}")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::netdissect::Stop;

    fn print(data: &[u8]) -> (String, PrintResult) {
        let mut out = Vec::new();
        let result;
        {
            let mut ndo = Netdissect::new(&mut out);
            ndo.nflag = 1;
            result = msnlb_print(&mut ndo, data);
        }
        (String::from_utf8(out).expect("text"), result)
    }

    #[test]
    fn heartbeat() {
        let mut data = vec![0; 8];
        data.extend([2, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        let (text, result) = print(&data);
        assert!(result.is_ok());
        assert_eq!(
            text,
            "MS NLB heartbeat, host priority: 258, cluster IP: 10.0.0.1, host IP: 10.0.0.2"
        );
        let (text, result) = print(&data[..19]);
        assert_eq!(
            text,
            "MS NLB heartbeat, host priority: 258, cluster IP: 10.0.0.1"
        );
        assert!(matches!(result, Err(Stop::Truncated)));
    }
}
