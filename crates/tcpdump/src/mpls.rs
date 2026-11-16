// Copyright (C) 2001 WIDE Project.  All rights reserved.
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

//! The fields of an MPLS label stack entry, after mpls.h.

pub const LABEL_MASK: u32 = 0xfffff000;
pub const LABEL_SHIFT: u32 = 12;
pub const TC_MASK: u32 = 0x00000e00;
pub const TC_SHIFT: u32 = 9;
pub const STACK_MASK: u32 = 0x00000100;
pub const STACK_SHIFT: u32 = 8;
pub const TTL_MASK: u32 = 0x000000ff;
pub const TTL_SHIFT: u32 = 0;

/// `MPLS_LABEL`.
pub fn mpls_label(entry: u32) -> u32 {
    (entry & LABEL_MASK) >> LABEL_SHIFT
}

/// `MPLS_TC`, the traffic class.
pub fn mpls_tc(entry: u32) -> u32 {
    (entry & TC_MASK) >> TC_SHIFT
}

/// `MPLS_STACK`, set in the last entry of the stack.
pub fn mpls_stack(entry: u32) -> bool {
    (entry & STACK_MASK) >> STACK_SHIFT != 0
}

/// `MPLS_TTL`.
pub fn mpls_ttl(entry: u32) -> u32 {
    (entry & TTL_MASK) >> TTL_SHIFT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_test::{c_defines, read, rust_constants};

    #[test]
    fn constants_match_the_original() {
        let header = read("mpls.h");
        assert_eq!(rust_constants(include_str!("mpls.rs")), c_defines(&header));
    }

    #[test]
    fn fields_of_an_entry() {
        // mpls-traceroute-v.out, "label 100704, tc 0, [S], ttl 1".
        let entry = 100_704 << 12 | 1 << 8 | 1;
        assert_eq!(
            (
                mpls_label(entry),
                mpls_tc(entry),
                mpls_stack(entry),
                mpls_ttl(entry)
            ),
            (100_704, 0, true, 1)
        );
        assert_eq!(mpls_tc(0x0000_0e00), 7);
        assert!(!mpls_stack(0xffff_feff));
    }
}
