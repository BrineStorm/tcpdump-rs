// Copyright (c) 1992, 1993, 1994, 1995, 1996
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

//! The output of `-d`, `-dd` and `-ddd`, after bpf_dump.c of libpcap.

use std::io::{self, Write};

use super::bpf::BpfInsn;
use super::bpf_image::bpf_image;

/// Prints the program as text with option 1, as C initializers with
/// option 2 and as decimal numbers with option 3 or more.
/// bpf_dump.c, bpf_dump.
pub fn bpf_dump(prog: &[BpfInsn], option: u32, out: &mut dyn Write) -> io::Result<()> {
    if option > 2 {
        writeln!(out, "{}", prog.len())?;
        for insn in prog {
            writeln!(out, "{} {} {} {}", insn.code, insn.jt, insn.jf, insn.k)?;
        }
    } else if option > 1 {
        for insn in prog {
            writeln!(
                out,
                "{{ 0x{:x}, {}, {}, 0x{:08x} }},",
                insn.code, insn.jt, insn.jf, insn.k
            )?;
        }
    } else {
        for (n, insn) in prog.iter().enumerate() {
            writeln!(out, "{}", bpf_image(insn, n as i32))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::bpf::*;
    use super::*;

    /// The program of `ip` on Ethernet.
    const IP: [BpfInsn; 4] = [
        BpfInsn::stmt(BPF_LD | BPF_H | BPF_ABS, 12),
        BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, 0x800, 0, 1),
        BpfInsn::stmt(BPF_RET | BPF_K, 262_144),
        BpfInsn::stmt(BPF_RET | BPF_K, 0),
    ];

    fn dump(option: u32) -> String {
        let mut out = Vec::new();
        bpf_dump(&IP, option, &mut out).expect("a write to memory");
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn the_three_forms_follow_the_original() {
        assert_eq!(
            dump(1),
            "(000) ldh      [12]\n\
             (001) jeq      #0x800           jt 2\tjf 3\n\
             (002) ret      #262144\n\
             (003) ret      #0\n"
        );
        assert_eq!(
            dump(2),
            "{ 0x28, 0, 0, 0x0000000c },\n\
             { 0x15, 0, 1, 0x00000800 },\n\
             { 0x6, 0, 0, 0x00040000 },\n\
             { 0x6, 0, 0, 0x00000000 },\n"
        );
        assert_eq!(
            dump(3),
            "4\n40 0 0 12\n21 0 1 2048\n6 0 0 262144\n6 0 0 0\n"
        );
        assert_eq!(dump(4), dump(3));
    }
}
