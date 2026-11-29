// Copyright (c) 1993, 1994, 1995, 1996, 1997, 1998
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//	This product includes software developed by the Computer Systems
//	Engineering Group at Lawrence Berkeley Laboratory.
// 4. Neither the name of the University nor of the Laboratory may be used
//    to endorse or promote products derived from this software without
//    specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.

//! Time stamp types of a capture, after pcap/pcap.h and pcap.c of libpcap.

/// The value, name and description of each time stamp type. pcap.c,
/// tstamp_type_choices.
const TSTAMP_TYPES: &[(i32, &str, &str)] = &[
    (0, "host", "Host"),
    (1, "host_lowprec", "Host, low precision"),
    (2, "host_hiprec", "Host, high precision"),
    (3, "adapter", "Adapter"),
    (
        4,
        "adapter_unsynced",
        "Adapter, not synced with system time",
    ),
    (
        5,
        "host_hiprec_unsynced",
        "Host, high precision, not synced with system time",
    ),
];

/// The type of a name, ignoring the case. pcap.c,
/// pcap_tstamp_type_name_to_val.
pub fn pcap_tstamp_type_name_to_val(name: &str) -> Option<i32> {
    TSTAMP_TYPES
        .iter()
        .find(|row| row.1.eq_ignore_ascii_case(name))
        .map(|row| row.0)
}

/// pcap.c, pcap_tstamp_type_val_to_name.
pub fn pcap_tstamp_type_val_to_name(tstamp_type: i32) -> Option<&'static str> {
    TSTAMP_TYPES
        .iter()
        .find(|row| row.0 == tstamp_type)
        .map(|row| row.1)
}

/// pcap.c, pcap_tstamp_type_val_to_description.
pub fn pcap_tstamp_type_val_to_description(tstamp_type: i32) -> Option<&'static str> {
    TSTAMP_TYPES
        .iter()
        .find(|row| row.0 == tstamp_type)
        .map(|row| row.2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[test]
    fn the_types_are_those_of_libpcap() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let pcap_h =
            fs::read_to_string(root.join("upstream-libpcap-1.11.1/pcap/pcap.h")).expect("pcap.h");
        let value = |name: &str| {
            pcap_h
                .lines()
                .find_map(|line| {
                    let mut words = line.split_whitespace();
                    (words.next() == Some("#define") && words.next() == Some(name))
                        .then(|| words.next())
                        .flatten()
                })
                .expect("a define")
                .parse::<i32>()
                .expect("a number")
        };
        let pcap_c =
            fs::read_to_string(root.join("upstream-libpcap-1.11.1/pcap.c")).expect("pcap.c");
        let table = pcap_c
            .split("tstamp_type_choices[] = {")
            .nth(1)
            .expect("tstamp_type_choices");
        let table = table.split("{ NULL, NULL, 0 }").next().expect("end");
        let rows: Vec<(i32, &str, &str)> = table
            .split('{')
            .skip(1)
            .map(|row| {
                let mut quoted = row.split('"');
                let name = quoted.nth(1).expect("name");
                let description = quoted.nth(1).expect("description");
                let constant = quoted.next().expect("type");
                let constant = constant.trim_matches(|c: char| c == ',' || c.is_whitespace());
                let constant = constant.trim_end_matches('}').trim_end();
                (value(constant), name, description)
            })
            .collect();
        assert_eq!(rows, TSTAMP_TYPES);
        assert_eq!(pcap_tstamp_type_name_to_val("Adapter"), Some(3));
        assert_eq!(pcap_tstamp_type_name_to_val("adapter "), None);
        assert_eq!(
            pcap_tstamp_type_val_to_name(5),
            Some("host_hiprec_unsynced")
        );
        assert_eq!(pcap_tstamp_type_val_to_name(6), None);
        assert_eq!(
            pcap_tstamp_type_val_to_description(1),
            Some("Host, low precision")
        );
        assert_eq!(pcap_tstamp_type_val_to_description(-1), None);
    }
}
