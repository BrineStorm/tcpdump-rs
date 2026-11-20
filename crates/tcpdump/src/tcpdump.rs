// Copyright (c) 1988, 1989, 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997, 2000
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
//
// Support for splitting captures into multiple files with a maximum
// file size:
//
// Copyright (c) 2001
//	Seth Webster <swebster@sst.ll.mit.edu>
//
// tcpdump - dump traffic on a network
//
// First written in 1987 by Van Jacobson, Lawrence Berkeley Laboratory.
// Mercilessly hacked and occasionally improved since then via the
// combined efforts of Van, Steve McCanne and Craig Leres of LBL.

//! The command line and the main loop, after tcpdump.c.

use std::ffi::{OsStr, OsString};
use std::io::Write;

use crate::getopt::{LongOption, Parsed, getopt_long};
use crate::netdissect::{Netdissect, PacketType};
use crate::pcap::{Dumper, Savefile, TstampPrecision, errno_text};
use crate::print::{get_if_printer, pretty_print_packet};
use crate::{S_ERR_HOST_PROGRAM, S_ERR_ND_WRITE_FILE, S_SUCCESS};

/// The short options of a Linux build without libcrypto, which has no `-E`
/// and no `-M`. tcpdump.c, SHORTOPTS.
const SHORTOPTS: &str = "aAbB:c:C:dDefF:gG:hHi:Ij:JKlLm:nNOpqQ:r:s:StT:uUvV:w:W:xXy:Yz:Z:#";

const OPTION_VERSION: i32 = 128;
const OPTION_TSTAMP_PRECISION: i32 = 129;
const OPTION_IMMEDIATE_MODE: i32 = 130;
const OPTION_PRINT: i32 = 131;
const OPTION_TSTAMP_MICRO: i32 = 133;
const OPTION_TSTAMP_NANO: i32 = 134;
const OPTION_FP_TYPE: i32 = 135;
const OPTION_COUNT: i32 = 136;
const OPTION_TIME_T_SIZE: i32 = 139;

const fn long(name: &'static str, has_arg: bool, val: i32) -> LongOption {
    LongOption { name, has_arg, val }
}

/// tcpdump.c, longopts, in its order, which is the order of the names in
/// the message about an ambiguous prefix.
const LONGOPTS: &[LongOption] = &[
    long("buffer-size", true, 'B' as i32),
    long("list-interfaces", false, 'D' as i32),
    long("help", false, 'h' as i32),
    long("interface", true, 'i' as i32),
    long("monitor-mode", false, 'I' as i32),
    long("time-stamp-type", true, 'j' as i32),
    long("list-time-stamp-types", false, 'J' as i32),
    long("micro", false, OPTION_TSTAMP_MICRO),
    long("nano", false, OPTION_TSTAMP_NANO),
    long("time-stamp-precision", true, OPTION_TSTAMP_PRECISION),
    long("dont-verify-checksums", false, 'K' as i32),
    long("list-data-link-types", false, 'L' as i32),
    long("no-optimize", false, 'O' as i32),
    long("no-promiscuous-mode", false, 'p' as i32),
    long("direction", true, 'Q' as i32),
    long("snapshot-length", true, 's' as i32),
    long("absolute-tcp-sequence-numbers", false, 'S' as i32),
    long("packet-buffered", false, 'U' as i32),
    long("linktype", true, 'y' as i32),
    long("immediate-mode", false, OPTION_IMMEDIATE_MODE),
    long("relinquish-privileges", true, 'Z' as i32),
    long("count", false, OPTION_COUNT),
    long("fp-type", false, OPTION_FP_TYPE),
    long("number", false, '#' as i32),
    long("print", false, OPTION_PRINT),
    long("time-t-size", false, OPTION_TIME_T_SIZE),
    long("ip-oneline", false, 'g' as i32),
    long("version", false, OPTION_VERSION),
];

/// The names that `-T` accepts in any case. tcpdump.c, main.
const PACKET_TYPES: &[(&str, PacketType)] = &[
    ("vat", PacketType::Vat),
    ("wb", PacketType::Wb),
    ("rpc", PacketType::Rpc),
    ("rtp", PacketType::Rtp),
    ("rtcp", PacketType::Rtcp),
    ("snmp", PacketType::Snmp),
    ("cnfp", PacketType::Cnfp),
    ("tftp", PacketType::Tftp),
    ("aodv", PacketType::Aodv),
    ("carp", PacketType::Carp),
    ("radius", PacketType::Radius),
    ("zmtp1", PacketType::Zmtp1),
    ("vxlan", PacketType::Vxlan),
    ("pgm", PacketType::Pgm),
    ("pgm_zmtp1", PacketType::PgmZmtp1),
    ("lmp", PacketType::Lmp),
    ("resp", PacketType::Resp),
    ("ptp", PacketType::Ptp),
    ("someip", PacketType::Someip),
    ("domain", PacketType::Domain),
];

/// The run ends with this exit status. The original calls exit() at once.
struct Exit(u8);

/// What the command line asks for besides the flags of the printers.
struct Request {
    /// `-c`, -1 for all packets.
    cnt: i32,
    /// `-r`.
    rfile: Option<OsString>,
    /// `--count`.
    count_mode: bool,
    /// `-w`.
    wfile: Option<OsString>,
    /// `-U`, which flushes the dump file after every packet.
    uflag: bool,
    /// `--print`, which prints the packets that go to the dump file.
    print: bool,
    /// The words that make the filter expression.
    expression: Vec<OsString>,
}

/// The name of the program in messages, the part of `argv[0]` after the
/// last path separator. tcpdump.c, main.
fn program_name(args: &[OsString]) -> String {
    let name = args
        .first()
        .map(|a| a.to_string_lossy())
        .unwrap_or_default();
    let base = if cfg!(windows) {
        name.rsplit(['/', '\\']).next()
    } else {
        name.rsplit('/').next()
    };
    base.unwrap_or_default().to_owned()
}

/// `atoi` of glibc, which is `strtol` in base 10 cut to an `int`.
fn atoi(text: &OsStr) -> i32 {
    let text = text.to_string_lossy();
    let text = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, text.get(1..).unwrap_or_default()),
        Some(b'+') => (false, text.get(1..).unwrap_or_default()),
        _ => (false, text),
    };
    let mut value: i64 = 0;
    for digit in digits.bytes().map_while(|b| char::from(b).to_digit(10)) {
        let digit = i64::from(digit);
        // strtol stops at the limits of a long.
        value = if negative {
            value.saturating_mul(10).saturating_sub(digit)
        } else {
            value.saturating_mul(10).saturating_add(digit)
        };
    }
    // The cast of C keeps the low 32 bits.
    value as i32
}

/// Writes a message after the name of the program and ends the run with
/// status 1. tcpdump.c, error.
fn error(err: &mut dyn Write, program: &str, message: &str) -> Exit {
    let _ = writeln!(err, "{program}: {message}");
    Exit(S_ERR_HOST_PROGRAM)
}

/// Reports a part of the original that the port lacks and ends the run.
fn not_implemented(out: &mut dyn Write, what: &str) -> Exit {
    match writeln!(out, "** Not implemented: {what}") {
        Ok(()) => Exit(S_SUCCESS),
        Err(_) => Exit(S_ERR_ND_WRITE_FILE),
    }
}

/// Applies the options in their order, like the switch in main of
/// tcpdump.c, and makes the checks that follow it.
fn parse_options(
    args: &[OsString],
    ndo: &mut Netdissect,
    err: &mut dyn Write,
    program: &str,
) -> Result<Request, Exit> {
    let parsed = getopt_long(args, SHORTOPTS, LONGOPTS);
    let mut request = Request {
        cnt: -1,
        rfile: None,
        count_mode: false,
        wfile: None,
        uflag: false,
        print: false,
        expression: parsed.operands,
    };
    for option in parsed.options {
        let (code, value) = match option {
            Parsed::Option(code, value) => (code, value.unwrap_or_default()),
            Parsed::Error(message) => {
                // getopt names the program by the whole argv[0].
                let argv0 = args
                    .first()
                    .map(|a| a.to_string_lossy())
                    .unwrap_or_default();
                let _ = writeln!(err, "{argv0}: {message}");
                // print_usage is not ported. The status stays the one of
                // the original.
                let _ = not_implemented(ndo.out, "usage text");
                return Err(Exit(S_ERR_HOST_PROGRAM));
            }
        };
        let flag = |c: char| code == c as i32;
        match code {
            _ if flag('a') => {}
            _ if flag('A') => ndo.aflag += 1,
            _ if flag('b') => ndo.bflag += 1,
            _ if flag('c') => {
                request.cnt = atoi(&value);
                if request.cnt <= 0 {
                    let message = format!("invalid packet count {}", value.to_string_lossy());
                    return Err(error(err, program, &message));
                }
            }
            _ if flag('e') => ndo.eflag += 1,
            _ if flag('f') => ndo.fflag += 1,
            _ if flag('g') => ndo.gflag += 1,
            _ if flag('H') => ndo.big_hflag += 1,
            _ if flag('K') => ndo.big_kflag += 1,
            _ if flag('n') => ndo.nflag += 1,
            _ if flag('N') => ndo.big_nflag += 1,
            _ if flag('q') => {
                ndo.qflag += 1;
                ndo.suppress_default_print += 1;
            }
            _ if flag('r') => request.rfile = Some(value),
            _ if flag('S') => ndo.big_sflag += 1,
            _ if flag('t') => ndo.tflag += 1,
            _ if flag('T') => {
                let name = value.to_string_lossy();
                match PACKET_TYPES
                    .iter()
                    .find(|(known, _)| known.eq_ignore_ascii_case(&name))
                {
                    Some(&(_, packettype)) => ndo.packettype = Some(packettype),
                    None => {
                        let message = format!("unknown packet type '{name}'");
                        return Err(error(err, program, &message));
                    }
                }
            }
            _ if flag('u') => ndo.uflag += 1,
            _ if flag('U') => request.uflag = true,
            _ if flag('v') => ndo.vflag += 1,
            _ if flag('w') => request.wfile = Some(value),
            _ if flag('x') => {
                ndo.xflag += 1;
                ndo.suppress_default_print += 1;
            }
            _ if flag('X') => {
                ndo.big_xflag += 1;
                ndo.suppress_default_print += 1;
            }
            _ if flag('#') => ndo.packet_number = true,
            OPTION_TSTAMP_PRECISION => {
                // tstamp_precision_from_string compares only the start.
                let text = value.to_string_lossy();
                ndo.tstamp_precision = if text.starts_with("nano") {
                    TstampPrecision::Nano
                } else if text.starts_with("micro") {
                    TstampPrecision::Micro
                } else {
                    return Err(error(err, program, "unsupported time stamp precision"));
                };
            }
            OPTION_TSTAMP_MICRO => ndo.tstamp_precision = TstampPrecision::Micro,
            OPTION_TSTAMP_NANO => ndo.tstamp_precision = TstampPrecision::Nano,
            OPTION_COUNT => request.count_mode = true,
            OPTION_PRINT => request.print = true,
            _ => {
                let name = LONGOPTS
                    .iter()
                    .find(|o| o.val == code && code > 127)
                    .map(|o| format!("--{}", o.name))
                    .or_else(|| {
                        let c = char::from_u32(u32::try_from(code).ok()?)?;
                        Some(format!("-{c}"))
                    })
                    .unwrap_or_default();
                return Err(not_implemented(ndo.out, &format!("option {name}")));
            }
        }
    }

    let checks = [
        (
            ndo.aflag != 0 && ndo.xflag != 0,
            "-A and -x[x] are mutually exclusive.",
        ),
        (
            ndo.aflag != 0 && ndo.big_xflag != 0,
            "-A and -X[X] are mutually exclusive.",
        ),
        (
            ndo.xflag != 0 && ndo.big_xflag != 0,
            "-x[x] and -X[X] are mutually exclusive.",
        ),
        // -V is not ported, so -r is the only way here.
        (
            request.count_mode && request.rfile.is_none(),
            "--count cannot be used without -r or -V.",
        ),
        (
            ndo.tflag > 5,
            "only -t, -tt, -ttt, -tttt and -ttttt are supported",
        ),
        (
            ndo.fflag != 0 && request.rfile.is_some(),
            "-f cannot be used with -V or -r.",
        ),
    ];
    if let Some((_, message)) = checks.iter().find(|(failed, _)| *failed) {
        return Err(error(err, program, message));
    }
    Ok(request)
}

/// Runs the program, main of tcpdump.c, for reading a capture file.
pub fn main(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let program = program_name(args);
    let mut ndo = Netdissect::new(out);
    match read_file(args, &mut ndo, err, &program) {
        Ok(status) | Err(Exit(status)) => status,
    }
}

fn read_file(
    args: &[OsString],
    ndo: &mut Netdissect,
    err: &mut dyn Write,
    program: &str,
) -> Result<u8, Exit> {
    let request = parse_options(args, ndo, err, program)?;
    let Some(rfile) = request.rfile else {
        return Err(not_implemented(ndo.out, "capture from an interface"));
    };
    let mut file = Savefile::open(&rfile, ndo.tstamp_precision)
        .map_err(|message| error(err, program, &message))?;
    let dlt = file.datalink();
    // The names of the link types are not ported, so the number is printed
    // as libpcap does for a link type without a name.
    let _ = writeln!(
        err,
        "reading from file {}, link-type {dlt}, snapshot length {}",
        rfile.to_string_lossy(),
        file.snapshot()
    );
    if dlt == crate::pcap::dlt::DLT_LINUX_SLL2 {
        let _ = writeln!(err, "Warning: interface names might be incorrect");
    }
    if let Some(what) = file.missing_post_processing() {
        return Err(not_implemented(ndo.out, what));
    }
    if !request.expression.is_empty() {
        return Err(not_implemented(ndo.out, "filter expressions"));
    }

    let mut dumper = match &request.wfile {
        Some(name) => {
            // tcpdump.c, MakeFilename.
            if name.is_empty() {
                return Err(error(
                    err,
                    program,
                    "an empty string is not a valid file name",
                ));
            }
            let mut dumper = Dumper::open(name, &file, ndo.tstamp_precision, ndo.out)
                .map_err(|message| error(err, program, &message))?;
            if request.uflag {
                dumper.flush(ndo.out);
            }
            Some(dumper)
        }
        None => None,
    };

    let printer = get_if_printer(dlt);
    // packets_captured of tcpdump.c is an unsigned int.
    let mut packets_captured: u32 = 0;
    let mut status = S_SUCCESS;
    // pcap_loop stops after cnt packets when cnt is positive.
    let mut left = request.cnt;
    while left != 0 {
        match file.next_packet() {
            Ok(None) => break,
            Ok(Some((h, data))) => {
                packets_captured = packets_captured.wrapping_add(1);
                if left > 0 {
                    left -= 1;
                }
                // tcpdump.c, dump_packet and print_packet.
                let print = match &mut dumper {
                    Some(dumper) => {
                        dumper.dump(ndo.out, &h, data);
                        if request.uflag {
                            dumper.flush(ndo.out);
                        }
                        request.print
                    }
                    None => !request.count_mode,
                };
                if print
                    && let Err(e) = pretty_print_packet(ndo, printer, &h, data, packets_captured)
                {
                    // print.c, ndo_printf.
                    let message = format!("Unable to write output: {}", errno_text(&e));
                    let _ = error(err, program, &message);
                    return Err(Exit(S_ERR_ND_WRITE_FILE));
                }
            }
            Err(message) => {
                // The printed packets go out before the error.
                let _ = ndo.out.flush();
                let _ = writeln!(err, "{program}: pcap_loop: {message}");
                status = S_ERR_HOST_PROGRAM;
                break;
            }
        }
    }
    // The original leaves the dump file to exit(), which flushes it and
    // ignores errors.
    if let Some(dumper) = &mut dumper {
        dumper.flush(ndo.out);
    }
    if request.count_mode {
        let plural = if packets_captured == 1 { "" } else { "s" };
        if writeln!(ndo.out, "{packets_captured} packet{plural}").is_err() {
            return Err(Exit(S_ERR_ND_WRITE_FILE));
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(line: &[&str]) -> (u8, String, String) {
        let mut args = vec![OsString::from("/usr/sbin/tcpdump")];
        args.extend(line.iter().map(OsString::from));
        let mut out = Vec::new();
        let mut err = Vec::new();
        let status = main(&args, &mut out, &mut err);
        let text = |bytes| String::from_utf8(bytes).expect("text");
        (status, text(out), text(err))
    }

    #[test]
    fn atoi_reads_the_leading_number() {
        let atoi = |text: &str| atoi(OsStr::new(text));
        assert_eq!(atoi("12"), 12);
        assert_eq!(atoi(" \t+7x"), 7);
        assert_eq!(atoi("-3"), -3);
        assert_eq!(atoi("x1"), 0);
        assert_eq!(atoi(""), 0);
        assert_eq!(atoi("4294967297"), 1);
        assert_eq!(atoi("99999999999999999999"), -1);
    }

    #[test]
    fn program_name_drops_the_directory() {
        assert_eq!(
            program_name(&[OsString::from("/usr/sbin/tcpdump")]),
            "tcpdump"
        );
        assert_eq!(program_name(&[OsString::from("td")]), "td");
        assert_eq!(program_name(&[]), "");
    }

    #[test]
    fn bad_options_are_reported_like_in_the_original() {
        let failed = |line: &[&str], message: &str| {
            let (status, out, err) = run(line);
            assert_eq!(status, S_ERR_HOST_PROGRAM, "{line:?}");
            assert_eq!(out, "", "{line:?}");
            assert_eq!(err, format!("tcpdump: {message}\n"), "{line:?}");
        };
        failed(&["-c", "0"], "invalid packet count 0");
        failed(&["-c", "x"], "invalid packet count x");
        failed(&["-T", "nope"], "unknown packet type 'nope'");
        failed(
            &["--time-stamp-precision", "milli"],
            "unsupported time stamp precision",
        );
        failed(&["-Ax"], "-A and -x[x] are mutually exclusive.");
        failed(&["-AX"], "-A and -X[X] are mutually exclusive.");
        failed(&["-xX"], "-x[x] and -X[X] are mutually exclusive.");
        failed(&["--count"], "--count cannot be used without -r or -V.");
        failed(
            &["-tttttt"],
            "only -t, -tt, -ttt, -tttt and -ttttt are supported",
        );
        failed(&["-f", "-r", "x"], "-f cannot be used with -V or -r.");
        // The checks after the options come in the order of the original.
        failed(&["-AxX", "-tttttt"], "-A and -x[x] are mutually exclusive.");
        // An option stops the run before the options that follow.
        failed(&["-c0", "-T", "nope"], "invalid packet count 0");
    }

    #[test]
    fn options_set_the_flags_of_the_printers() {
        let args: Vec<_> = [
            "tcpdump",
            "-AbegHKnNqStuvv#",
            "-T",
            "PGM_zmtp1",
            "--nano",
            "--c",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let request = parse_options(&args, &mut ndo, &mut err, "tcpdump");
        assert!(request.is_err(), "--count needs -r");
        let flags = [
            ndo.aflag,
            ndo.bflag,
            ndo.eflag,
            ndo.gflag,
            ndo.big_hflag,
            ndo.big_kflag,
            ndo.nflag,
            ndo.big_nflag,
            ndo.qflag,
            ndo.big_sflag,
            ndo.tflag,
            ndo.uflag,
            ndo.vflag,
            ndo.suppress_default_print,
        ];
        assert_eq!(flags, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1]);
        assert!(ndo.packet_number);
        assert_eq!(ndo.packettype, Some(PacketType::PgmZmtp1));
        assert_eq!(ndo.tstamp_precision, TstampPrecision::Nano);
    }

    #[test]
    fn getopt_errors_name_the_whole_program_path() {
        let (status, out, err) = run(&["-E"]);
        assert_eq!(status, S_ERR_HOST_PROGRAM);
        assert_eq!(err, "/usr/sbin/tcpdump: invalid option -- 'E'\n");
        assert_eq!(out, "** Not implemented: usage text\n");
    }

    #[test]
    fn missing_parts_are_reported_on_the_standard_output() {
        let missing = |line: &[&str], what: &str| {
            let (status, out, err) = run(line);
            assert_eq!(status, S_SUCCESS, "{line:?}");
            assert_eq!(out, format!("** Not implemented: {what}\n"), "{line:?}");
            assert_eq!(err, "", "{line:?}");
        };
        missing(&[], "capture from an interface");
        missing(&["-n"], "capture from an interface");
        missing(&["-W", "2"], "option -W");
        missing(&["--version"], "option --version");
        missing(&["--imm"], "option --immediate-mode");
    }

    #[test]
    fn open_errors_come_from_libpcap() {
        let (status, out, err) = run(&["-r", "no such file.pcap"]);
        assert_eq!(status, S_ERR_HOST_PROGRAM);
        assert_eq!(out, "");
        assert_eq!(
            err,
            "tcpdump: no such file.pcap: No such file or directory\n"
        );
    }
}
