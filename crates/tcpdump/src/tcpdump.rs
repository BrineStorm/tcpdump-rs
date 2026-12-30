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
use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Read as _, Write};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use tcpdump_capture::{
    Capture, Device, Next, PCAP_ERROR, PCAP_ERROR_CAPTURE_NOTSUP, PCAP_ERROR_NO_SUCH_DEVICE,
    PCAP_ERROR_PERM_DENIED, PCAP_IF_CONNECTION_STATUS, PCAP_IF_CONNECTION_STATUS_CONNECTED,
    PCAP_IF_CONNECTION_STATUS_DISCONNECTED, PCAP_IF_CONNECTION_STATUS_UNKNOWN, PCAP_IF_LOOPBACK,
    PCAP_IF_RUNNING, PCAP_IF_UP, PCAP_IF_WIRELESS, PCAP_WARNING, PCAP_WARNING_PROMISC_NOTSUP,
    Stats, find_all_devices,
};

use crate::getopt::{LongOption, Parsed, getopt_long};
use crate::netdissect::{Netdissect, PacketType, Stop as PrintStop};
use crate::pcap::bpf::BpfInsn;
use crate::pcap::bpf_dump::bpf_dump;
use crate::pcap::bpf_filter::{AuxData, bpf_filter, bpf_filter_with_aux_data, validate_filter};
use crate::pcap::dlt::{
    DLT_EN10MB, DLT_LINUX_SLL2, pcap_datalink_name_to_val, pcap_datalink_val_to_description,
    pcap_datalink_val_to_description_or_dlt, pcap_datalink_val_to_name,
};
use crate::pcap::gencode::{Handle, compile};
use crate::pcap::tstamp::{
    pcap_tstamp_type_name_to_val, pcap_tstamp_type_val_to_description, pcap_tstamp_type_val_to_name,
};
use crate::pcap::{
    DumpFormat, Dumper, PCAP_LIB_VERSION, PacketHeader, Savefile, Timeval, TstampPrecision,
    errno_text,
};
use crate::print::{
    IfPrinter, MAXIMUM_SNAPLEN, get_if_printer, lookup_printer, pretty_print_packet,
};
use crate::util_print::{bittok2str_or, localtime, os_string, strftime};
use crate::{S_ERR_HOST_PROGRAM, S_ERR_ND_WRITE_FILE, S_SUCCESS};

/// The short options of a Linux build with libcrypto. tcpdump.c,
/// SHORTOPTS.
#[cfg(not(windows))]
const SHORTOPTS: &str = "aAbB:c:C:dDeE:fF:gG:hHi:Ij:JKlLm:M:nNOpqQ:r:s:StT:uUvV:w:W:xXy:Yz:Z:#";
/// Windows has neither fork nor vfork, so tcpdump.c leaves out z_FLAG.
#[cfg(windows)]
const SHORTOPTS: &str = "aAbB:c:C:dDeE:fF:gG:hHi:Ij:JKlLm:M:nNOpqQ:r:s:StT:uUvV:w:W:xXy:YZ:#";

/// tcpdump.c, z_FLAG_USAGE.
const Z_FLAG_USAGE: &str = if cfg!(windows) {
    ""
} else {
    "[ -z postrotate-command ] "
};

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
    /// `-V`, a file with the names of the files to read.
    vfile: Option<OsString>,
    /// `--count`.
    count_mode: bool,
    /// `-w`.
    wfile: Option<OsString>,
    /// `-U`, which flushes the dump file after every packet.
    uflag: bool,
    /// `-C`, the size in bytes after which a new dump file starts.
    cflag: i64,
    /// `-G`, the seconds after which a new dump file starts.
    gflag: i32,
    /// The time of the option `-G`.
    gflag_time: i64,
    /// `-W`, the number of dump files that `-C` cycles through, or that
    /// `-G` makes before the run ends.
    wflag: i32,
    /// `--print`, which prints the packets that go to the dump file.
    print: bool,
    /// The words that make the filter expression.
    expression: Vec<OsString>,
    /// `-d`, the number of times it is given.
    dflag: u32,
    /// `-D`, which lists the interfaces.
    dflag_devices: bool,
    /// `-F`, the file with the filter expression.
    infile: Option<OsString>,
    /// Cleared by `-O`, which turns the optimizer of the filter off.
    optimize: bool,
    /// `-s`, 0 when it is not given.
    snaplen: u32,
    /// `-y`, the link-layer type for `-d` without a capture file.
    yflag_dlt: Option<u32>,
    /// `-i`, the interface to capture from.
    device: Option<OsString>,
    /// `-p`, which leaves the interface out of promiscuous mode.
    pflag: bool,
    /// `-I`, which puts the interface in monitor mode.
    monitor_mode: bool,
    /// `-B`, the size of the capture buffer in bytes, 0 when it is not
    /// given.
    buffer_size: i32,
    /// `--immediate-mode`.
    immediate_mode: bool,
    /// The capture timeout in milliseconds. tcpdump.c, timeout.
    timeout: i32,
    /// `-l`, which writes every packet out at once.
    lflag: bool,
    /// `-L`, which lists the link-layer types of the interface.
    list_dlts: bool,
    /// The time stamp type of `-j`. tcpdump.c, jflag.
    jflag: Option<i32>,
    /// `-J`, which lists the time stamp types of the interface.
    list_tstamp_types: bool,
    /// The direction of `-Q`, a `pcap_direction_t`. tcpdump.c, Qflag.
    direction: Option<i32>,
    /// The command of `-z` for each dump file that rotation closes.
    zflag: Option<OsString>,
    /// `-Z`, the user that a program run as root becomes. tcpdump for
    /// Windows takes the option and does nothing with it.
    #[cfg_attr(windows, allow(dead_code))]
    username: Option<OsString>,
}

/// The link type in the line about a file being read, by name when libpcap
/// knows it. tcpdump.c, main.
fn link_type_text(dlt: u32) -> String {
    match pcap_datalink_val_to_name(dlt) {
        Some(name) => format!(
            ", link-type {name} ({})",
            pcap_datalink_val_to_description_or_dlt(dlt)
        ),
        None => format!(", link-type {dlt}"),
    }
}

/// The version of the original that the port follows. config.h,
/// PACKAGE_VERSION.
const PACKAGE_VERSION: &str = "4.99.7";

// pcap/pcap.h, pcap_direction_t.
const PCAP_D_INOUT: i32 = 0;
const PCAP_D_IN: i32 = 1;
const PCAP_D_OUT: i32 = 2;

/// tcpdump.c, print_version. The port has no libsmi and no sanitizer. Its
/// cryptography is its own, so no version of OpenSSL follows.
fn version_text(program: &str) -> String {
    format!(
        "{program} version {PACKAGE_VERSION}\n{}\n\
         {}-bit build, {}-bit time_t\n",
        pcap_lib_version(),
        usize::BITS,
        i64::BITS
    )
}

/// pcap_lib_version. The libpcap of the system that the capture loads
/// names itself. The own capture on Linux and a system without libpcap name
/// the libpcap that the port follows.
fn pcap_lib_version() -> String {
    tcpdump_capture::lib_version().unwrap_or_else(|_| PCAP_LIB_VERSION.to_owned())
}

/// tcpdump.c, print_usage, for the options of SHORTOPTS. The port has no
/// libsmi and no remote capture.
fn usage_text(program: &str) -> String {
    format!(
        "{}Usage: {program} [-AbdDefghHIJKlLnNOpqStuUvxX#] [ -B size ] [ -c count ] [--count]\n\
         \t\t[ -C file_size ] [ -E algo:secret ] [ -F file ] [ -G seconds ]\n\
         \t\t[ -i interface ] [ --immediate-mode ] [ -j tstamptype ]\n\
         \t\t[ -M secret ] [ --number ] [ --print ] [ -Q in|out|inout ]\n\
         \t\t[ -r file ] [ -s snaplen ] [ -T type ] [ --version ]\n\
         \t\t[ -V file ] [ -w file ] [ -W filecount ] [ -y datalinktype ]\n\
         \t\t[ --time-stamp-precision precision ] [ --micro ] [ --nano ]\n\
         \t\t{Z_FLAG_USAGE}[ -Z user ] [ expression ]\n",
        version_text(program)
    )
}

/// The line of `--fp-type`, which shows how the program computes with
/// floats. fptype.c, float_type_check.
fn float_type_check(bits: u32) -> String {
    let f = f32::from_bits(bits);
    // The C code computes in float and prints the result as a double.
    format!("{:.3}\n", f64::from(f * 8.0 / 1_000_000.0))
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

/// `strtol` of glibc for a base of 0, 8, 10 or 16. Gives the value and
/// whether the whole text is a number. Base 0 takes `0x` for hexadecimal and
/// a leading `0` for octal.
fn strtol(text: &str, base: u32) -> (i64, bool) {
    let rest = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, rest) = match rest.as_bytes().first() {
        Some(b'-') => (true, rest.get(1..).unwrap_or_default()),
        Some(b'+') => (false, rest.get(1..).unwrap_or_default()),
        _ => (false, rest),
    };
    let is_hex = |r: &str| {
        r.len() > 2
            && (r.starts_with("0x") || r.starts_with("0X"))
            && r.as_bytes().get(2).is_some_and(u8::is_ascii_hexdigit)
    };
    let (base, digits) = match base {
        0 | 16 if is_hex(rest) => (16, rest.get(2..).unwrap_or_default()),
        0 if rest.starts_with('0') => (8, rest),
        0 => (10, rest),
        base => (base, rest),
    };
    let mut value: i64 = 0;
    let mut count = 0;
    for digit in digits.chars().map_while(|c| c.to_digit(base)) {
        let digit = i64::from(digit);
        // strtol stops at the limits of a long.
        value = if negative {
            value.saturating_mul(i64::from(base)).saturating_sub(digit)
        } else {
            value.saturating_mul(i64::from(base)).saturating_add(digit)
        };
        count += 1;
    }
    (value, count > 0 && count == digits.len())
}

/// `atoi` of glibc, which is `strtol` in base 10 cut to an `int`.
fn atoi(text: &OsStr) -> i32 {
    // The cast of C keeps the low 32 bits.
    strtol(&text.to_string_lossy(), 10).0 as i32
}

/// The filter expression from the words after the options, joined with
/// spaces. tcpdump.c, copy_argv.
fn copy_argv(words: &[OsString]) -> Vec<u8> {
    let mut buf = Vec::new();
    for (i, word) in words.iter().enumerate() {
        if i > 0 {
            buf.push(b' ');
        }
        buf.extend_from_slice(word.to_string_lossy().as_bytes());
    }
    buf
}

/// The file of `-V`, `-` being the standard input. tcpdump.c, main.
fn open_file_list(name: &OsStr) -> Result<Box<dyn BufRead>, String> {
    if name == "-" {
        return Ok(Box::new(io::stdin().lock()));
    }
    match File::open(name) {
        Ok(file) => Ok(Box::new(BufReader::new(file))),
        Err(e) => Err(format!("Unable to open file: {}", errno_text(&e))),
    }
}

/// The next name in the file of `-V`. tcpdump.c, get_next_file reads it
/// with fgets, which stops after a line break or PATH_MAX - 1 bytes, and
/// removes the line break. The name ends at the first NUL byte, as the C
/// string does.
fn get_next_file(list: &mut dyn BufRead) -> Option<OsString> {
    let mut line = Vec::new();
    let read = list.take(PATH_MAX as u64 - 1).read_until(b'\n', &mut line);
    if read.is_err() || line.is_empty() {
        return None;
    }
    if let Some(nul) = line.iter().position(|&b| b == 0) {
        line.truncate(nul);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
        // fopen opens the file in text mode, which on Windows turns a CR LF
        // pair into a line break.
        if cfg!(windows) && line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    Some(os_string(line))
}

/// The filter expression from the file of `-F`, with every comment from
/// `#` to the end of the line turned into spaces. The expression ends at
/// the first NUL byte, as the C string does. tcpdump.c, read_infile.
fn read_infile(name: &OsStr) -> Result<Vec<u8>, String> {
    let shown = name.to_string_lossy();
    let file =
        std::fs::File::open(name).map_err(|e| format!("can't open {shown}: {}", errno_text(&e)))?;
    let size = file
        .metadata()
        .map_err(|e| format!("can't stat {shown}: {}", errno_text(&e)))?
        .len();
    if size > i32::MAX as u64 {
        return Err(format!("{shown} is too large"));
    }
    // The C code reads as many bytes as fstat gives, and no more.
    let mut buf = Vec::new();
    file.take(size)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {shown}: {}", errno_text(&e)))?;
    if buf.len() as u64 != size {
        return Err(format!("short read {shown} ({} != {size})", buf.len()));
    }
    let mut in_comment = false;
    for byte in &mut buf {
        if *byte == b'#' {
            in_comment = true;
        }
        if in_comment {
            if *byte == b'\n' {
                in_comment = false;
            } else {
                *byte = b' ';
            }
        }
    }
    if let Some(end) = buf.iter().position(|&b| b == 0) {
        buf.truncate(end);
    }
    Ok(buf)
}

enum SizeError {
    Invalid,
    TooLarge,
}

/// The argument of `-C`, a number for `strtoll` in base 10 and an optional
/// unit letter. Without the letter the unit is 1,000,000 bytes.
/// tcpdump.c, main.
fn file_size(text: &str) -> Result<i64, SizeError> {
    let rest = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, rest) = match rest.as_bytes().first() {
        Some(b'-') => (true, rest.get(1..).unwrap_or_default()),
        Some(b'+') => (false, rest.get(1..).unwrap_or_default()),
        _ => (false, rest),
    };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = rest.split_at(digits);
    if number.is_empty() {
        return Err(SizeError::Invalid);
    }
    // strtoll sets errno on overflow, and a negative or zero size is
    // refused, so only a positive number in range goes on.
    let size: i64 = match number.parse() {
        Ok(size) if !negative && size > 0 => size,
        _ => return Err(SizeError::Invalid),
    };
    let mult: i64 = match unit {
        "" => 1_000_000,
        "k" | "K" => 1024,
        "m" | "M" => 1024 * 1024,
        "g" | "G" => 1024 * 1024 * 1024,
        _ => return Err(SizeError::Invalid),
    };
    size.checked_mul(mult).ok_or(SizeError::TooLarge)
}

/// The number of digits that the file numbers of `-W` take.
/// tcpdump.c, getWflagChars.
fn wflag_chars(wflag: i32) -> usize {
    let mut x = wflag - 1;
    let mut c = 0;
    while x > 0 {
        c += 1;
        x /= 10;
    }
    c
}

/// PATH_MAX of Linux.
const PATH_MAX: usize = 4096;

/// Why writing the dump files stopped the run.
#[derive(Debug, PartialEq)]
enum Stop {
    /// A message for `error` of tcpdump.c.
    Error(String),
    /// `-G` has made as many files as `-W` allows.
    FileLimit,
}

impl From<String> for Stop {
    fn from(message: String) -> Stop {
        Stop::Error(message)
    }
}

/// `time(NULL)`.
fn now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_secs()).map_or(i64::MIN, |s| -s),
    }
}

/// The name of a dump file. With `-G` the name of `-w` goes through
/// `strftime` for the time of the file, and with a count or a width the
/// number of the file follows. tcpdump.c, MakeFilename.
fn make_filename(
    name: &OsStr,
    gflag_time: Option<i64>,
    cnt: i32,
    max_chars: usize,
) -> Result<OsString, Stop> {
    if name.is_empty() {
        return Err(Stop::Error(
            "an empty string is not a valid file name".into(),
        ));
    }
    let mut buffer: OsString = match gflag_time {
        Some(time) => {
            let tm =
                localtime(time).ok_or_else(|| Stop::Error("MakeFilename: localtime".into()))?;
            // strftime returns 0 when the text and its NUL do not fit in
            // PATH_MAX bytes, and for an empty text.
            let text = strftime(name.as_encoded_bytes(), &tm, PATH_MAX)
                .filter(|text| !text.is_empty())
                .ok_or_else(|| Stop::Error("MakeFilename: strftime".into()))?;
            os_string(text)
        }
        None => name.to_owned(),
    };
    if cnt != 0 || max_chars != 0 {
        buffer.push(format!("{cnt:0max_chars$}"));
        if buffer.as_encoded_bytes().len() > PATH_MAX {
            return Err(Stop::Error(format!(
                "too many output files or filename is too long (> {PATH_MAX})"
            )));
        }
    }
    Ok(buffer)
}

/// The message when the command of `-z` cannot start. The original prints
/// it from the child process. tcpdump.c, compress_savefile.
fn compress_error(zflag: &OsStr, filename: &OsStr, e: &io::Error) -> Vec<u8> {
    let zflag = zflag.to_string_lossy();
    let filename = filename.to_string_lossy();
    let text = errno_text(e);
    format!("compress_savefile: execlp({zflag}, {filename}) failed: {text}\n").into_bytes()
}

/// The dump files of `-w` with the rotation of `-C`, `-G` and `-W`, the
/// `dump_info` of tcpdump.c.
struct DumpFiles {
    /// The name of `-w`.
    name: OsString,
    format: DumpFormat,
    cflag: i64,
    /// The number of the file being written.
    cflag_count: i32,
    gflag: i32,
    /// The number of files that `-G` has started.
    gflag_count: i32,
    /// The time the current file of `-G` started.
    gflag_time: i64,
    wflag: i32,
    /// `time(NULL)`, which the tests replace.
    now: fn() -> i64,
    /// `None` only while one file is closed and the next one opens.
    dumper: Option<Dumper>,
    /// The name of the current file.
    current: OsString,
    zflag: Option<OsString>,
    /// The commands of `-z` that may still run.
    children: Vec<Child>,
}

impl DumpFiles {
    /// Opens the first dump file. tcpdump.c, main.
    fn open(
        request: &Request,
        format: DumpFormat,
        out: &mut dyn Write,
        now: fn() -> i64,
    ) -> Result<Self, Stop> {
        let mut files = DumpFiles {
            name: request.wfile.clone().unwrap_or_default(),
            format,
            cflag: request.cflag,
            cflag_count: 0,
            gflag: request.gflag,
            gflag_count: 0,
            gflag_time: request.gflag_time,
            wflag: request.wflag,
            now,
            dumper: None,
            current: OsString::new(),
            zflag: request.zflag.clone(),
            children: Vec::new(),
        };
        files.start(out)?;
        Ok(files)
    }

    /// Opens the file of the current count. The files are numbered only
    /// with -C.
    fn start(&mut self, out: &mut dyn Write) -> Result<(), Stop> {
        let width = if self.cflag != 0 {
            wflag_chars(self.wflag)
        } else {
            0
        };
        let gflag_time = (self.gflag != 0).then_some(self.gflag_time);
        let name = make_filename(&self.name, gflag_time, self.cflag_count, width)?;
        self.dumper = Some(Dumper::open(&name, &self.format, out)?);
        self.current = name;
        Ok(())
    }

    fn close(&mut self, out: &mut dyn Write) {
        if let Some(dumper) = self.dumper.take() {
            dumper.close(out);
        }
    }

    /// Closes the current file for rotation and starts the command of `-z`
    /// on it without waiting for it. tcpdump.c, compress_savefile.
    fn rotate_out(&mut self, out: &mut dyn Write) {
        self.close(out);
        let Some(zflag) = &self.zflag else {
            return;
        };
        // The original collects the ended commands on SIGCHLD in
        // child_cleanup. The port collects them at the next rotation.
        self.children
            .retain_mut(|child| matches!(child.try_wait(), Ok(None)));
        let mut command = Command::new(zflag);
        command.arg(&self.current);
        #[cfg(unix)]
        tcpdump_sys::lowest_priority(&mut command);
        match command.spawn() {
            Ok(child) => self.children.push(child),
            Err(e) => {
                let _ = io::stderr().write_all(&compress_error(zflag, &self.current, &e));
            }
        }
    }

    /// Writes a packet, after starting the next file when `-G` seconds
    /// have passed or the current file has grown past the size of `-C`.
    /// The last packet of a file can take it past that size.
    /// tcpdump.c, dump_packet_and_trunc.
    fn dump(&mut self, out: &mut dyn Write, h: &PacketHeader, sp: &[u8]) -> Result<(), Stop> {
        if self.gflag != 0 {
            let t = (self.now)();
            if t.saturating_sub(self.gflag_time) >= i64::from(self.gflag) {
                self.gflag_time = t;
                self.gflag_count = self.gflag_count.wrapping_add(1);
                self.rotate_out(out);
                if self.cflag == 0 && self.wflag > 0 && self.gflag_count >= self.wflag {
                    return Err(Stop::FileLimit);
                }
                self.cflag_count = 0;
                self.start(out)?;
            }
        }
        let full = match &self.dumper {
            Some(dumper) if self.cflag != 0 => match dumper.position() {
                Some(size) => size > self.cflag as u64,
                None => return Err(Stop::Error("ftell fails on output file".into())),
            },
            _ => false,
        };
        if full {
            self.rotate_out(out);
            self.cflag_count += 1;
            if self.wflag > 0 && self.cflag_count >= self.wflag {
                self.cflag_count = 0;
            }
            self.start(out)?;
        }
        if let Some(dumper) = &mut self.dumper {
            dumper.dump(out, h, sp);
        }
        Ok(())
    }

    fn flush(&mut self, out: &mut dyn Write) {
        if let Some(dumper) = &mut self.dumper {
            dumper.flush(out);
        }
    }
}

/// print.c, ndo_printf. A failed write ends the run.
fn write_failed(err: &mut dyn Write, program: &str, e: &io::Error) -> Exit {
    let message = format!("Unable to write output: {}", errno_text(e));
    let _ = error(err, program, &message);
    Exit(S_ERR_ND_WRITE_FILE)
}

/// Writes a message after the name of the program and ends the run with
/// status 1. tcpdump.c, error.
fn error(err: &mut dyn Write, program: &str, message: &str) -> Exit {
    let _ = err.write_all(&raw_message(&format!("{program}: {message}\n")));
    Exit(S_ERR_HOST_PROGRAM)
}

/// The name of `-i` as the bytes of the command line, and as the text that
/// the messages about it contain, when the name is not UTF-8.
static RAW_DEVICE: std::sync::OnceLock<(String, Vec<u8>)> = std::sync::OnceLock::new();

/// Keeps the bytes of the name of `-i` for the messages about it.
fn keep_raw_device(device: &[u8]) {
    if std::str::from_utf8(device).is_err() {
        let _ = RAW_DEVICE.set((
            String::from_utf8_lossy(device).into_owned(),
            device.to_vec(),
        ));
    }
}

/// A message with the name of `-i` as the original prints it, which is the
/// bytes of the command line. The messages are text, so they contain the
/// name with its bytes that are not UTF-8 replaced.
fn raw_message(message: &str) -> Vec<u8> {
    let Some((text, raw)) = RAW_DEVICE.get() else {
        return message.as_bytes().to_vec();
    };
    let mut parts = message.split(text.as_str());
    let mut out = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        out.extend_from_slice(raw);
        out.extend_from_slice(part.as_bytes());
    }
    out
}

/// Makes the process the user of `-Z`. A build without libcap-ng and
/// without a chroot directory, the default. tcpdump.c, droproot.
#[cfg(unix)]
fn droproot(username: &OsStr, err: &mut dyn Write, program: &str) -> Result<(), Exit> {
    use std::os::unix::ffi::OsStrExt;
    let name = username.as_bytes();
    // `%.32s` keeps at most 32 bytes of the name.
    let short = name.get(..32).unwrap_or(name);
    let Some(user) = tcpdump_sys::find_user(name) else {
        let line = [b"Couldn't find user '", short, b"'"].concat();
        return Err(error_bytes(err, program, &line));
    };
    match tcpdump_sys::become_user(&user) {
        Ok(()) => {
            let _ = err.write_all(&[b"dropped privs to ", name, b"\n"].concat());
            Ok(())
        }
        Err(text) => {
            let ids = format!("' uid={} gid={}: {text}", user.uid, user.gid);
            let line = [b"Couldn't change to '", short, ids.as_bytes()].concat();
            Err(error_bytes(err, program, &line))
        }
    }
}

/// `error` for a message that may not be UTF-8, such as a user name.
#[cfg(unix)]
fn error_bytes(err: &mut dyn Write, program: &str, message: &[u8]) -> Exit {
    let _ = err.write_all(&[program.as_bytes(), b": ", message, b"\n"].concat());
    Exit(S_ERR_HOST_PROGRAM)
}

/// Writes a warning after the name of the program. tcpdump.c, warning.
fn warning(err: &mut dyn Write, program: &str, message: &str) {
    let _ = err.write_all(&raw_message(&format!("{program}: WARNING: {message}\n")));
}

/// Writes a message of a printer after the name of the program. print.c,
/// ndo_error and ndo_warning, which add a line break when the message has
/// none at its end.
fn nd_message(err: &mut dyn Write, program: &str, prefix: &[u8], message: &[u8]) {
    let newline: &[u8] = if message.ends_with(b"\n") { b"" } else { b"\n" };
    let line = [program.as_bytes(), b": ", prefix, message, newline].concat();
    let _ = err.write_all(&line);
}

/// tcpdump.c, status_flags.
const STATUS_FLAGS: &[(u32, &str)] = &[
    (PCAP_IF_UP, "Up"),
    (PCAP_IF_RUNNING, "Running"),
    (PCAP_IF_LOOPBACK, "Loopback"),
    (PCAP_IF_WIRELESS, "Wireless"),
];

/// The line of `-D` for the interface with the number `n`, from 1.
/// tcpdump.c, show_devices_and_exit.
fn device_line(n: usize, dev: &Device) -> Vec<u8> {
    let mut line = format!("{n}.").into_bytes();
    line.extend_from_slice(&dev.name);
    if let Some(description) = &dev.description {
        line.extend_from_slice(b" (");
        line.extend_from_slice(description);
        line.push(b')');
    }
    if dev.flags != 0 {
        let wireless = dev.flags & PCAP_IF_WIRELESS != 0;
        let status = match (dev.flags & PCAP_IF_CONNECTION_STATUS, wireless) {
            (PCAP_IF_CONNECTION_STATUS_UNKNOWN, true) => ", Association status unknown",
            (PCAP_IF_CONNECTION_STATUS_CONNECTED, true) => ", Associated",
            (PCAP_IF_CONNECTION_STATUS_DISCONNECTED, true) => ", Not associated",
            (PCAP_IF_CONNECTION_STATUS_UNKNOWN, false) => ", Connection status unknown",
            (PCAP_IF_CONNECTION_STATUS_CONNECTED, false) => ", Connected",
            (PCAP_IF_CONNECTION_STATUS_DISCONNECTED, false) => ", Disconnected",
            _ => "",
        };
        let flags = bittok2str_or(STATUS_FLAGS, dev.flags, "none");
        line.extend_from_slice(format!(" [{flags}{status}]").as_bytes());
    }
    line.push(b'\n');
    line
}

/// `-D`, the interfaces that libpcap can capture from.
fn show_devices_and_exit(out: &mut dyn Write, err: &mut dyn Write, program: &str) -> Exit {
    let devices = match find_all_devices() {
        Ok(devices) => devices,
        Err(message) => return error(err, program, &message),
    };
    // printf of the original ignores errors.
    for (i, dev) in devices.iter().enumerate() {
        let _ = out.write_all(&device_line(i + 1, dev));
    }
    Exit(S_SUCCESS)
}

impl Request {
    /// The settings before the options, with the words of the filter.
    fn new(expression: Vec<OsString>) -> Request {
        Request {
            cnt: -1,
            rfile: None,
            vfile: None,
            count_mode: false,
            wfile: None,
            uflag: false,
            cflag: 0,
            gflag: 0,
            gflag_time: 0,
            wflag: 0,
            print: false,
            expression,
            dflag: 0,
            dflag_devices: false,
            infile: None,
            optimize: true,
            snaplen: 0,
            yflag_dlt: None,
            device: None,
            pflag: false,
            monitor_mode: false,
            buffer_size: 0,
            immediate_mode: false,
            timeout: 1000,
            lflag: false,
            list_dlts: false,
            jflag: None,
            list_tstamp_types: false,
            direction: None,
            zflag: None,
            username: None,
        }
    }
}

/// Why an option ends the run.
enum Refusal {
    /// A message for `error` of tcpdump.c.
    Message(String),
    /// The option has done its work or printed its own message.
    Exit(Exit),
}

impl From<String> for Refusal {
    fn from(message: String) -> Refusal {
        Refusal::Message(message)
    }
}

/// The message about a bad argument of an option.
fn invalid(what: &str, value: &OsStr) -> String {
    format!("invalid {what} {}", value.to_string_lossy())
}

/// The number of an option that takes only numbers above zero.
fn positive(number: i32, what: &str, value: &OsStr) -> Result<i32, String> {
    if number > 0 {
        Ok(number)
    } else {
        Err(invalid(what, value))
    }
}

/// The argument of `-C`.
fn cflag_size(value: &OsStr) -> Result<i64, String> {
    let text = value.to_string_lossy();
    file_size(&text).map_err(|e| match e {
        SizeError::Invalid => invalid("file size", value),
        SizeError::TooLarge => format!("file size {text} is too large"),
    })
}

/// The argument of `-Q`.
fn capture_direction(value: &OsStr) -> Result<i32, String> {
    let text = value.to_string_lossy();
    match text.to_ascii_lowercase().as_str() {
        "inout" => Ok(PCAP_D_INOUT),
        "in" => Ok(PCAP_D_IN),
        "out" => Ok(PCAP_D_OUT),
        _ => Err(format!("unknown capture direction '{text}'")),
    }
}

/// The argument of `-s`.
fn snapshot_length(value: &OsStr) -> Result<u32, String> {
    let text = value.to_string_lossy();
    let (number, whole) = strtol(&text, 0);
    // The cast of C to an int.
    match u32::try_from(number as i32) {
        Ok(snaplen) if whole && snaplen <= MAXIMUM_SNAPLEN => Ok(snaplen),
        _ => Err(format!(
            "invalid snaplen {text} (must be >= 0 and <= {MAXIMUM_SNAPLEN})"
        )),
    }
}

/// The argument of `-T`.
fn packet_type(value: &OsStr) -> Result<PacketType, String> {
    let name = value.to_string_lossy();
    PACKET_TYPES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(&name))
        .map(|&(_, packettype)| packettype)
        .ok_or_else(|| format!("unknown packet type '{name}'"))
}

/// The argument of `--time-stamp-precision`. tcpdump.c,
/// tstamp_precision_from_string compares only the start.
fn tstamp_precision(value: &OsStr) -> Result<TstampPrecision, String> {
    let text = value.to_string_lossy();
    if text.starts_with("nano") {
        Ok(TstampPrecision::Nano)
    } else if text.starts_with("micro") {
        Ok(TstampPrecision::Micro)
    } else {
        Err("unsupported time stamp precision".to_owned())
    }
}

/// Applies an option with a letter, a case of the switch in main of
/// tcpdump.c.
fn apply_letter(
    letter: char,
    value: OsString,
    request: &mut Request,
    ndo: &mut Netdissect,
    err: &mut dyn Write,
    program: &str,
) -> Result<(), Refusal> {
    match letter {
        'a' => {}
        'A' => ndo.aflag += 1,
        'b' => ndo.bflag += 1,
        'B' => {
            // The product of C overflows the same way.
            let size = atoi(&value).wrapping_mul(1024);
            request.buffer_size = positive(size, "packet buffer size", &value)?;
        }
        'c' => request.cnt = positive(atoi(&value), "packet count", &value)?,
        'C' => request.cflag = cflag_size(&value)?,
        'd' => request.dflag += 1,
        'D' => request.dflag_devices = true,
        'e' => ndo.eflag += 1,
        'E' => ndo.espsecret = Some(value.as_encoded_bytes().to_vec()),
        'f' => ndo.fflag += 1,
        'F' => request.infile = Some(value),
        'g' => ndo.gflag += 1,
        'G' => {
            request.gflag = atoi(&value);
            if request.gflag < 0 {
                return Err(invalid("number of seconds", &value).into());
            }
            request.gflag_time = now();
        }
        'h' => {
            // exit_tcpdump ignores a failed write of the usage.
            let _ = ndo.out.write_all(usage_text(program).as_bytes());
            return Err(Refusal::Exit(Exit(S_SUCCESS)));
        }
        'H' => ndo.big_hflag += 1,
        'i' => request.device = Some(value),
        'I' => request.monitor_mode = true,
        'j' => {
            let tstamp_type = pcap_tstamp_type_name_to_val(&value.to_string_lossy())
                .ok_or_else(|| invalid("time stamp type", &value))?;
            request.jflag = Some(tstamp_type);
        }
        'J' => request.list_tstamp_types = true,
        'K' => ndo.big_kflag += 1,
        'l' => request.lflag = true,
        'L' => request.list_dlts = true,
        'm' => {
            // The port has no libsmi, like a build of the original without
            // it.
            let module = value.to_string_lossy();
            let _ = writeln!(
                err,
                "{program}: ignoring option '-m {module}' (no libsmi support)"
            );
        }
        // The TCP-MD5 shared secret.
        'M' => ndo.sigsecret = Some(value.as_encoded_bytes().to_vec()),
        'n' => ndo.nflag += 1,
        'N' => ndo.big_nflag += 1,
        'O' => request.optimize = false,
        'p' => request.pflag = true,
        'q' => {
            ndo.qflag += 1;
            ndo.suppress_default_print += 1;
        }
        'Q' => request.direction = Some(capture_direction(&value)?),
        'r' => request.rfile = Some(value),
        's' => request.snaplen = snapshot_length(&value)?,
        'S' => ndo.big_sflag += 1,
        't' => ndo.tflag += 1,
        'T' => ndo.packettype = Some(packet_type(&value)?),
        'u' => ndo.uflag += 1,
        'U' => request.uflag = true,
        'v' => ndo.vflag += 1,
        'V' => request.vfile = Some(value),
        'w' => request.wfile = Some(value),
        'W' => request.wflag = positive(atoi(&value), "number of output files", &value)?,
        'x' => {
            ndo.xflag += 1;
            ndo.suppress_default_print += 1;
        }
        'X' => {
            ndo.big_xflag += 1;
            ndo.suppress_default_print += 1;
        }
        'y' => {
            let dlt = pcap_datalink_name_to_val(&value.to_string_lossy())
                .ok_or_else(|| invalid("data link type", &value))?;
            request.yflag_dlt = Some(dlt);
        }
        'z' => request.zflag = Some(value),
        'Z' => request.username = Some(value),
        '#' => ndo.packet_number = true,
        // `case 'Y'` needs pcap_set_parser_debug, which libpcap has only
        // when built with YYDEBUG, and that is off by default. The default
        // case prints the usage.
        _ => {
            let _ = err.write_all(usage_text(program).as_bytes());
            return Err(Refusal::Exit(Exit(S_ERR_HOST_PROGRAM)));
        }
    }
    Ok(())
}

/// Applies an option that has only a long name. Gives false for the code of
/// a letter.
fn apply_long(
    code: i32,
    value: &OsStr,
    request: &mut Request,
    ndo: &mut Netdissect,
    program: &str,
) -> Result<bool, Refusal> {
    let text = match code {
        OPTION_TSTAMP_PRECISION => {
            ndo.tstamp_precision = tstamp_precision(value)?;
            return Ok(true);
        }
        OPTION_TSTAMP_MICRO => {
            ndo.tstamp_precision = TstampPrecision::Micro;
            return Ok(true);
        }
        OPTION_TSTAMP_NANO => {
            ndo.tstamp_precision = TstampPrecision::Nano;
            return Ok(true);
        }
        OPTION_COUNT => {
            request.count_mode = true;
            return Ok(true);
        }
        OPTION_IMMEDIATE_MODE => {
            request.immediate_mode = true;
            return Ok(true);
        }
        OPTION_PRINT => {
            request.print = true;
            return Ok(true);
        }
        // The seconds of the port are 64 bits wide, like time_t of the
        // Linux builds that made the expected output.
        OPTION_TIME_T_SIZE => format!("{}\n", i64::BITS),
        OPTION_FP_TYPE => float_type_check(0x4e93_312d),
        OPTION_VERSION => version_text(program),
        _ => return Ok(false),
    };
    let _ = ndo.out.write_all(text.as_bytes());
    Err(Refusal::Exit(Exit(S_SUCCESS)))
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
    let mut request = Request::new(parsed.operands);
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
                let _ = err.write_all(usage_text(program).as_bytes());
                return Err(Exit(S_ERR_HOST_PROGRAM));
            }
        };
        let applied = match apply_long(code, &value, &mut request, ndo, program) {
            Ok(false) => {
                let letter = u8::try_from(code).map_or('?', char::from);
                apply_letter(letter, value, &mut request, ndo, err, program)
            }
            done => done.map(|_| ()),
        };
        applied.map_err(|refusal| match refusal {
            Refusal::Message(message) => error(err, program, &message),
            Refusal::Exit(exit) => exit,
        })?;
    }
    check_options(&request, ndo, err, program)?;
    Ok(request)
}

/// The checks of main in tcpdump.c after its switch, in their order.
fn check_options(
    request: &Request,
    ndo: &mut Netdissect,
    err: &mut dyn Write,
    program: &str,
) -> Result<(), Exit> {
    let reads_file = request.rfile.is_some() || request.vfile.is_some();
    let no_wfile = request.wfile.is_none();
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
        (
            request.cflag != 0 && no_wfile,
            "-C cannot be used without -w.",
        ),
        (
            request.gflag != 0 && no_wfile,
            "-G cannot be used without -w.",
        ),
        (
            request.count_mode && !reads_file,
            "--count cannot be used without -r or -V.",
        ),
        (
            request.zflag.is_some() && (no_wfile || (request.cflag == 0 && request.gflag == 0)),
            "-z cannot be used without -w and (-C or -G).",
        ),
    ];
    if let Some((_, message)) = checks.iter().find(|(failed, _)| *failed) {
        return Err(error(err, program, message));
    }
    // tcpdump.c, main lists the interfaces before the remaining checks.
    if request.dflag_devices {
        return Err(show_devices_and_exit(ndo.out, err, program));
    }
    let checks = [
        (
            ndo.tflag > 5,
            "only -t, -tt, -ttt, -tttt and -ttttt are supported",
        ),
        (
            ndo.fflag != 0 && reads_file,
            "-f cannot be used with -V or -r.",
        ),
        (
            request.vfile.is_some() && request.rfile.is_some(),
            "-V and -r are mutually exclusive.",
        ),
    ];
    match checks.iter().find(|(failed, _)| *failed) {
        Some((_, message)) => Err(error(err, program, message)),
        None => Ok(()),
    }
}

/// The `break_loop` flag of the file that is being read, set by Ctrl+C.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Runs on Ctrl+C. tcpdump.c, cleanup deletes the timer of `-v -w` and calls
/// pcap_breakloop.
fn cleanup() {
    INTERRUPTED.store(true, Ordering::SeqCst);
    tcpdump_capture::break_loop();
}

/// Set by the signal of tcpdump.c, SIGNAL_REQ_INFO, until the statistics
/// are printed.
static INFO_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Set by SIGUSR2, SIGNAL_FLUSH_PCAP, until the dump file is flushed.
static FLUSH_REQUESTED: AtomicBool = AtomicBool::new(false);

/// tcpdump.c, requestinfo.
#[cfg(unix)]
fn request_info() {
    INFO_REQUESTED.store(true, Ordering::SeqCst);
    tcpdump_capture::wake();
}

/// tcpdump.c, flushpcap.
#[cfg(unix)]
fn request_flush() {
    FLUSH_REQUESTED.store(true, Ordering::SeqCst);
    tcpdump_capture::wake();
}

/// Where the packets come from.
enum Source {
    File(Savefile),
    Live(Capture),
}

/// What one read of the source gives.
enum Read<'a> {
    Packet(PacketHeader, &'a [u8]),
    /// A packet of a file that the filter rejects.
    Rejected,
    End,
    /// Ctrl+C stopped the reading.
    Break,
    /// A signal asked for something between packets.
    Wake,
    Error(String),
}

impl Source {
    /// The next packet. The filter of a capture runs in the kernel or in the
    /// capture, and the one of a file here, as pcap_offline_read of
    /// savefile.c runs it.
    fn read(&mut self, fcode: &[BpfInsn]) -> Read<'_> {
        match self {
            // pcap_offline_read of savefile.c checks the flag before each
            // packet and clears it.
            Source::File(_) if INTERRUPTED.swap(false, Ordering::SeqCst) => Read::Break,
            Source::File(file) => match file.next_packet() {
                Ok(None) => Read::End,
                Ok(Some((h, data))) if bpf_filter(fcode, data, h.len) == 0 => Read::Rejected,
                Ok(Some((h, data))) => Read::Packet(h, data),
                Err(message) => Read::Error(message),
            },
            Source::Live(capture) => match capture.next_packet() {
                Next::Packet(h, data) => {
                    let h = PacketHeader {
                        ts: Timeval {
                            sec: h.sec,
                            usec: h.frac,
                        },
                        caplen: h.caplen,
                        len: h.len,
                    };
                    Read::Packet(h, data)
                }
                Next::Break => Read::Break,
                Next::Wake => Read::Wake,
                Next::Error(message) => Read::Error(message),
            },
        }
    }

    /// The statistics. tcpdump.c, info, with the verbose layout at the end
    /// of a run, and on one line after the name of the program on request.
    fn info(&self, err: &mut dyn Write, program: Option<&str>, packets_captured: u32) {
        let stats = match self {
            Source::File(_) => Err("Statistics aren't available from savefiles".to_owned()),
            Source::Live(capture) => capture.stats(),
        };
        let _ = match stats {
            Ok(stats) => err.write_all(&info_text(program, packets_captured, &stats)),
            Err(message) => writeln!(err, "pcap_stats: {message}"),
        };
    }
}

/// The text of `-J` for the time stamp types of an interface. tcpdump.c,
/// show_tstamp_types_and_exit.
fn tstamp_types_text(device: &[u8], tstamp_types: &[i32]) -> Vec<u8> {
    let mut text = b"Time stamp types for ".to_vec();
    text.extend_from_slice(device);
    text.extend_from_slice(b" (use option -j to set):\n");
    for &tstamp_type in tstamp_types {
        let line = match pcap_tstamp_type_val_to_name(tstamp_type) {
            Some(type_name) => {
                // A known type always has a description.
                let description = pcap_tstamp_type_val_to_description(tstamp_type);
                format!("  {type_name} ({})\n", description.unwrap_or_default())
            }
            None => format!("  {tstamp_type}\n"),
        };
        text.extend_from_slice(line.as_bytes());
    }
    text
}

/// tcpdump.c, show_tstamp_types_and_exit.
fn show_tstamp_types_and_exit(
    pc: &mut Capture,
    device: &[u8],
    out: &mut dyn Write,
    err: &mut dyn Write,
    program: &str,
) -> Exit {
    let tstamp_types = match pc.list_tstamp_types() {
        Ok(tstamp_types) => tstamp_types,
        Err(message) => return error(err, program, &message),
    };
    if tstamp_types.is_empty() {
        let mut text = b"Time stamp type cannot be set for ".to_vec();
        text.extend_from_slice(device);
        text.push(b'\n');
        let _ = err.write_all(&text);
        return Exit(S_SUCCESS);
    }
    // printf of the original ignores errors.
    let _ = out.write_all(&tstamp_types_text(device, &tstamp_types));
    Exit(S_SUCCESS)
}

/// The name and the description of a link-layer type. tcpdump.c asks
/// libpcap, and so does the port when the capture goes through libpcap.
/// The port's own capture has the names of the libpcap that it follows.
fn dlt_names(pd: &Capture, dlt: i32) -> Option<(String, Option<String>)> {
    if pd.uses_libpcap() {
        return pd
            .datalink_val_to_name(dlt)
            .map(|name| (name, pd.datalink_val_to_description(dlt)));
    }
    let dlt = u32::try_from(dlt).ok()?;
    let name = pcap_datalink_val_to_name(dlt)?;
    Some((
        name.to_owned(),
        pcap_datalink_val_to_description(dlt).map(str::to_owned),
    ))
}

/// The line of `-L` for a link-layer type, with its name and description
/// when libpcap has them. tcpdump.c, show_dlts_and_exit.
fn dlt_line(dlt: i32, names: Option<(String, Option<String>)>) -> String {
    match names {
        Some((name, description)) => {
            // glibc and the C library of Windows print a null string so.
            let description = description.as_deref().unwrap_or("(null)");
            let supported = u32::try_from(dlt).ok().and_then(lookup_printer).is_some();
            let note = if supported {
                ""
            } else {
                " (printing not supported)"
            };
            format!("  {name} ({description}){note}\n")
        }
        None => format!("  DLT {dlt} (printing not supported)\n"),
    }
}

/// tcpdump.c, show_dlts_and_exit. `monitor_mode` is None when the
/// interface has no monitor mode, or else whether `-I` is given.
fn show_dlts_and_exit(
    pc: &Capture,
    device: &[u8],
    monitor_mode: Option<bool>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    program: &str,
) -> Exit {
    let dlts = match pc.list_datalinks() {
        Ok(dlts) if dlts.is_empty() => return error(err, program, "No data link types."),
        Ok(dlts) => dlts,
        Err(message) => return error(err, program, &message),
    };
    let mut text = b"Data link types for ".to_vec();
    text.extend_from_slice(device);
    match monitor_mode {
        Some(true) => text.extend_from_slice(b" when in monitor mode"),
        Some(false) => text.extend_from_slice(b" when not in monitor mode"),
        None => {}
    }
    text.extend_from_slice(b" (use option -y to set):\n");
    for dlt in dlts {
        text.extend_from_slice(dlt_line(dlt, dlt_names(pc, dlt)).as_bytes());
    }
    // printf of the original ignores errors.
    let _ = out.write_all(&text);
    Exit(S_SUCCESS)
}

/// Writes the number of packets so far to the standard error once a second
/// while it changes, until it is dropped. tcpdump.c, main starts a timer for
/// verbose_stats_dump when the packets of a capture only go to a file.
struct StatsTimer {
    count: Arc<AtomicU32>,
    /// Dropping it wakes the thread up to end.
    stop: Option<mpsc::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl StatsTimer {
    fn start() -> StatsTimer {
        let count = Arc::new(AtomicU32::new(0));
        let (stop, done) = mpsc::channel::<()>();
        let shown = Arc::clone(&count);
        let thread = thread::spawn(move || {
            // tcpdump.c, print_packets_captured.
            let mut prev = None;
            while let Err(mpsc::RecvTimeoutError::Timeout) =
                done.recv_timeout(Duration::from_secs(1))
            {
                if INTERRUPTED.load(Ordering::SeqCst) {
                    break;
                }
                let n = shown.load(Ordering::Relaxed);
                if prev != Some(n) {
                    let _ = write!(io::stderr(), "Got {n}\r");
                    prev = Some(n);
                }
            }
        });
        StatsTimer {
            count,
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for StatsTimer {
    /// Ends the thread before the final statistics, like the original
    /// deletes its timer.
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// tcpdump.c, info(1).
fn info_text(program: Option<&str>, packets_captured: u32, stats: &Stats) -> Vec<u8> {
    let plural = |n: u32| if n == 1 { "" } else { "s" };
    let sep = if program.is_some() { ", " } else { "\n" };
    let mut text = program
        .map(|program| format!("{program}: "))
        .unwrap_or_default();
    text.push_str(&format!(
        "{packets_captured} packet{} captured{sep}{} packet{} received by filter{sep}{} packet{} dropped by kernel",
        plural(packets_captured),
        stats.recv,
        plural(stats.recv),
        stats.drop,
        plural(stats.drop),
    ));
    if stats.ifdrop != 0 {
        text.push_str(&format!(
            "{sep}{} packet{} dropped by interface",
            stats.ifdrop,
            plural(stats.ifdrop)
        ));
    }
    text.push('\n');
    text.into_bytes()
}

/// The number that `-i` gives instead of a name, from 1, or None for a
/// name. tcpdump.c, parse_interface_number.
fn parse_interface_number(device: &str) -> Result<Option<i64>, String> {
    let mut device = device;
    // A URL of a remote capture has the number after the host.
    if let Some((_, rest)) = device.split_once(':')
        && let Some(host) = rest.strip_prefix("//")
        && let Some((_, number)) = host.split_once('/')
    {
        device = number;
    }
    match strtol(device, 10) {
        (devnum, true) if devnum <= 0 => Err(format!("Invalid adapter index {device}")),
        (devnum, true) => Ok(Some(devnum)),
        _ => Ok(None),
    }
}

/// The name of the interface with the number `devnum` in the list of `-D`.
/// tcpdump.c, find_interface_by_number.
fn find_interface_by_number(devnum: i64) -> Result<Vec<u8>, String> {
    let devices = find_all_devices()?;
    if devices.is_empty() {
        return Err("no interfaces available for capture".to_owned());
    }
    let found = devices.len();
    let index = usize::try_from(devnum - 1).unwrap_or(usize::MAX);
    match devices.into_iter().nth(index) {
        Some(dev) => Ok(dev.name),
        None => {
            let plural = if found == 1 { "" } else { "s" };
            Err(format!(
                "Invalid adapter index {devnum}: only {found} interface{plural} found"
            ))
        }
    }
}

/// Opens and activates the interface. Gives the handle and whether the
/// interface has a monitor mode, or the message for the caller when there
/// is no such device, so that it can try the name as a number.
/// tcpdump.c, open_interface.
fn open_interface(
    device: &[u8],
    request: &Request,
    ndo: &mut Netdissect,
    err: &mut dyn Write,
    program: &str,
) -> Result<Result<(Capture, bool), String>, Exit> {
    let name = String::from_utf8_lossy(device);
    let mut pc = match Capture::create(device) {
        Ok(pc) => pc,
        Err(ebuf) if ebuf.contains("No such device") => return Ok(Err(ebuf)),
        Err(ebuf) => return Err(error(err, program, &ebuf)),
    };
    if request.list_tstamp_types {
        return Err(show_tstamp_types_and_exit(
            &mut pc, device, ndo.out, err, program,
        ));
    }
    let fail = |pc: &Capture, err: &mut dyn Write, what: &str, status: i32| {
        let message = format!("{name}: {what}: {}", pc.statustostr(status));
        error(err, program, &message)
    };
    let nano = ndo.tstamp_precision == TstampPrecision::Nano;
    // A libpcap without the function gives microseconds.
    let status = match pc.set_tstamp_precision(nano) {
        Ok(status) => status,
        Err(_) if !nano => 0,
        Err(message) => return Err(error(err, program, &message)),
    };
    if status != 0 {
        let what = if nano { "nano" } else { "micro" };
        return Err(fail(
            &pc,
            err,
            &format!("Can't set {what}second time stamp precision"),
            status,
        ));
    }
    if request.immediate_mode {
        let status = pc.set_immediate_mode(true);
        if status != 0 {
            return Err(fail(&pc, err, "Can't set immediate mode", status));
        }
    }
    let supports_monitor_mode = pc.can_set_rfmon() == 1;
    if request.snaplen != 0 {
        // The snapshot length is at most MAXIMUM_SNAPLEN, so it fits.
        let status = pc.set_snaplen(i32::try_from(request.snaplen).unwrap_or(i32::MAX));
        if status != 0 {
            return Err(fail(&pc, err, "Can't set snapshot length", status));
        }
    }
    let status = pc.set_promisc(!request.pflag);
    if status != 0 {
        return Err(fail(&pc, err, "Can't set promiscuous mode", status));
    }
    if request.monitor_mode {
        let status = pc.set_rfmon(true);
        if status != 0 {
            return Err(fail(&pc, err, "Can't set monitor mode", status));
        }
    }
    let status = pc.set_timeout(request.timeout);
    if status != 0 {
        return Err(fail(&pc, err, "pcap_set_timeout failed", status));
    }
    if request.buffer_size != 0 {
        let status = pc.set_buffer_size(request.buffer_size);
        if status != 0 {
            return Err(fail(&pc, err, "Can't set buffer size", status));
        }
    }
    if let Some(tstamp_type) = request.jflag {
        let status = match pc.set_tstamp_type(tstamp_type) {
            Ok(status) => status,
            Err(message) => return Err(error(err, program, &message)),
        };
        if status < 0 {
            return Err(fail(&pc, err, "Can't set time stamp type", status));
        } else if status > 0 {
            // The name is known, since -j takes only names of the table.
            let type_name = pcap_tstamp_type_val_to_name(tstamp_type).unwrap_or_default();
            let message = format!(
                "When trying to set timestamp type '{type_name}' on {name}: {}",
                pc.statustostr(status)
            );
            warning(err, program, &message);
        }
    }
    let status = pc.activate();
    if status < 0 {
        let cp = pc.geterr();
        let text = pc.statustostr(status);
        return Err(match status {
            PCAP_ERROR => error(err, program, &format!("{name}: {cp}")),
            PCAP_ERROR_NO_SUCH_DEVICE => return Ok(Err(format!("{name}: {text}\n({cp})"))),
            PCAP_ERROR_PERM_DENIED | PCAP_ERROR_CAPTURE_NOTSUP if !cp.is_empty() => {
                error(err, program, &format!("{name}: {text}\n({cp})"))
            }
            _ => error(err, program, &format!("{name}: {text}")),
        });
    } else if status > 0 {
        let cp = pc.geterr();
        let text = pc.statustostr(status);
        match status {
            PCAP_WARNING => warning(err, program, &cp),
            PCAP_WARNING_PROMISC_NOTSUP if !cp.is_empty() => {
                warning(err, program, &format!("{name}: {text}\n({cp})"));
            }
            _ => warning(err, program, &format!("{name}: {text}")),
        }
    }
    if let Some(direction) = request.direction
        && pc.setdirection(direction) != 0
    {
        let message = format!("{name}: pcap_setdirection() failed: {}", pc.geterr());
        return Err(error(err, program, &message));
    }
    Ok(Ok((pc, supports_monitor_mode)))
}

/// What [`open_live`] gives.
type Live = (Capture, Vec<u8>, u32, (u32, u32));

/// Opens the interface of `-i`, or the first one of `-D` without `-i`, and
/// sets it up. Gives the handle, the name, the snapshot length, and the
/// network and the netmask with `-f`.
/// tcpdump.c, main.
fn open_live(
    request: &Request,
    ndo: &mut Netdissect,
    err: &mut dyn Write,
    program: &str,
) -> Result<Live, Exit> {
    let mut device = match &request.device {
        // The name as the bytes of the command line, which need not be
        // UTF-8 on a Unix.
        Some(device) => {
            keep_raw_device(device.as_encoded_bytes());
            device.as_encoded_bytes().to_vec()
        }
        None => {
            let devices = find_all_devices().map_err(|ebuf| error(err, program, &ebuf))?;
            match devices.into_iter().next() {
                Some(dev) => dev.name,
                None => return Err(error(err, program, "no interfaces available for capture")),
            }
        }
    };
    let (mut pd, supports_monitor_mode) = match open_interface(&device, request, ndo, err, program)?
    {
        Ok(pd) => pd,
        Err(ebuf) => {
            let devnum = parse_interface_number(&String::from_utf8_lossy(&device))
                .map_err(|message| error(err, program, &message))?;
            let Some(devnum) = devnum else {
                return Err(error(err, program, &ebuf));
            };
            device = find_interface_by_number(devnum)
                .map_err(|message| error(err, program, &message))?;
            open_interface(&device, request, ndo, err, program)?
                .map_err(|ebuf| error(err, program, &ebuf))?
        }
    };
    // tcpdump.c, main gives a set-user-ID program back to its user once
    // the device is open.
    #[cfg(unix)]
    if !tcpdump_sys::drop_set_ids() {
        let _ = err.write_all(b"Warning: setgid/setuid failed !\n");
    }
    let name = String::from_utf8_lossy(&device).into_owned();
    if request.list_dlts {
        let monitor_mode = supports_monitor_mode.then_some(request.monitor_mode);
        return Err(show_dlts_and_exit(
            &pd,
            &device,
            monitor_mode,
            ndo.out,
            err,
            program,
        ));
    }
    if let Some(dlt) = request.yflag_dlt {
        let dlt = i32::try_from(dlt).unwrap_or(-1);
        let own_name = u32::try_from(dlt).ok().and_then(pcap_datalink_val_to_name);
        if pd.set_datalink(dlt, own_name) < 0 {
            return Err(error(err, program, &pd.geterr()));
        }
        let dlt_name = dlt_names(&pd, dlt).map(|names| names.0);
        let _ = writeln!(
            err,
            "{program}: data link type {}",
            dlt_name.as_deref().unwrap_or("(null)")
        );
    } else if name == "any" {
        // The result is ignored, as in the original.
        let _ = pd.set_datalink(DLT_LINUX_SLL2 as i32, None);
    }
    let snapshot = u32::try_from(pd.snapshot()).unwrap_or(0);
    let mut snaplen = request.snaplen;
    if snaplen < snapshot {
        if snaplen != 0 {
            let message = format!("snaplen raised from {} to {snapshot}", snaplen);
            warning(err, program, &message);
        }
        snaplen = snapshot;
    } else if snaplen > snapshot {
        let message = format!("snaplen lowered from {} to {snapshot}", snaplen);
        warning(err, program, &message);
        snaplen = snapshot;
    }
    let mut net = (0, 0);
    if ndo.fflag != 0 {
        match pd.lookupnet(&device) {
            Ok(found) => net = found,
            Err(ebuf) => warning(err, program, &format!("foreign (-f) flag used but: {ebuf}")),
        }
    }
    Ok((pd, device, snaplen, net))
}

/// The file of `-r`, or the first one that the file of `-V` names, and the
/// rest of that list. tcpdump.c, main.
type Files = (Option<OsString>, Option<Box<dyn BufRead>>);

fn first_file(request: &Request) -> Result<Files, String> {
    let Some(vfile) = &request.vfile else {
        return Ok((request.rfile.clone(), None));
    };
    let mut list = open_file_list(vfile)?;
    match get_next_file(&mut *list) {
        Some(first) => Ok((Some(first), Some(list))),
        None => Err(format!("Nothing in {}", vfile.to_string_lossy())),
    }
}

/// Where the packets come from and what the filter and the printers need to
/// know about it.
struct Input {
    /// `None` for `-d` without a file and an interface.
    source: Option<Source>,
    dlt: u32,
    snaplen: u32,
    /// The network and the netmask with `-f`, 0 for a file.
    net: (u32, u32),
    /// The name of the interface of a capture.
    device: Option<Vec<u8>>,
}

impl Input {
    /// Opens the file or the interface. tcpdump.c, main.
    fn open(
        rfile: Option<&OsStr>,
        request: &Request,
        ndo: &mut Netdissect,
        err: &mut dyn Write,
        program: &str,
    ) -> Result<Input, Exit> {
        if let Some(rfile) = rfile {
            let file = Savefile::open(rfile, ndo.tstamp_precision)
                .map_err(|message| error(err, program, &message))?;
            let (dlt, snaplen) = (file.datalink(), file.snapshot());
            announce_file(err, rfile, dlt, snaplen);
            if dlt == DLT_LINUX_SLL2 {
                let _ = writeln!(err, "Warning: interface names might be incorrect");
            }
            return Ok(Input {
                source: Some(Source::File(file)),
                dlt,
                snaplen,
                net: (0, 0),
                device: None,
            });
        }
        // The program is printed for a dead handle without a device.
        if request.dflag > 0 && request.device.is_none() {
            let dlt = request.yflag_dlt.unwrap_or_else(|| {
                let _ = writeln!(err, "Warning: assuming Ethernet");
                DLT_EN10MB
            });
            let snaplen = match request.snaplen {
                0 => MAXIMUM_SNAPLEN,
                snaplen => snaplen,
            };
            return Ok(Input {
                source: None,
                dlt,
                snaplen,
                net: (0, 0),
                device: None,
            });
        }
        let (pd, device, snaplen, net) = open_live(request, ndo, err, program)?;
        Ok(Input {
            dlt: u32::try_from(pd.datalink()).unwrap_or(0),
            source: Some(Source::Live(pd)),
            snaplen,
            net,
            device: Some(device),
        })
    }

    /// What the compiler of the filter needs to know about the source.
    fn handle(&self) -> Handle {
        match &self.source {
            Some(Source::File(file)) => Handle::savefile(file.is_swapped()),
            Some(Source::Live(pd)) => Handle {
                bpf_codegen_flags: pd.bpf_codegen_flags(),
                ..Handle::LIVE
            },
            None => Handle::LIVE,
        }
    }
}

/// The line about a file being read. tcpdump.c, main.
fn announce_file(err: &mut dyn Write, name: &OsStr, dlt: u32, snapshot: u32) {
    let _ = writeln!(
        err,
        "reading from file {}{}, snapshot length {snapshot}",
        name.to_string_lossy(),
        link_type_text(dlt),
    );
}

/// Sets up the names that the printers show. With `-n` the tables of names
/// stay empty. print.c, init_print and addrtoname.c, init_addrtoname.
fn init_names(ndo: &mut Netdissect, (localnet, netmask): (u32, u32)) {
    if ndo.fflag != 0 {
        ndo.f_localnet = localnet;
        ndo.f_netmask = netmask;
    }
    ndo.interface_name = tcpdump_sys::interface_name;
    if ndo.nflag == 0 {
        ndo.host_name = tcpdump_sys::host_name;
        ndo.host_name6 = tcpdump_sys::host_name6;
        ndo.ether_name = tcpdump_sys::ether_name;
        ndo.rpc_name = tcpdump_sys::rpc_name;
        crate::addrtoname::init_etherarray(ndo);
        crate::addrtoname::init_servarray(ndo);
    }
}

/// Sets what the signals do. tcpdump.c, main sets cleanup for SIGINT, and
/// on Unix for SIGPIPE, SIGTERM and SIGHUP, whatever the source. It asks for
/// the statistics by a signal only during a capture, and flushes the dump
/// file on SIGUSR2 for any source.
fn catch_signals(#[cfg_attr(windows, allow(unused_variables))] source: &Source) {
    tcpdump_sys::catch_interrupt(cleanup);
    #[cfg(unix)]
    tcpdump_sys::catch_requests(
        matches!(source, Source::Live(_)).then_some(request_info as fn()),
        request_flush,
    );
}

/// Checks the filter and gives it to a capture. pcap_setfilter,
/// pcapint_install_bpf_program of optimize.c, which libpcap also calls for a
/// capture.
fn install_filter(source: &mut Source, fcode: &[BpfInsn]) -> Result<(), String> {
    if !validate_filter(fcode) {
        return Err("BPF program is not valid".to_owned());
    }
    let Source::Live(pd) = source else {
        return Ok(());
    };
    pd.break_on_interrupt();
    // A signal since catch_interrupt found no capture to stop. In C, cleanup
    // calls pcap_breakloop on the open handle, and the first read returns at
    // once.
    if INTERRUPTED.load(Ordering::SeqCst) {
        tcpdump_capture::break_loop();
    }
    let program_code: Vec<_> = fcode.iter().map(|i| (i.code, i.jt, i.jf, i.k)).collect();
    let userland = fcode.to_vec();
    pd.setfilter(
        &program_code,
        Box::new(move |data, wirelen, info| {
            // pcap-linux.c, pcap_handle_packet_mmap.
            let aux = info.map(|info| AuxData {
                pkttype: u32::from(info.pkttype),
                ifindex: info.ifindex as u32,
                vlan_tci: info.vlan_tci.map(u32::from),
            });
            bpf_filter_with_aux_data(&userland, data, wirelen, aux.as_ref()) != 0
        }),
    )
}

/// The line about a capture that starts, after the name of the program.
/// tcpdump.c, main.
fn listening_line(pd: &Capture, device: &[u8], dlt: u32, snaplen: u32) -> Vec<u8> {
    let dlt = i32::try_from(dlt).unwrap_or(-1);
    let link_type = match dlt_names(pd, dlt) {
        None => dlt.to_string(),
        Some((name, description)) => format!("{name} ({})", description.unwrap_or_default()),
    };
    let tail = format!(", link-type {link_type}, snapshot length {snaplen} bytes\n");
    [b"listening on ", device, tail.as_bytes()].concat()
}

/// Prints a packet and the warnings of its printers, and ends the run when
/// that fails. tcpdump.c, print_packet.
fn print_packet(
    ndo: &mut Netdissect,
    printer: IfPrinter,
    h: &PacketHeader,
    data: &[u8],
    packets_captured: u32,
    err: &mut dyn Write,
    program: &str,
) -> Result<(), Exit> {
    let printed = pretty_print_packet(ndo, printer, h, data, packets_captured);
    for message in ndo.warnings.drain(..) {
        nd_message(err, program, b"WARNING: ", &message);
    }
    match printed {
        Ok(()) | Err(PrintStop::Truncated) => Ok(()),
        Err(PrintStop::Write(e)) => Err(write_failed(err, program, &e)),
        Err(PrintStop::Fatal(status, message)) => {
            // print.c, ndo_error. exit writes out the printed part of the
            // packet.
            nd_message(err, program, b"", &message);
            let _ = ndo.out.flush();
            Err(Exit(status))
        }
    }
}

/// How the packets of one source ended.
struct Ended {
    status: u8,
    /// Ctrl+C stopped the reading.
    broke: bool,
}

/// The run after the source is open, the loop of main in tcpdump.c.
struct Session<'a> {
    // The fields are dropped in this order. The timer stops and the dump
    // file is written out before the source closes.
    timer: Option<StatsTimer>,
    dumper: Option<DumpFiles>,
    request: &'a Request,
    program: &'a str,
    source: Source,
    dlt: u32,
    printer: IfPrinter,
    /// The text of the filter, for a file of `-V` with another link type.
    cmdbuf: Vec<u8>,
    netmask: u32,
    fcode: Vec<BpfInsn>,
    /// Whether every packet is written out at once.
    line_flush: bool,
    /// packets_captured of tcpdump.c is an unsigned int, and it counts the
    /// packets of all the files of -V.
    packets_captured: u32,
}

impl Session<'_> {
    /// Opens the first dump file of `-w`.
    fn open_dump(
        &mut self,
        snaplen: u32,
        ndo: &mut Netdissect,
        err: &mut dyn Write,
    ) -> Result<(), Exit> {
        if self.request.wfile.is_none() {
            return Ok(());
        }
        let format = match &self.source {
            Source::File(file) => DumpFormat::new(file, ndo.tstamp_precision),
            Source::Live(_) => DumpFormat::live(self.dlt, snaplen, ndo.tstamp_precision),
        };
        let mut dumper = DumpFiles::open(self.request, format, ndo.out, now)
            .map_err(|stop| self.stopped(stop, ndo.out, err))?;
        if self.request.uflag {
            dumper.flush(ndo.out);
        }
        self.dumper = Some(dumper);
        Ok(())
    }

    /// Tells that a capture starts.
    fn announce_capture(&self, device: &[u8], snaplen: u32, ndo: &Netdissect, err: &mut dyn Write) {
        let Source::Live(pd) = &self.source else {
            return;
        };
        let program = self.program;
        let _ = if ndo.vflag == 0 && self.request.wfile.is_none() {
            writeln!(
                err,
                "{program}: verbose output suppressed, use -v[v]... for full protocol decode"
            )
        } else {
            write!(err, "{program}: ")
        };
        let _ = err.write_all(&listening_line(pd, device, self.dlt, snaplen));
        let _ = err.flush();
    }

    /// Reads the source to its end or up to the count of `-c`. tcpdump.c,
    /// main calls pcap_loop.
    fn read_source(&mut self, ndo: &mut Netdissect, err: &mut dyn Write) -> Result<Ended, Exit> {
        let mut ended = Ended {
            status: S_SUCCESS,
            broke: false,
        };
        // pcap_loop stops after cnt packets when cnt is positive.
        let mut left = self.request.cnt;
        while left != 0 {
            match self.source.read(&self.fcode) {
                Read::End => break,
                Read::Rejected => {}
                Read::Break => {
                    ended.broke = true;
                    break;
                }
                Read::Wake => self.serve_requests(ndo.out, err),
                Read::Packet(h, data) => {
                    self.packets_captured = self.packets_captured.wrapping_add(1);
                    if let Some(timer) = &self.timer {
                        timer.count.store(self.packets_captured, Ordering::Relaxed);
                    }
                    if left > 0 {
                        left -= 1;
                    }
                    // tcpdump.c, dump_packet and print_packet.
                    let print = match &mut self.dumper {
                        Some(dumper) => {
                            if let Err(stop) = dumper.dump(ndo.out, &h, data) {
                                return Err(self.stopped(stop, ndo.out, err));
                            }
                            if self.request.uflag {
                                dumper.flush(ndo.out);
                            }
                            self.request.print
                        }
                        None => !self.request.count_mode,
                    };
                    if print {
                        print_packet(
                            ndo,
                            self.printer,
                            &h,
                            data,
                            self.packets_captured,
                            err,
                            self.program,
                        )?;
                    }
                    // tcpdump.c, main makes the standard output unbuffered for
                    // -l on Windows. On a terminal the C library writes out
                    // each line by itself, and the short timeout of a capture
                    // counts on that.
                    if self.line_flush
                        && let Err(e) = ndo.out.flush()
                    {
                        return Err(write_failed(err, self.program, &e));
                    }
                    self.serve_requests(ndo.out, err);
                }
                Read::Error(message) => {
                    // The printed packets go out before the error.
                    let _ = ndo.out.flush();
                    let _ = writeln!(err, "{}: pcap_loop: {message}", self.program);
                    ended.status = S_ERR_HOST_PROGRAM;
                    break;
                }
            }
        }
        Ok(ended)
    }

    /// Ends the output of one source and shows the statistics of a capture.
    fn finish_source(&mut self, broke: bool, out: &mut dyn Write, err: &mut dyn Write) {
        drop(self.timer.take());
        if self.request.wfile.is_none() {
            // A line break ends the line that Ctrl+C left in the terminal.
            if broke {
                let _ = out.write_all(b"\n");
            }
            let _ = out.flush();
        }
        if let Source::Live(_) = &self.source {
            self.source.info(err, None, self.packets_captured);
        }
    }

    /// Goes on with the next file of `-V`. tcpdump.c, main opens it with
    /// pcap_open_offline, which takes no time stamp precision.
    fn next_source(
        &mut self,
        name: &OsStr,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<(), Exit> {
        let file = match Savefile::open(name, TstampPrecision::Micro) {
            Ok(file) => file,
            Err(message) => return Err(self.fail(&message, out, err)),
        };
        let new_dlt = file.datalink();
        if new_dlt != self.dlt {
            // A pcap file has one link-layer header type.
            if self.request.wfile.is_some() {
                let name = name.to_string_lossy();
                let message = format!("{name}: new dlt does not match original");
                return Err(self.fail(&message, out, err));
            }
            self.dlt = new_dlt;
            self.printer = get_if_printer(new_dlt);
            self.fcode = compile(
                &self.cmdbuf,
                Handle::savefile(file.is_swapped()),
                new_dlt,
                file.snapshot(),
                self.request.optimize,
                self.netmask,
            )
            .map_err(|message| error(err, self.program, &message))?;
        }
        let snapshot = file.snapshot();
        self.source = Source::File(file);
        if let Err(message) = install_filter(&mut self.source, &self.fcode) {
            return Err(self.fail(&message, out, err));
        }
        announce_file(err, name, self.dlt, snapshot);
        Ok(())
    }

    /// Does what the signals asked for. The original flushes the dump file
    /// in the signal handler, and prints the statistics there or after the
    /// packet in hand. The port does both between packets, and a capture
    /// that waits returns for it.
    fn serve_requests(&mut self, out: &mut dyn Write, err: &mut dyn Write) {
        if FLUSH_REQUESTED.swap(false, Ordering::SeqCst) {
            self.flush_dump(out);
        }
        if INFO_REQUESTED.swap(false, Ordering::SeqCst) {
            self.source
                .info(err, Some(self.program), self.packets_captured);
        }
    }

    fn flush_dump(&mut self, out: &mut dyn Write) {
        if let Some(dumper) = &mut self.dumper {
            dumper.flush(out);
        }
    }

    /// tcpdump.c, error after the dump file is open. exit() flushes it.
    fn fail(&mut self, message: &str, out: &mut dyn Write, err: &mut dyn Write) -> Exit {
        self.flush_dump(out);
        error(err, self.program, message)
    }

    /// Ends the run for a stop of the dump files.
    fn stopped(&self, stop: Stop, out: &mut dyn Write, err: &mut dyn Write) -> Exit {
        // The printed packets go out before the message, as exit() flushes
        // them.
        let _ = out.flush();
        match stop {
            Stop::Error(message) => error(err, self.program, &message),
            Stop::FileLimit => {
                let wflag = self.request.wflag;
                let _ = writeln!(err, "Maximum file limit reached: {wflag}");
                self.source.info(err, None, self.packets_captured);
                Exit(S_SUCCESS)
            }
        }
    }
}

/// Runs the program, main of tcpdump.c.
pub fn main(args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let program = program_name(args);
    let mut ndo = Netdissect::buffered(out);
    match run(args, &mut ndo, err, &program) {
        Ok(status) | Err(Exit(status)) => status,
    }
}

fn run(
    args: &[OsString],
    ndo: &mut Netdissect,
    err: &mut dyn Write,
    program: &str,
) -> Result<u8, Exit> {
    if !tcpdump_sys::sockets_init() {
        let message = "Attempting to initialize Winsock failed";
        return Err(error(err, program, message));
    }
    // tcpdump.c, main reads the time zone before the options.
    tcpdump_sys::tz_set();
    let mut request = parse_options(args, ndo, err, program)?;
    // tcpdump.c, main shortens the timeout when the packets go to a
    // terminal, so that they show up soon after they arrive.
    let line_flush = request.lflag || io::stdout().is_terminal();
    if (request.wfile.is_none() || request.print) && line_flush {
        request.timeout = 100;
    }
    let request = &request;
    // tcpdump.c, main gives a set-user-ID program back to its user before it
    // opens a file.
    #[cfg(unix)]
    if (request.rfile.is_some() || request.vfile.is_some()) && !tcpdump_sys::drop_set_ids() {
        let _ = err.write_all(b"Warning: setgid/setuid failed !\n");
    }
    let (rfile, mut file_list) =
        first_file(request).map_err(|message| error(err, program, &message))?;
    let input = Input::open(rfile.as_deref(), request, ndo, err, program)?;
    init_names(ndo, input.net);
    let cmdbuf = match &request.infile {
        Some(name) => read_infile(name).map_err(|message| error(err, program, &message))?,
        None => copy_argv(&request.expression),
    };
    let handle = input.handle();
    let Input {
        source,
        dlt,
        snaplen,
        net: (_, netmask),
        device,
    } = input;
    let fcode = compile(&cmdbuf, handle, dlt, snaplen, request.optimize, netmask)
        .map_err(|message| error(err, program, &message))?;
    if request.dflag > 0 {
        // bpf_dump writes with printf and ignores errors.
        let _ = bpf_dump(&fcode, request.dflag, ndo.out);
        return Ok(S_SUCCESS);
    }
    let Some(mut source) = source else {
        // Only -d runs without a source, and it has ended above.
        return Ok(S_SUCCESS);
    };
    catch_signals(&source);
    #[cfg(unix)]
    if let Some(username) = &request.username
        && tcpdump_sys::is_root()
    {
        droproot(username, err, program)?;
    }
    install_filter(&mut source, &fcode).map_err(|message| error(err, program, &message))?;

    let mut session = Session {
        request,
        program,
        source,
        dlt,
        printer: get_if_printer(dlt),
        cmdbuf,
        netmask,
        fcode,
        dumper: None,
        timer: None,
        line_flush,
        packets_captured: 0,
    };
    session.open_dump(snaplen, ndo, err)?;
    if let Some(device) = &device {
        session.announce_capture(device, snaplen, ndo, err);
        if ndo.vflag > 0 && request.wfile.is_some() && !request.print {
            session.timer = Some(StatsTimer::start());
        }
    }
    let status = loop {
        let Ended { status, broke } = session.read_source(ndo, err)?;
        session.finish_source(broke, ndo.out, err);
        // Ctrl+C also ends the list of -V.
        let list = file_list.as_mut().filter(|_| !broke);
        match list.and_then(|list| get_next_file(&mut **list)) {
            Some(name) => session.next_source(&name, ndo.out, err)?,
            None => break status,
        }
    };
    // The original leaves the dump file to exit(), which flushes it and
    // ignores errors.
    session.flush_dump(ndo.out);
    if request.count_mode {
        let packets = session.packets_captured;
        let plural = if packets == 1 { "" } else { "s" };
        if writeln!(ndo.out, "{packets} packet{plural}").is_err() {
            return Err(Exit(S_ERR_ND_WRITE_FILE));
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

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
        failed(&["-f", "-V", "x"], "-f cannot be used with -V or -r.");
        failed(&["-V", "x", "-r", "y"], "-V and -r are mutually exclusive.");
        // The --count check comes before the one of -f.
        failed(
            &["--count", "-f"],
            "--count cannot be used without -r or -V.",
        );
        failed(&["-C", "0"], "invalid file size 0");
        failed(&["-C", "1kb"], "invalid file size 1kb");
        failed(
            &["-C", "9999999999999"],
            "file size 9999999999999 is too large",
        );
        failed(&["-W", "0"], "invalid number of output files 0");
        failed(&["-W", "x"], "invalid number of output files x");
        failed(&["-C", "1"], "-C cannot be used without -w.");
        failed(&["-C", "1", "--count"], "-C cannot be used without -w.");
        failed(&["-G", "-1"], "invalid number of seconds -1");
        failed(&["-G", "1"], "-G cannot be used without -w.");
        failed(&["-G", "1", "-C", "1"], "-C cannot be used without -w.");
        // The checks after the options come in the order of the original.
        failed(&["-AxX", "-tttttt"], "-A and -x[x] are mutually exclusive.");
        // An option stops the run before the options that follow.
        failed(&["-c0", "-T", "nope"], "invalid packet count 0");
    }

    #[test]
    fn file_sizes_follow_strtoll_and_the_unit_letter() {
        let size = |text: &str| match file_size(text) {
            Ok(size) => Ok(size),
            Err(SizeError::Invalid) => Err("invalid"),
            Err(SizeError::TooLarge) => Err("too large"),
        };
        assert_eq!(size("1"), Ok(1_000_000));
        assert_eq!(size("+2"), Ok(2_000_000));
        assert_eq!(size(" \t3k"), Ok(3 * 1024));
        assert_eq!(size("1K"), Ok(1024));
        assert_eq!(size("2m"), Ok(2 * 1024 * 1024));
        assert_eq!(size("1G"), Ok(1024 * 1024 * 1024));
        // INT64_MAX / 1000000 is the largest size without a letter.
        assert_eq!(size("9223372036854"), Ok(9_223_372_036_854_000_000));
        assert_eq!(size("9223372036855"), Err("too large"));
        assert_eq!(size("9223372036854775807k"), Err("too large"));
        // strtoll sets ERANGE past INT64_MAX.
        assert_eq!(size("9223372036854775808"), Err("invalid"));
        for invalid in ["", "k", "0", "-1", "-0", "1x", "1kk", "1 ", "0x10"] {
            assert_eq!(size(invalid), Err("invalid"), "{invalid:?}");
        }
    }

    #[test]
    fn dump_files_are_numbered_with_the_digits_of_w() {
        // tcpdump.c, getWflagChars.
        for (wflag, chars) in [(0, 0), (1, 0), (2, 1), (10, 1), (11, 2), (100, 2), (101, 3)] {
            assert_eq!(wflag_chars(wflag), chars, "{wflag}");
        }
        let name = |cnt, max_chars| make_filename("x".as_ref(), None, cnt, max_chars);
        assert_eq!(name(0, 0), Ok("x".into()));
        assert_eq!(name(0, 1), Ok("x0".into()));
        assert_eq!(name(5, 0), Ok("x5".into()));
        assert_eq!(name(12, 3), Ok("x012".into()));
        let long = "y".repeat(PATH_MAX);
        assert_eq!(
            make_filename(long.as_ref(), None, 0, 0),
            Ok(long.clone().into())
        );
        assert_eq!(
            make_filename(long.as_ref(), None, 1, 0),
            Err(Stop::Error(
                "too many output files or filename is too long (> 4096)".into()
            ))
        );
        assert_eq!(
            make_filename("".as_ref(), None, 1, 0),
            Err(Stop::Error(
                "an empty string is not a valid file name".into()
            ))
        );
    }

    #[test]
    fn g_names_the_files_by_their_time() {
        // 2009-02-13 23:31:30.
        let time = Some(1_234_567_890);
        let name = |name: &str, cnt, max_chars| make_filename(name.as_ref(), time, cnt, max_chars);
        assert_eq!(name("d-%Y%m%d-%H%%", 0, 0), Ok("d-20090213-23%".into()));
        assert_eq!(name("d-%H", 3, 2), Ok("d-2303".into()));
        // Without -G a % stays.
        assert_eq!(
            make_filename("d-%Y".as_ref(), None, 0, 0),
            Ok("d-%Y".into())
        );
        assert_eq!(name("d-%G-W%V", 0, 0), Ok("d-2009-W07".into()));
        assert_eq!(name("d-%_5d", 0, 0), Ok("d-   13".into()));
        // The bytes of the name stay as they are.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            assert_eq!(
                make_filename(OsStr::from_bytes(b"\xe9\xff-%Y"), time, 1, 0),
                Ok(OsString::from_vec(b"\xe9\xff-20091".to_vec()))
            );
        }
        // The text and its NUL must fit in PATH_MAX bytes.
        let long = "y".repeat(PATH_MAX - 1);
        assert_eq!(name(&long, 0, 0), Ok(long.clone().into()));
        assert_eq!(
            name(&format!("{long}y"), 0, 0),
            Err(Stop::Error("MakeFilename: strftime".into()))
        );
    }

    /// The times that the fake clock gives, the next one last. A single
    /// test uses it.
    static TIMES: std::sync::Mutex<Vec<i64>> = std::sync::Mutex::new(Vec::new());

    fn fake_now() -> i64 {
        let mut times = TIMES.lock().expect("the clock");
        times.pop().expect("a time")
    }

    /// Writes packets with `-w` at the given times and returns the standard
    /// output and the stop, if any.
    fn rotate(
        wfile: &str,
        gflag: i32,
        wflag: i32,
        cflag: i64,
        times: &[i64],
    ) -> (Vec<u8>, Option<Stop>) {
        *TIMES.lock().expect("the clock") = times.iter().rev().copied().collect();
        let request = Request {
            wfile: Some(wfile.into()),
            cflag,
            gflag,
            gflag_time: 1000,
            wflag,
            ..Request::new(Vec::new())
        };
        let format = DumpFormat::for_tests(1, 65535);
        let mut out = Vec::new();
        let mut files = DumpFiles::open(&request, format, &mut out, fake_now).expect("opens");
        for (n, _) in times.iter().enumerate() {
            let h = PacketHeader {
                ts: crate::pcap::Timeval {
                    sec: n as i64,
                    usec: 0,
                },
                caplen: 1,
                len: 1,
            };
            if let Err(stop) = files.dump(&mut out, &h, &[n as u8]) {
                return (out, Some(stop));
            }
        }
        (out, None)
    }

    #[test]
    fn g_starts_a_file_after_its_seconds() {
        let times = [1005, 1010, 1019, 1020];
        let (out, stop) = rotate("-", 10, 0, 0, &times);
        assert_eq!(stop, None);
        let header = out.get(..24).expect("a file header").to_vec();
        let record = |n: u8| {
            let mut record = Vec::new();
            for field in [u32::from(n), 0, 1, 1] {
                record.extend_from_slice(&field.to_ne_bytes());
            }
            record.push(n);
            record
        };
        // The second packet comes 10 seconds after the option and the
        // fourth 10 seconds after the second.
        let expected = [
            header.clone(),
            record(0),
            header.clone(),
            record(1),
            record(2),
            header.clone(),
            record(3),
        ]
        .concat();
        assert_eq!(out, expected);

        // -W ends the run when -G is to start a file past its count.
        let (out, stop) = rotate("-", 10, 2, 0, &times);
        assert_eq!(stop, Some(Stop::FileLimit));
        assert_eq!(out.len(), expected.len() - 24 - 17);
        // With -C the count of -W only cycles the numbers. Every packet goes
        // past the size of 1 byte, and -G starts again from file 0, so the
        // last packet ends in file 1 and file 0 is empty.
        let name = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/unit-g-cycle");
        let (out, stop) = rotate(name, 10, 2, 1, &times);
        assert_eq!((out.len(), stop), (0, None));
        let read = |n| std::fs::read(format!("{name}{n}")).expect("a dump file");
        assert_eq!(read(0), header);
        assert_eq!(read(1), [header.clone(), record(3)].concat());
    }

    // execlp of tcpdump.c, compress_savefile gives a script without a #! line
    // to the shell. execvp of musl has no such step.
    #[cfg(all(unix, not(target_env = "musl")))]
    #[test]
    fn z_runs_a_script_without_an_interpreter_line() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
        std::fs::create_dir_all(&dir).expect("target/tmp");
        let script = dir.join("unit-z-script");
        std::fs::write(&script, "mv \"$1\" \"$1.done\"\n").expect("a script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let name = dir.join("unit-z-dump");
        let request = Request {
            wfile: Some(name.clone().into()),
            cflag: 1,
            zflag: Some(script.into()),
            ..Request::new(Vec::new())
        };
        let mut out = Vec::new();
        let format = DumpFormat::for_tests(1, 65535);
        let mut files = DumpFiles::open(&request, format, &mut out, now).expect("opens");
        files.rotate_out(&mut out);
        let mut child = files.children.pop().expect("the command runs");
        assert!(child.wait().expect("the command ends").success());
        assert!(!name.exists());
        let done = std::fs::read(dir.join("unit-z-dump.done")).expect("the renamed file");
        assert_eq!(done.len(), 24);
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
        let (status, out, err) = run(&["-k"]);
        assert_eq!(status, S_ERR_HOST_PROGRAM);
        let usage = usage("tcpdump");
        assert_eq!(
            err,
            format!("/usr/sbin/tcpdump: invalid option -- 'k'\n{usage}")
        );
        assert_eq!(out, "");
    }

    /// tcpdump.c, print_version and print_usage with the macros of a Linux
    /// build with libcrypto and without libsmi.
    const USAGE: &str = "PROGRAM version 4.99.7\n\
        LIBPCAP\n\
        BITS-bit build, 64-bit time_t\n\
        Usage: PROGRAM [-AbdDefghHIJKlLnNOpqStuUvxX#] [ -B size ] [ -c count ] [--count]\n\
        \t\t[ -C file_size ] [ -E algo:secret ] [ -F file ] [ -G seconds ]\n\
        \t\t[ -i interface ] [ --immediate-mode ] [ -j tstamptype ]\n\
        \t\t[ -M secret ] [ --number ] [ --print ] [ -Q in|out|inout ]\n\
        \t\t[ -r file ] [ -s snaplen ] [ -T type ] [ --version ]\n\
        \t\t[ -V file ] [ -w file ] [ -W filecount ] [ -y datalinktype ]\n\
        \t\t[ --time-stamp-precision precision ] [ --micro ] [ --nano ]\n\
        \t\tZ_USAGE[ -Z user ] [ expression ]\n";

    /// The usage of this system, named `program`.
    fn usage(program: &str) -> String {
        USAGE
            .replace("PROGRAM", program)
            .replace("LIBPCAP", &pcap_lib_version())
            .replace("BITS", &usize::BITS.to_string())
            .replace("Z_USAGE", Z_FLAG_USAGE)
    }

    #[test]
    fn the_libpcap_line_names_the_loaded_libpcap() {
        let line = pcap_lib_version();
        match tcpdump_capture::lib_version() {
            Ok(version) => assert_eq!(line, version),
            Err(_) => assert_eq!(line, PCAP_LIB_VERSION),
        }
        // The libpcap of OpenBSD is a fork with a text of its own.
        if !cfg!(target_os = "openbsd") {
            assert!(line.starts_with("libpcap version ") || line.starts_with("Npcap version "));
        }
    }

    #[test]
    fn help_and_version_print_on_the_standard_output() {
        let text = usage("tcpdump");
        assert_eq!(run(&["-h"]), (S_SUCCESS, text.clone(), String::new()));
        assert_eq!(run(&["--he"]), (S_SUCCESS, text.clone(), String::new()));
        let version = text.split("Usage").next().expect("version").to_owned();
        assert_eq!(run(&["--version"]), (S_SUCCESS, version, String::new()));
        // The versions are those of the sources the port follows.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let read = |path: &str| std::fs::read_to_string(root.join(path)).expect("VERSION");
        assert_eq!(read("upstream/VERSION").trim(), PACKAGE_VERSION);
        let libpcap = format!(
            "libpcap version {} (64-bit time_t",
            read("upstream-libpcap/VERSION").trim()
        );
        assert_eq!(PCAP_LIB_VERSION, format!("{libpcap})"));
        if tcpdump_capture::OWN_CAPTURE {
            assert_eq!(pcap_lib_version(), format!("{libpcap}, with TPACKET_V3)"));
        }
        // tests/TESTrun takes these for the tests of 64-bit x86 systems.
        assert_eq!(
            run(&["--fp-type"]),
            (S_SUCCESS, "9877.895\n".into(), String::new())
        );
        assert_eq!(
            run(&["--time-t-size"]),
            (S_SUCCESS, "64\n".into(), String::new())
        );
        // Options before -h still apply, and -m only warns without libsmi.
        let (status, out, err) = run(&["-m", "mib", "-h"]);
        assert_eq!((status, out), (S_SUCCESS, text));
        assert_eq!(
            err,
            "tcpdump: ignoring option '-m mib' (no libsmi support)\n"
        );
        // -Y is in SHORTOPTS, but its case is built only with YYDEBUG.
        assert_eq!(
            run(&["-Y", "-h"]),
            (S_ERR_HOST_PROGRAM, String::new(), usage("tcpdump"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn z_is_an_invalid_option_on_windows() {
        let (status, out, err) = run(&["-z", "gzip"]);
        assert_eq!(status, S_ERR_HOST_PROGRAM);
        assert_eq!(out, "");
        let message = "/usr/sbin/tcpdump: invalid option -- 'z'\n";
        assert_eq!(err, format!("{message}{}", usage("tcpdump")));
    }

    #[cfg(not(windows))]
    #[test]
    fn z_needs_rotated_dump_files() {
        let message = "tcpdump: -z cannot be used without -w and (-C or -G).\n";
        for line in [
            &["-z", "gzip"][..],
            &["-z", "gzip", "-w", "a.pcap"],
            &["-z", "gzip", "-r", "a.pcap"],
        ] {
            let (status, out, err) = run(line);
            assert_eq!(
                (status, out.as_str(), err.as_str()),
                (S_ERR_HOST_PROGRAM, "", message)
            );
        }
        let e = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(
            compress_error(OsStr::new("gzip"), OsStr::new("a.pcap1"), &e),
            b"compress_savefile: execlp(gzip, a.pcap1) failed: No such file or directory\n"
        );
    }

    #[test]
    fn q_takes_a_capture_direction() {
        let (status, _, err) = run(&["-Q", "up"]);
        assert_eq!(status, S_ERR_HOST_PROGRAM);
        assert_eq!(err, "tcpdump: unknown capture direction 'up'\n");
        let args: Vec<OsString> = ["tcpdump", "-Q", "OUT", "-Z", "nobody"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut ndo = Netdissect::new(&mut out);
        let request = parse_options(&args, &mut ndo, &mut err, "tcpdump").ok();
        assert_eq!(request.map(|r| r.direction), Some(Some(PCAP_D_OUT)));
    }

    /// tcpdump.c, read_infile, CVE-2018-16301. The file has no data blocks
    /// on the file systems of Unix. It is next to the test program, since a
    /// temporary folder in memory can refuse the size.
    #[cfg(unix)]
    #[test]
    fn a_filter_file_over_two_gibibytes_is_refused() {
        let mut path = std::env::current_exe().expect("the test program");
        path.set_file_name(format!("tcpdump-rs-filter-{}", std::process::id()));
        let file = std::fs::File::create(&path).expect("a file for the test");
        let read = [1 << 31, 1 << 32, 1 << 33].map(|size| {
            file.set_len(size).expect("a sparse file");
            read_infile(path.as_os_str())
        });
        std::fs::remove_file(&path).expect("the file of the test");
        let refused = Err(format!("{} is too large", path.display()));
        assert_eq!(read, [refused.clone(), refused.clone(), refused]);
    }

    /// tcpdump.c, get_next_file with fgets and PATH_MAX of Linux.
    #[test]
    fn the_list_of_v_gives_one_name_a_line() {
        let long = "y".repeat(PATH_MAX + 10);
        // A line that starts with NUL gives an empty name, CVE-2018-14879.
        let text = format!("a\n\nb c\nd\0e\n\0f\n{long}\nlast");
        let mut list = text.as_bytes();
        let mut names = Vec::new();
        while let Some(name) = get_next_file(&mut list) {
            names.push(name.to_string_lossy().into_owned());
        }
        let (head, tail) = long.split_at(PATH_MAX - 1);
        assert_eq!(names, ["a", "", "b c", "d", "", head, tail, "last"]);
    }

    /// tcpdump.c, main, with the names of pcap.c, dlt_choices.
    #[test]
    fn a_read_file_names_its_link_type() {
        assert_eq!(link_type_text(1), ", link-type EN10MB (Ethernet)");
        assert_eq!(link_type_text(12), ", link-type RAW (Raw IPv4/IPv6)");
        assert_eq!(link_type_text(5000), ", link-type 5000");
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

    /// tcpdump.c, show_devices_and_exit prints the flags with bittok2str and
    /// the connection status after them.
    #[test]
    fn d_lists_an_interface_per_line() {
        let line = |n, name: &str, description: Option<&str>, flags| {
            let dev = Device {
                name: name.as_bytes().to_vec(),
                description: description.map(|d| d.as_bytes().to_vec()),
                flags,
            };
            String::from_utf8(device_line(n, &dev)).expect("ASCII")
        };
        assert_eq!(
            line(
                1,
                "\\Device\\NPF_{A}",
                Some("Ethernet"),
                PCAP_IF_UP | PCAP_IF_RUNNING | PCAP_IF_CONNECTION_STATUS_CONNECTED
            ),
            "1.\\Device\\NPF_{A} (Ethernet) [Up, Running, Connected]\n"
        );
        assert_eq!(
            line(
                2,
                "\\Device\\NPF_Loopback",
                None,
                PCAP_IF_LOOPBACK | PCAP_IF_UP | PCAP_IF_RUNNING | PCAP_IF_CONNECTION_STATUS
            ),
            "2.\\Device\\NPF_Loopback [Up, Running, Loopback]\n"
        );
        assert_eq!(
            line(3, "w", None, PCAP_IF_WIRELESS),
            "3.w [Wireless, Association status unknown]\n"
        );
        assert_eq!(
            line(
                4,
                "w",
                None,
                PCAP_IF_WIRELESS | PCAP_IF_CONNECTION_STATUS_DISCONNECTED
            ),
            "4.w [Wireless, Not associated]\n"
        );
        assert_eq!(
            line(5, "e", None, PCAP_IF_CONNECTION_STATUS_DISCONNECTED),
            "5.e [none, Disconnected]\n"
        );
        assert_eq!(line(6, "any", None, 0), "6.any\n");
    }

    /// tcpdump.c, parse_interface_number takes the number after the host of
    /// a URL and refuses numbers below 1.
    #[test]
    fn j_takes_the_names_of_libpcap() {
        let parse = |line: &[&str]| {
            let args: Vec<OsString> = std::iter::once("tcpdump")
                .chain(line.iter().copied())
                .map(OsString::from)
                .collect();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut ndo = Netdissect::new(&mut out);
            let request = parse_options(&args, &mut ndo, &mut err, "tcpdump").ok();
            (request, String::from_utf8(err).expect("UTF-8"))
        };
        let (request, _) = parse(&["-J", "-j", "Host_HiPrec"]);
        let request = request.expect("parsed");
        assert_eq!(request.jflag, Some(2));
        assert!(request.list_tstamp_types);
        let (request, err) = parse(&["-j", "hostx"]);
        assert!(request.is_none());
        assert_eq!(err, "tcpdump: invalid time stamp type hostx\n");
        // tcpdump.c, show_tstamp_types_and_exit.
        assert_eq!(
            tstamp_types_text(b"eth0", &[0, 3, 9]),
            b"Time stamp types for eth0 (use option -j to set):\n  host (Host)\n  \
              adapter (Adapter)\n  9\n"
        );
    }

    #[test]
    fn l_lists_the_link_layer_types() {
        // tcpdump.c, show_dlts_and_exit, and print.c, lookup_printer.
        let names = |name: &str, description: Option<&str>| {
            Some((name.to_owned(), description.map(str::to_owned)))
        };
        assert_eq!(
            dlt_line(1, names("EN10MB", Some("Ethernet"))),
            "  EN10MB (Ethernet)\n"
        );
        assert_eq!(dlt_line(1, names("EN10MB", None)), "  EN10MB ((null))\n");
        assert_eq!(
            dlt_line(147, names("USER0", Some("User 0"))),
            "  USER0 (User 0) (printing not supported)\n"
        );
        assert_eq!(dlt_line(-3, None), "  DLT -3 (printing not supported)\n");
    }

    #[test]
    fn i_takes_an_interface_number() {
        assert_eq!(parse_interface_number("2"), Ok(Some(2)));
        assert_eq!(parse_interface_number(" +3"), Ok(Some(3)));
        assert_eq!(parse_interface_number("rpcap://host/4"), Ok(Some(4)));
        assert_eq!(parse_interface_number("rpcap:host/4"), Ok(None));
        assert_eq!(parse_interface_number(r"\Device\NPF_{A}"), Ok(None));
        assert_eq!(parse_interface_number("2x"), Ok(None));
        assert_eq!(
            parse_interface_number("0"),
            Err("Invalid adapter index 0".to_owned())
        );
        assert_eq!(
            parse_interface_number("rpcap://host/-1"),
            Err("Invalid adapter index -1".to_owned())
        );
    }

    /// tcpdump.c, info(1) adds the drops of the interface only when there
    /// are some.
    #[test]
    fn a_capture_ends_with_its_statistics() {
        let text = |n, recv, drop, ifdrop| {
            let stats = Stats { recv, drop, ifdrop };
            String::from_utf8(info_text(None, n, &stats)).expect("ASCII")
        };
        assert_eq!(
            text(1, 2, 0, 0),
            "1 packet captured\n2 packets received by filter\n0 packets dropped by kernel\n"
        );
        assert_eq!(
            text(0, 1, 1, 1),
            "0 packets captured\n1 packet received by filter\n1 packet dropped by kernel\n\
             1 packet dropped by interface\n"
        );
    }

    /// tcpdump.c, info(0) on SIGUSR1 puts the counters on one line.
    #[test]
    fn statistics_on_request_take_one_line() {
        let text = |ifdrop| {
            let stats = Stats {
                recv: 2,
                drop: 1,
                ifdrop,
            };
            String::from_utf8(info_text(Some("tcpdump"), 1, &stats)).expect("ASCII")
        };
        assert_eq!(
            text(0),
            "tcpdump: 1 packet captured, 2 packets received by filter, 1 packet dropped by kernel\n"
        );
        assert_eq!(
            text(3),
            "tcpdump: 1 packet captured, 2 packets received by filter, 1 packet dropped by kernel, \
             3 packets dropped by interface\n"
        );
    }

    /// tcpdump.c, main reads `-B` in KiB and refuses a size that is not
    /// positive after the multiplication.
    #[test]
    fn b_sets_the_buffer_size_in_kib() {
        let parse = |line: &[&str]| {
            let args: Vec<OsString> = std::iter::once("tcpdump")
                .chain(line.iter().copied())
                .map(OsString::from)
                .collect();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let mut ndo = Netdissect::new(&mut out);
            let request = parse_options(&args, &mut ndo, &mut err, "tcpdump").ok();
            (request, String::from_utf8(err).expect("UTF-8"))
        };
        let (request, _) = parse(&["-B", "2", "-p", "-I", "--immediate-mode", "-i", "3"]);
        let request = request.expect("parsed");
        assert_eq!(request.buffer_size, 2048);
        assert!(request.pflag && request.monitor_mode && request.immediate_mode);
        assert_eq!(request.device, Some(OsString::from("3")));
        for size in ["0", "-1", "x", "2097152"] {
            let (request, err) = parse(&["-B", size]);
            assert!(request.is_none(), "{size}");
            assert_eq!(err, format!("tcpdump: invalid packet buffer size {size}\n"));
        }
    }

    #[test]
    fn strtol_reads_like_glibc() {
        assert_eq!(strtol("0x10", 0), (16, true));
        assert_eq!(strtol("010", 0), (8, true));
        assert_eq!(strtol(" -5", 0), (-5, true));
        assert_eq!(strtol("08", 0), (0, false));
        assert_eq!(strtol("0x", 0), (0, false));
        assert_eq!(strtol("", 0), (0, false));
        assert_eq!(strtol("12a", 10), (12, false));
    }

    /// The program of `ip` and of `ip and ip` without the optimizer, after
    /// gencode.c and bpf_image.c of libpcap 1.11.1.
    const IP_PROGRAM: &str = "(000) ldh      [12]\n\
        (001) jeq      #0x800           jt 2\tjf 3\n\
        (002) ret      #262144\n\
        (003) ret      #0\n";
    const IP_AND_IP_PROGRAM: &str = "(000) ldh      [12]\n\
        (001) jeq      #0x800           jt 2\tjf 5\n\
        (002) ldh      [12]\n\
        (003) jeq      #0x800           jt 4\tjf 5\n\
        (004) ret      #262144\n\
        (005) ret      #0\n";

    #[test]
    fn d_prints_the_program_of_the_filter() {
        let warning = "Warning: assuming Ethernet\n".to_string();
        assert_eq!(
            run(&["-d", "ip"]),
            (S_SUCCESS, IP_PROGRAM.to_string(), warning.clone())
        );
        assert_eq!(
            run(&["-d", "ip", "and", "ip"]),
            (S_SUCCESS, IP_PROGRAM.to_string(), warning.clone())
        );
        assert_eq!(
            run(&["-d", "-O", "ip", "and", "ip"]),
            (S_SUCCESS, IP_AND_IP_PROGRAM.to_string(), warning)
        );
        // bpf_dump.c, the formats of -dd and -ddd.
        assert_eq!(
            run(&["-dd", "-y", "RAW"]),
            (
                S_SUCCESS,
                "{ 0x6, 0, 0, 0x00040000 },\n".to_string(),
                String::new()
            )
        );
        assert_eq!(
            run(&["-ddd", "-s", "0x64", "-y", "raw"]),
            (S_SUCCESS, "1\n6 0 0 100\n".to_string(), String::new())
        );
    }

    #[test]
    fn f_reads_the_filter_from_a_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
        std::fs::create_dir_all(&dir).expect("target/tmp");
        let path = dir.join("tcpdump-F.txt");
        std::fs::write(&path, b"ip # and not\nand ip\0 or arp").expect("the filter file");
        let name = path.to_string_lossy().into_owned();
        let (status, out, _) = run(&["-d", "-O", "-F", &name, "ignored"]);
        assert_eq!((status, out.as_str()), (S_SUCCESS, IP_AND_IP_PROGRAM));
    }

    #[test]
    fn filter_errors_are_reported_like_in_the_original() {
        let failed = |line: &[&str], message: &str| {
            let (status, out, err) = run(line);
            assert_eq!(status, S_ERR_HOST_PROGRAM, "{line:?}");
            assert_eq!(out, "", "{line:?}");
            assert!(
                err.ends_with(&format!("tcpdump: {message}\n")),
                "{line:?} {err:?}"
            );
        };
        failed(&["-d", "-y", "nosuch"], "invalid data link type nosuch");
        failed(
            &["-s", "262145"],
            "invalid snaplen 262145 (must be >= 0 and <= 262144)",
        );
        failed(
            &["-s", "-1"],
            "invalid snaplen -1 (must be >= 0 and <= 262144)",
        );
        failed(
            &["-s", "0x"],
            "invalid snaplen 0x (must be >= 0 and <= 262144)",
        );
        failed(
            &["-d", "ip", "and"],
            "can't parse filter expression: syntax error",
        );
        failed(
            &["-d", "-F", "no such file"],
            "can't open no such file: No such file or directory",
        );
    }

    /// The packets of mptcp-fclose.pcap that a filter accepts print like in
    /// mptcp-fclose.out of the original, numbered from 1.
    #[test]
    fn the_filter_selects_the_packets_of_a_file() {
        let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
        let Ok(expected) = std::fs::read_to_string(tests.join("mptcp-fclose.out")) else {
            return;
        };
        let pcap = tests
            .join("mptcp-fclose.pcap")
            .to_string_lossy()
            .into_owned();
        let select = |arp: bool, count: usize| {
            let mut out = String::new();
            let lines = expected.lines().filter(|l| l.contains(" ARP, ") == arp);
            for (i, line) in lines.take(count).enumerate() {
                let (_, rest) = line.trim_start().split_once("  ").expect("a packet number");
                out.push_str(&format!("{:5}  {rest}\n", i + 1));
            }
            out
        };
        let run_filter = |extra: &[&str]| {
            let mut line = vec!["-#", "-n", "-tttt", "-r", &pcap];
            line.extend_from_slice(extra);
            let (status, out, _) = run(&line);
            assert_eq!(status, S_SUCCESS, "{extra:?}");
            out
        };
        assert_eq!(run_filter(&["ip"]), select(false, usize::MAX));
        assert_eq!(run_filter(&["not", "ip"]), select(true, usize::MAX));
        assert_eq!(run_filter(&["-c", "3", "tcp"]), select(false, 3));
    }
}
