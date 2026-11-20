//! Writing of capture files with `-w`, checked against what sf-pcap.c of
//! libpcap writes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A scratch directory of this test executable.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("dump");
    std::fs::create_dir_all(&dir).expect("a directory for the test files");
    dir.join(name)
}

fn tcpdump(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tcpdump"))
        .args(args)
        .output()
        .expect("the program runs")
}

/// A pcap file in the byte order of the machine, with the given link type
/// and packets of 1, 2 and 3 bytes.
fn pcap(magic: u32, linktype: u32) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend_from_slice(&magic.to_ne_bytes());
    file.extend_from_slice(&2u16.to_ne_bytes());
    file.extend_from_slice(&4u16.to_ne_bytes());
    for field in [0, 0, 65535, linktype] {
        file.extend_from_slice(&u32::to_ne_bytes(field));
    }
    for n in 1..=3u32 {
        for field in [1_000_000 + n, 999_999, n, n + 10] {
            file.extend_from_slice(&field.to_ne_bytes());
        }
        file.extend((0..n).map(|b| b as u8));
    }
    file
}

/// Whether the file header lets the program write the file back without a
/// change. The writer uses the byte order of the machine, the reserved
/// fields are zero, the version is 2.4 and the snapshot length stays.
/// sf-pcap.c, pcap_check_header and sf_write_header.
fn kept_as_is(file: &[u8]) -> Option<&'static str> {
    let field = |at: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(file.get(at..at + 4)?.try_into().ok()?))
    };
    let precision = match field(0)? {
        0xa1b2_c3d4 => "micro",
        0xa1b2_3c4d => "nano",
        _ => return None,
    };
    let version = file.get(4..8)?;
    let mut expected = 2u16.to_ne_bytes().to_vec();
    expected.extend_from_slice(&4u16.to_ne_bytes());
    let snaplen = field(16)?;
    let linktype = field(20)?;
    // Link types 100 to 106 read as other DLT values, which map back.
    let writable = matches!(linktype & 0xffff, 0..=10 | 104..=303 | 100..=103);
    let sane = snaplen > 0 && snaplen <= 262_144 && linktype & 0xffff != 249;
    (version == expected && field(8)? == 0 && field(12)? == 0 && writable && sane)
        .then_some(precision)
}

/// The records of a pcap file whose packets all fit the snapshot length.
fn records_fit(file: &[u8]) -> bool {
    let snaplen = file.get(16..20).and_then(|b| b.try_into().ok());
    let Some(snaplen) = snaplen.map(u32::from_ne_bytes) else {
        return false;
    };
    let mut at = 24;
    while at < file.len() {
        let Some(caplen) = file
            .get(at + 8..at + 12)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_ne_bytes)
        else {
            return false;
        };
        if caplen > snaplen {
            return false;
        }
        at += 16 + caplen as usize;
    }
    at == file.len()
}

#[test]
fn the_original_captures_are_written_back_unchanged() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let Ok(entries) = std::fs::read_dir(&tests_dir) else {
        panic!("the original is missing, clone its release tag into upstream/");
    };
    let mut checked = 0;
    for path in entries.filter_map(|entry| entry.ok().map(|entry| entry.path())) {
        let Ok(input) = std::fs::read(&path) else {
            continue;
        };
        let Some(precision) = kept_as_is(&input) else {
            continue;
        };
        if !records_fit(&input) {
            continue;
        }
        let name = path.file_name().expect("a file name").to_string_lossy();
        let out = scratch(&format!("copy-{name}"));
        let precision = format!("--time-stamp-precision={precision}");
        let output = tcpdump(&[
            "-r".as_ref(),
            path.as_os_str(),
            precision.as_ref(),
            "-w".as_ref(),
            out.as_os_str(),
        ]);
        assert_eq!(output.status.code(), Some(0), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
        let written = std::fs::read(&out).expect("the written file");
        assert!(written == input, "{name}");
        checked += 1;
    }
    assert!(checked > 300, "only {checked} files");
}

#[test]
fn the_standard_output_takes_the_dump_and_print_adds_the_packets() {
    let input = scratch("three.pcap");
    std::fs::write(&input, pcap(0xa1b2_c3d4, 1)).expect("the test file");
    let output = tcpdump(&[
        "-r".as_ref(),
        input.as_os_str(),
        "-w".as_ref(),
        "-".as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, pcap(0xa1b2_c3d4, 1));

    // --print writes the packet and then prints it, tcpdump.c, dump_packet.
    let out = scratch("three-print.pcap");
    let output = tcpdump(&[
        "-r".as_ref(),
        input.as_os_str(),
        "-w".as_ref(),
        out.as_os_str(),
        "--print".as_ref(),
        "-c2".as_ref(),
        "-tt".as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.starts_with("1000001.999999 "), "{text}");
    let mut expected = pcap(0xa1b2_c3d4, 1);
    expected.truncate(24 + 17 + 18);
    assert_eq!(std::fs::read(&out).expect("the written file"), expected);

    // --count counts the written packets.
    let output = tcpdump(&[
        "-r".as_ref(),
        input.as_os_str(),
        "-w".as_ref(),
        out.as_os_str(),
        "--count".as_ref(),
        "-U".as_ref(),
    ]);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "3 packets\n");
}

#[test]
fn time_stamps_follow_the_precision_of_the_run() {
    // A file read with another precision is written with that precision,
    // its time stamps scaled. sf-pcap.c, sf_write_header.
    let input = scratch("micro.pcap");
    std::fs::write(&input, pcap(0xa1b2_c3d4, 1)).expect("the test file");
    let output = tcpdump(&[
        "-r".as_ref(),
        input.as_os_str(),
        "--nano".as_ref(),
        "-w".as_ref(),
        "-".as_ref(),
    ]);
    let written = output.stdout;
    assert_eq!(written.get(..4), Some(&0xa1b2_3c4du32.to_ne_bytes()[..]));
    assert_eq!(written.get(28..32), Some(&999_999_000u32.to_ne_bytes()[..]));
}

#[test]
fn errors_are_reported_like_in_the_original() {
    let input = scratch("errors.pcap");
    let failed = |linktype: u32, wfile: &std::ffi::OsStr, message: &str| {
        std::fs::write(&input, pcap(0xa1b2_c3d4, linktype)).expect("the test file");
        let output = tcpdump(&["-r".as_ref(), input.as_os_str(), "-w".as_ref(), wfile]);
        assert_eq!(output.status.code(), Some(1), "{message}");
        assert!(output.stdout.is_empty(), "{message}");
        let err = String::from_utf8_lossy(&output.stderr);
        let last = err.lines().last().unwrap_or_default();
        // The name of the program is the file name of the executable.
        let program = Path::new(env!("CARGO_BIN_EXE_tcpdump"))
            .file_name()
            .expect("a file name")
            .to_string_lossy();
        assert_eq!(last, format!("{program}: {message}"));
    };
    failed(1, "".as_ref(), "an empty string is not a valid file name");
    // pcap-common.c, dlt_to_linktype has no value for 13.
    failed(
        13,
        "-".as_ref(),
        "-: link-layer type 13 isn't supported in savefiles",
    );
    let missing = scratch("missing").join("x.pcap");
    let message = format!("{}: No such file or directory", missing.display());
    failed(1, missing.as_os_str(), &message);
}
