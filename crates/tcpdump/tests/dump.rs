//! Writing of capture files with `-w`, checked against what sf-pcap.c of
//! libpcap writes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tcpdump_rs::pcap::{Timeval, TstampPrecision};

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

    // -C asks the pipe for its position before the first packet.
    // tcpdump.c, dump_packet_and_trunc.
    let output = tcpdump(&[
        "-r".as_ref(),
        input.as_os_str(),
        "-w".as_ref(),
        "-".as_ref(),
        "-C".as_ref(),
        "1".as_ref(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, pcap(0xa1b2_c3d4, 1)[..24]);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.ends_with(&crate::text(": ftell fails on output file\n")),
        "{err}"
    );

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
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        crate::text("3 packets\n")
    );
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

/// The file header of `pcap` and `count` records of 100 bytes each.
fn pcap_of_records(count: u32) -> (Vec<u8>, Vec<Vec<u8>>) {
    let header = pcap(0xa1b2_c3d4, 1).get(..24).expect("a header").to_vec();
    let records = (0..count)
        .map(|n| {
            let mut record = Vec::new();
            for field in [n, 0, 100, 100] {
                record.extend_from_slice(&field.to_ne_bytes());
            }
            record.extend(std::iter::repeat_n(n as u8, 100));
            record
        })
        .collect();
    (header, records)
}

#[test]
fn files_rotate_by_size_like_in_the_original() {
    let (header, records) = pcap_of_records(20);
    let input = scratch("twenty.pcap");
    std::fs::write(&input, [header.clone(), records.concat()].concat()).expect("the test file");
    let file = |records: &[Vec<u8>]| [header.clone(), records.concat()].concat();
    let read = |path: &Path| std::fs::read(path).expect("a written file");
    let run = |name: &Path, extra: &[&str]| {
        let mut args: Vec<&std::ffi::OsStr> = vec!["-r".as_ref(), input.as_os_str(), "-w".as_ref()];
        args.push(name.as_os_str());
        args.extend(extra.iter().map(std::ffi::OsStr::new));
        let output = tcpdump(&args);
        assert_eq!(output.status.code(), Some(0));
    };

    // A file takes packets until it is larger than 1024 bytes, so 9 packets
    // of 116 bytes after the header of 24. The first file has no number.
    // tcpdump.c, dump_packet_and_trunc and MakeFilename.
    let name = scratch("size");
    run(&name, &["-C", "1k"]);
    assert_eq!(read(&name), file(&records[..9]));
    assert_eq!(read(&scratch("size1")), file(&records[9..18]));
    assert_eq!(read(&scratch("size2")), file(&records[18..]));

    // -W numbers every file with its digits and writes over the first one.
    let name = scratch("cycle");
    run(&name, &["-C", "1k", "-W", "2"]);
    assert_eq!(read(&scratch("cycle0")), file(&records[18..]));
    assert_eq!(read(&scratch("cycle1")), file(&records[9..18]));
    assert!(!name.exists());

    // -W 1 keeps writing the same file.
    let name = scratch("single");
    run(&name, &["-C", "1k", "-W", "1"]);
    assert_eq!(read(&name), file(&records[18..]));

    // -W without -C changes nothing.
    let name = scratch("plain");
    run(&name, &["-W", "5"]);
    assert_eq!(read(&name), file(&records));
}

#[test]
fn g_names_the_file_by_the_time_of_the_run() {
    let (header, records) = pcap_of_records(3);
    let input = scratch("three-records.pcap");
    let contents = [header, records.concat()].concat();
    std::fs::write(&input, &contents).expect("the test file");
    let dir = scratch("by-time");
    std::fs::create_dir_all(&dir).expect("a directory for the files");
    let output = tcpdump(&[
        "-r".as_ref(),
        input.as_os_str(),
        "-G".as_ref(),
        "3600".as_ref(),
        "-w".as_ref(),
        dir.join("g-%Y%m%d.pcap").as_os_str(),
    ]);
    assert_eq!(output.status.code(), Some(0));
    // The run is too short for a second file, unless it starts just
    // before midnight.
    let names: Vec<String> = std::fs::read_dir(&dir)
        .expect("the directory")
        .filter_map(|entry| Some(entry.ok()?.file_name().to_string_lossy().into_owned()))
        .filter(|name| name.starts_with("g-"))
        .collect();
    let name = names.last().expect("a file");
    let date = name
        .strip_prefix("g-")
        .and_then(|n| n.strip_suffix(".pcap"));
    assert!(
        date.is_some_and(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit())),
        "{name}"
    );
    assert_eq!(std::fs::read(dir.join(name)).expect("the file"), contents);
}

/// The time stamps of `-tttt` and the names of `-G` follow the `TZ` variable.
/// A zone east of UTC with half hours moves the stamps of the test suite
/// over midnight. util-print.c, ts_date_hmsfrac_print, and tcpdump.c,
/// MakeFilename with `%z`.
#[test]
fn local_time_follows_the_zone() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let input = tests_dir.join("ptp_ethernet.pcap");
    let expected = std::fs::read_to_string(tests_dir.join("ptp_ethernet.out")).expect("the output");
    let stamps = crate::savefile::read_stamps(&input, TstampPrecision::Micro).expect("the stamps");
    let shifted: String = expected
        .lines()
        .zip(&stamps)
        .map(|(line, &ts)| {
            let east = Timeval {
                sec: ts.sec + 3 * 3600 + 30 * 60,
                ..ts
            };
            let utc = crate::savefile::date_text(ts, false);
            let local = crate::savefile::date_text(east, false);
            assert!(line.contains(&utc), "{line}");
            format!("{}\n", line.replacen(&utc, &local, 1))
        })
        .collect();
    assert_eq!(expected.lines().count(), stamps.len());
    let dir = scratch("zone");
    std::fs::create_dir_all(&dir).expect("a directory for the files");
    let output = Command::new(env!("CARGO_BIN_EXE_tcpdump"))
        .args(["-#", "-n", "-tttt", "-e", "-r"])
        .arg(&input)
        .args(["-G", "3600", "--print", "-w"])
        .arg(dir.join("z_%z.pcap"))
        .env("TZ", "XXX-3:30")
        .output()
        .expect("the program runs");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        crate::text(&shifted)
    );
    assert!(dir.join("z_+0330.pcap").exists());
}

/// Without `-n` a MAC address that has no name gets the vendor of its OUI,
/// "Unknown" for those that the table of the original lacks. The packets
/// have no IP addresses, so the run asks no resolver. addrtoname.c,
/// etheraddr_string.
#[test]
fn mac_addresses_get_their_vendor_without_n() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let expected = std::fs::read_to_string(tests_dir.join("ptp_ethernet.out")).expect("the output");
    let expected: String = expected
        .lines()
        .map(|line| {
            // The number, the stamp, the source, ">" and the destination.
            let (head, rest) = line.split_once(", ethertype").expect("an Ethernet header");
            let [dst, _, src, stamp] = head.rsplitn(4, ' ').collect::<Vec<_>>()[..] else {
                panic!("{line}");
            };
            format!("{stamp} {src} (oui Unknown) > {dst} (oui Unknown), ethertype{rest}\n")
        })
        .collect();
    let output = Command::new(env!("CARGO_BIN_EXE_tcpdump"))
        .args(["-#", "-tttt", "-e", "-r"])
        .arg(tests_dir.join("ptp_ethernet.pcap"))
        .env("TZ", "GMT0")
        .output()
        .expect("the program runs");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        crate::text(&expected)
    );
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
    // tcpdump.c compiles the filter before it opens the output, and
    // init_linktype of gencode.c knows no link-layer type 13.
    failed(13, "-".as_ref(), "unknown data link type 13");
    let missing = scratch("missing").join("x.pcap");
    let message = format!("{}: No such file or directory", missing.display());
    failed(1, missing.as_os_str(), &message);
}

/// The lines of a `.out` file of the original with the packet numbers of
/// `-#` moved on by `skip`. print.c prints them with `%5u  `.
fn renumbered(out: &str, skip: u32) -> String {
    out.lines()
        .map(|line| {
            let (number, rest) = line.trim_start().split_once("  ").expect("a numbered line");
            let number: u32 = number.parse().expect("a packet number");
            format!("{:5}  {rest}\n", number + skip)
        })
        .collect()
}

/// `-V` reads the files that a list names one after another.
/// packets_captured of tcpdump.c counts on over the files, `-c` counts in
/// each file, and the printer and the filter follow the link type of each
/// file. The files after the first open with pcap_open_offline, which
/// reads them in microseconds. tcpdump.c, main.
#[test]
fn v_reads_the_files_of_a_list_like_in_the_original() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let dsa = tests_dir.join("dsa-high-vid.pcap");
    let edsa = tests_dir.join("edsa-high-vid.pcap");
    let dsa_out = std::fs::read_to_string(tests_dir.join("dsa-high-vid.out")).expect("the output");
    let edsa_out =
        std::fs::read_to_string(tests_dir.join("edsa-high-vid.out")).expect("the output");
    let list = scratch("list.txt");
    let names = [&dsa, &edsa, &dsa];
    let text: String = names
        .iter()
        .map(|name| format!("{}\n", name.display()))
        .collect();
    std::fs::write(&list, text).expect("the list");
    let run = |extra: &[&str]| {
        let mut args: Vec<&std::ffi::OsStr> = ["-#", "-n", "-tttt"].map(AsRef::as_ref).to_vec();
        args.extend(extra.iter().map(std::ffi::OsStr::new));
        args.extend(["-V".as_ref(), list.as_os_str()]);
        tcpdump(&args)
    };

    let output = run(&[]);
    assert_eq!(output.status.code(), Some(0));
    let expected = [
        renumbered(&dsa_out, 0),
        renumbered(&edsa_out, 4),
        renumbered(&dsa_out, 8),
    ];
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        crate::text(&expected.concat())
    );
    // Each file is reported with the line of -r.
    let mut err = Vec::new();
    for name in names {
        err.extend(tcpdump(&["-n".as_ref(), "-r".as_ref(), name.as_os_str()]).stderr);
    }
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&err)
    );

    let output = run(&["-c", "2"]);
    let first_two =
        |out: &str, skip| renumbered(&out.lines().take(2).collect::<Vec<_>>().join("\n"), skip);
    let expected = [
        first_two(&dsa_out, 0),
        first_two(&edsa_out, 2),
        first_two(&dsa_out, 4),
    ];
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        crate::text(&expected.concat())
    );

    let output = run(&["--count"]);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        crate::text("12 packets\n")
    );

    // ts_frac_print of util-print.c prints the microseconds of the later
    // files with nine digits.
    let output = run(&["--nano", "-c", "1"]);
    let lines: Vec<_> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        lines[0].starts_with("    1  1970-01-01 00:06:42.569821000 DSA "),
        "{lines:?}"
    );
    assert!(
        lines[1].starts_with("    2  1970-01-01 00:08:39.000888043 EDSA "),
        "{lines:?}"
    );
    assert!(
        lines[2].starts_with("    3  1970-01-01 00:06:42.000569821 DSA "),
        "{lines:?}"
    );

    // A pcap file has one link-layer header type.
    let wfile = scratch("list.pcap");
    let output = run(&["-w", wfile.to_str().expect("a path")]);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    let message = format!(": {}: new dlt does not match original\n", edsa.display());
    assert!(err.ends_with(&crate::text(&message)), "{err}");
    let single = scratch("single.pcap");
    tcpdump(&[
        "-r".as_ref(),
        dsa.as_os_str(),
        "-w".as_ref(),
        single.as_os_str(),
    ]);
    assert_eq!(std::fs::read(&wfile).ok(), std::fs::read(&single).ok());

    // A file of the list that cannot be read ends the run after the
    // packets before it.
    let missing = scratch("missing").join("x.pcap");
    std::fs::write(&list, format!("{}\n{}\n", dsa.display(), missing.display())).expect("the list");
    let output = run(&[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        crate::text(&dsa_out)
    );
    let err = String::from_utf8_lossy(&output.stderr);
    let message = format!(": {}: No such file or directory\n", missing.display());
    assert!(err.ends_with(&crate::text(&message)), "{err}");

    std::fs::write(&list, "").expect("the list");
    let output = run(&[]);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.ends_with(&crate::text(&format!(": Nothing in {}\n", list.display()))),
        "{err}"
    );

    let output = tcpdump(&["-V".as_ref(), missing.as_os_str()]);
    assert_eq!(output.status.code(), Some(1));
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.ends_with(&crate::text(
            ": Unable to open file: No such file or directory\n"
        )),
        "{err}"
    );
}

/// The name of `-i` goes to the system as the bytes of the command line,
/// and the error about it shows them unchanged. tcpdump.c, main. The own
/// capture of the port opens the interface where libpcap may be missing.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn an_interface_name_that_is_not_utf8_stays_as_it_is() {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::OsStr::from_bytes(b"no\xffsuch");
    let output = tcpdump(&["-i".as_ref(), name]);
    assert_eq!(output.status.code(), Some(1));
    let needle = b"tcpdump: no\xffsuch: ";
    assert!(
        output.stderr.windows(needle.len()).any(|w| w == needle),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
