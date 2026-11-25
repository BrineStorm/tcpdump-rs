//! Reads the capture files of the original test suite and compares the count
//! of packets and their time stamps with what the original printed.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tcpdump_rs::pcap::{Savefile, Timeval, TstampPrecision};

use crate::oracle;

/// The first line of each packet in an expected output, as the number of the
/// packet and the time stamp. With the options that TESTrun adds, a packet
/// starts a line with its number, two spaces and a date. A packet with a bad
/// record header has a note for the date, and gets `None`.
fn packet_lines(output: &[u8]) -> Vec<(u64, Option<String>)> {
    let mut packets = Vec::new();
    for line in output.split(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_start_matches(' ');
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        let (number, rest) = line.split_at(digits);
        let is_date = |text: &str| {
            let date = text.as_bytes();
            date.len() >= 10
                && date.iter().take(10).enumerate().all(|(i, b)| match i {
                    4 | 7 => *b == b'-',
                    _ => b.is_ascii_digit(),
                })
        };
        let Ok(number) = number.parse() else { continue };
        let Some(rest) = rest.strip_prefix("  ") else {
            continue;
        };
        if is_date(rest) {
            let stamp = rest.split(' ').take(2).collect::<Vec<_>>().join(" ");
            packets.push((number, Some(stamp)));
        } else if rest.starts_with("[Invalid header:") {
            packets.push((number, None));
        }
    }
    packets
}

/// The time stamp the way `-tttt` prints it, for the dates that the test
/// suite has. util-print.c, ts_date_hmsfrac_print and ts_frac_print.
pub(crate) fn date_text(ts: Timeval, nano: bool) -> String {
    let days = ts.sec.div_euclid(86400);
    let secs = ts.sec.rem_euclid(86400);
    // Days to a civil date, after the algorithm of Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    let frac = ts.usec as u32;
    let frac = if nano {
        format!("{frac:09}")
    } else {
        format!("{frac:06}")
    };
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}.{frac}")
}

/// Reads the time stamps of the packets of a file, up to its end or to the
/// first error.
pub(crate) fn read_stamps(path: &Path, precision: TstampPrecision) -> Result<Vec<Timeval>, String> {
    let mut file = Savefile::open(path.as_os_str(), precision)?;
    let mut stamps = Vec::new();
    while let Ok(Some((header, data))) = file.next_packet() {
        assert_eq!(header.caplen as usize, data.len());
        assert!(header.caplen <= file.snapshot());
        stamps.push(header.ts);
    }
    Ok(stamps)
}

#[test]
fn packets_match_the_expected_output() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let mut files = BTreeMap::new();
    let mut compared = 0;
    let mut dates = 0;
    let mut wrong = Vec::new();
    for case in oracle::load_cases(&tests_dir) {
        // A test with its own time format has no dates, and -c stops early.
        if case.args.contains("SPECIAL_t") || case.args.contains("-c") {
            continue;
        }
        let nano = case.args.contains("--nano");
        let precision = if nano {
            TstampPrecision::Nano
        } else {
            TstampPrecision::Micro
        };
        let stamps = files
            .entry((case.input.clone(), nano))
            .or_insert_with(|| read_stamps(&tests_dir.join(&case.input), precision));
        let stamps = match stamps {
            Ok(stamps) => stamps,
            Err(message) => panic!("{}: {message}", case.input),
        };
        let expected = fs::read(tests_dir.join(&case.output)).expect("expected output");
        let expected = packet_lines(&expected);
        compared += 1;
        let printed = expected.last().map_or(0, |(number, _)| *number);
        if stamps.len() as u64 != printed {
            wrong.push(format!(
                "{}: {} packets read, {printed} printed",
                case.id(),
                stamps.len()
            ));
            continue;
        }
        for (number, date) in expected {
            let ts = usize::try_from(number - 1).ok().and_then(|i| stamps.get(i));
            if let (Some(date), Some(&ts)) = (date, ts) {
                dates += 1;
                let actual = date_text(ts, nano);
                if actual != date {
                    wrong.push(format!(
                        "{}: packet {number} at {actual}, printed {date}",
                        case.id()
                    ));
                    break;
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(compared > 500, "only {compared} tests were compared");
    assert!(dates > 10000, "only {dates} time stamps were compared");
}

#[test]
fn packet_lines_are_found() {
    let output = b"    1  2001-02-03 04:05:06.938066 IP 1.2.3.4 > 5.6.7.8\n\
                   \t0x0000:  4500 003c\n\
                   \x20   2  2001-02-03 04:05:06.938122 IP truncated\n\
                   12345  2001-02-03 04:05:06.938122 IP\n\
                   \x20   7  not a date\n\
                   \x20   8 2001-02-03 one space\n";
    let stamp = |s: &str| Some(s.to_owned());
    assert_eq!(
        packet_lines(output),
        [
            (1, stamp("2001-02-03 04:05:06.938066")),
            (2, stamp("2001-02-03 04:05:06.938122")),
            (12345, stamp("2001-02-03 04:05:06.938122")),
        ]
    );
    let output = b"    1  2002-03-04 05:06:07.999999 FRF.16\n    2  [Invalid header: caplen==0]\n";
    assert_eq!(
        packet_lines(output),
        [(1, stamp("2002-03-04 05:06:07.999999")), (2, None)]
    );
    assert_eq!(packet_lines(b""), []);
}

#[test]
fn date_text_follows_gmtime() {
    let ts = |sec, usec| Timeval { sec, usec };
    assert_eq!(date_text(ts(0, 0), false), "1970-01-01 00:00:00.000000");
    // 951782400 is 2000-02-29 00:00:00 UTC, a leap day of a year divisible by 400.
    assert_eq!(
        date_text(ts(951_782_400 + 86399, 5), false),
        "2000-02-29 23:59:59.000005"
    );
    assert_eq!(
        date_text(ts(951_782_400 + 86400, 123_456_789), true),
        "2000-03-01 00:00:00.123456789"
    );
    // 4107542400 is 2100-03-01, 2100 is not a leap year.
    assert_eq!(
        date_text(ts(4_107_542_400 - 1, 0), false),
        "2100-02-28 23:59:59.000000"
    );
}
