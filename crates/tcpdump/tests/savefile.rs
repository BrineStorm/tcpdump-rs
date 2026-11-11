//! Reads the capture files of the original test suite and compares the count
//! of packets with the numbers that the original printed.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tcpdump_rs::pcap::{OpenError, Savefile, TstampPrecision};

use crate::oracle;

/// The number of the last packet in an expected output. With the options
/// that TESTrun adds, a packet starts a line with its number, two spaces
/// and a date. A packet with a bad record header has a note for the date.
fn last_packet_number(output: &[u8]) -> u64 {
    let mut last = 0;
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
        if let (Ok(number), Some(rest)) = (number.parse(), rest.strip_prefix("  "))
            && (is_date(rest) || rest.starts_with("[Invalid header:"))
        {
            last = number;
        }
    }
    last
}

/// Counts the packets of a file up to its end or to the first error.
fn count_packets(path: &Path) -> Result<u64, OpenError> {
    let mut file = Savefile::open(path.as_os_str(), TstampPrecision::Micro)?;
    let mut count = 0;
    while let Ok(Some((header, data))) = file.next_packet() {
        assert_eq!(header.caplen as usize, data.len());
        assert!(header.caplen <= file.snapshot());
        count += 1;
    }
    Ok(count)
}

#[test]
fn packet_counts_match_the_expected_output() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let mut counts = BTreeMap::new();
    let mut compared = 0;
    let mut wrong = Vec::new();
    for case in oracle::load_cases(&tests_dir) {
        // A test with its own time format has no dates, and -c stops early.
        if case.args.contains("SPECIAL_t") || case.args.contains("-c") {
            continue;
        }
        let count = counts
            .entry(case.input.clone())
            .or_insert_with(|| count_packets(&tests_dir.join(&case.input)));
        let count = match count.clone() {
            Ok(count) => count,
            Err(OpenError::NotImplemented(_)) => continue,
            Err(OpenError::Message(message)) => panic!("{}: {message}", case.input),
        };
        let expected = fs::read(tests_dir.join(&case.output)).expect("expected output");
        let expected = last_packet_number(&expected);
        compared += 1;
        if count != expected {
            wrong.push(format!(
                "{}: {count} packets read, {expected} printed",
                case.id()
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(compared > 500, "only {compared} tests were compared");
}

#[test]
fn last_packet_number_is_found() {
    let output = b"    1  2005-07-06 03:57:35.938066 IP 1.2.3.4 > 5.6.7.8\n\
                   \t0x0000:  4500 003c\n\
                   \x20   2  2005-07-06 03:57:35.938122 IP truncated\n\
                   12345  2005-07-06 03:57:35.938122 IP\n\
                   \x20   7  not a date\n\
                   \x20   8 2005-07-06 one space\n";
    assert_eq!(last_packet_number(output), 12345);
    let output = b"    1  2023-11-18 11:13:40.999999 FRF.16\n    2  [Invalid header: caplen==0]\n";
    assert_eq!(last_packet_number(output), 2);
    assert_eq!(last_packet_number(b""), 0);
}
