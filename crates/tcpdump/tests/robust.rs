//! Damaged and hostile capture files that must not crash the program.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A pcap file of one Ethernet frame with the given payload.
fn ether_pcap(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2];
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    let len = u32::try_from(frame.len()).expect("a small frame");
    let mut file = Vec::new();
    for field in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 262_144, 1] {
        file.extend_from_slice(&field.to_le_bytes());
    }
    for field in [0, 0, len, len] {
        file.extend_from_slice(&field.to_le_bytes());
    }
    file.extend_from_slice(&frame);
    file
}

/// Runs the program on `file` with `-n` and returns its exit status and
/// output.
fn run(name: &str, file: &[u8]) -> (Option<i32>, String) {
    run_with(name, file, &[])
}

/// Runs the program on `file` with `-n` and the options in `args`.
fn run_with(name: &str, file: &[u8], args: &[&str]) -> (Option<i32>, String) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("robust");
    std::fs::create_dir_all(&dir).expect("a directory for the test files");
    let path = dir.join(name);
    std::fs::write(&path, file).expect("the test file");
    let out_path = dir.join(format!("{name}.out"));
    let out = std::fs::File::create(&out_path).expect("a file for the output");
    let mut child = Command::new(env!("CARGO_BIN_EXE_tcpdump"))
        .arg("-n")
        .args(args)
        .arg("-r")
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(Stdio::null())
        .spawn()
        .expect("the program runs");
    // An endless loop on a damaged packet fails the test and does not
    // stall the suite.
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("the status of the program") {
            break status;
        }
        if started.elapsed() > TIME_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{name} runs longer than {TIME_LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let stdout = std::fs::read(&out_path).expect("the output");
    (status.code(), String::from_utf8_lossy(&stdout).into_owned())
}

/// Far more than any of these files needs.
const TIME_LIMIT: Duration = Duration::from_secs(60);

#[test]
fn deeply_nested_ip_packets_do_not_overflow_the_stack() {
    // IPv4 in IPv4 as deep as the largest total length allows. A total
    // length past the end of the data is reported, and the printer goes on
    // with the data it has, print-ip.c, ip_print.
    let levels = 0xffff / 20;
    let header = [
        0x45, 0, 0xff, 0xff, 0, 0, 0, 0, 64, 4, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];
    let payload = header.repeat(levels);
    let (status, out) = run("nested-ip.pcap", &ether_pcap(0x0800, &payload));
    assert_eq!(status, Some(0));
    assert_eq!(out.matches("10.0.0.1 > 10.0.0.2").count(), levels);
}

/// An IPv6 header from ::1 to ::2 with a hop-by-hop header whose Jumbo
/// Payload option claims far more than the file has, before the header
/// `next`.
fn jumbo_ip6(next: u8) -> Vec<u8> {
    let mut unit = vec![0x60, 0, 0, 0, 0, 0, 0, 64];
    unit.extend_from_slice(&[0; 15]);
    unit.push(1);
    unit.extend_from_slice(&[0; 15]);
    unit.push(2);
    unit.extend_from_slice(&[next, 0, 0xc2, 4, 0x7f, 0xff, 0, 0]);
    unit
}

#[test]
fn deeply_nested_ip6_packets_do_not_overflow_the_stack() {
    // The Jumbo Payload option lifts the limit of the payload length, so
    // the nesting ends only with the snapshot length of the file, 262144.
    // print-ip6.c, ip6_print.
    let room = 262_144 - 14;
    for (name, next, tail) in [
        ("nested-ip6.pcap", 41, &[][..]),
        // Ethernet in IPv6, RFC 8986.
        (
            "nested-ether-ip6.pcap",
            143,
            &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0x86, 0xdd],
        ),
    ] {
        let unit = [jumbo_ip6(next), tail.to_vec()].concat();
        let levels = room / unit.len();
        let (status, out) = run(name, &ether_pcap(0x86dd, &unit.repeat(levels)));
        assert_eq!(status, Some(0), "{name}");
        assert_eq!(out.matches("::1 > ::2").count(), levels, "{name}");
    }
}

#[test]
fn deeply_nested_clnp_error_reports_do_not_overflow_the_stack() {
    // An Error Report prints the CLNP packet in its data, which can be
    // another Error Report, print-isoclns.c, clnp_print. The Ethernet
    // printer skips one byte before the OSI packet.
    let levels = 20_000;
    let header = [0x81, 11, 1, 0, 1, 0, 0, 0, 0, 0, 0];
    let mut payload = vec![0];
    payload.extend(header.repeat(levels));
    let (status, out) = run_with("nested-clnp.pcap", &ether_pcap(0xfefe, &payload), &["-v"]);
    assert_eq!(status, Some(0));
    assert_eq!(out.matches("-----original packet-----").count(), levels - 1);
    assert_eq!(
        out.lines().last(),
        Some("\tdest   address (length 0): isonsap_string: illegal length [|clnp]")
    );
}

#[test]
fn deeply_nested_bridged_ethernet_frames_do_not_overflow_the_stack() {
    // An Alteon jumbo frame has an LLC header, and a SNAP header for a
    // bridged 802.3 frame leads to another Ethernet frame after 2 bytes of
    // padding. print-ether.c, ether_common_print, and print-llc.c,
    // snap_print. With -e every Ethernet header prints its source and then
    // its destination.
    let unit = [
        0xaa, 0xaa, 0x03, 0x00, 0x80, 0xc2, 0x00, 0x07, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2,
        0x88, 0x70,
    ];
    let levels = (262_144 - 14) / unit.len();
    let file = ether_pcap(0x8870, &unit.repeat(levels));
    let (status, out) = run_with("nested-bridged.pcap", &file, &["-e"]);
    assert_eq!(status, Some(0));
    assert_eq!(
        out.matches("00:00:00:00:00:02 > 00:00:00:00:00:01").count(),
        levels + 1
    );
}

/// A generator of the same numbers on every run. xorshift64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Writes small or extreme values over 1, 2 or 4 byte fields of `data`,
/// flips bits and sometimes cuts the end. Length fields smaller than the
/// header they cover are what the cuts of a packet alone do not reach.
fn mutate(data: &mut Vec<u8>, rng: &mut Rng) {
    const SMALL: [u32; 18] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 20, 24, 0x7f, 0x80,
    ];
    const BIG: [u32; 4] = [0xffff_ffff, 0xffff_fffe, 0x8000_0000, 0x7fff_ffff];
    for _ in 0..=rng.below(3) {
        let n = data.len();
        if n == 0 {
            return;
        }
        if rng.below(10) < 3 {
            if let Some(byte) = data.get_mut(rng.below(n)) {
                *byte ^= 1 << rng.below(8);
            }
            continue;
        }
        let width = [1, 2, 2, 2, 4][rng.below(5)];
        if n < width {
            continue;
        }
        let value = match rng.below(20) {
            0..14 => SMALL[rng.below(SMALL.len())],
            14..17 => BIG[rng.below(BIG.len())],
            _ => rng.next() as u32,
        };
        let field = if rng.below(10) < 6 {
            value.to_be_bytes()[4 - width..].to_vec()
        } else {
            value.to_le_bytes()[..width].to_vec()
        };
        // Most length and type fields are in the first bytes of a header.
        let room = n - width + 1;
        let span = if rng.below(10) < 7 {
            room.min(48)
        } else {
            room
        };
        let at = rng.below(span);
        data.splice(at..at + width, field);
    }
    if rng.below(100) < 15 {
        data.truncate(rng.below(data.len().max(1)));
    }
}

/// The header of a pcap record and the packet after it.
type Record = (Vec<u8>, Vec<u8>);

/// The records of a classic pcap file in its own byte order, or nothing
/// for other formats.
fn pcap_records(file: &[u8]) -> Option<(Vec<u8>, Vec<Record>)> {
    let header = file.get(..24)?;
    let magic = header.get(..4)?;
    let little = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => return None,
    };
    let mut records = Vec::new();
    let mut rest = file.get(24..)?;
    while let Some(record) = rest.get(..16) {
        let field = record.get(8..12)?.try_into().ok()?;
        let caplen = if little {
            u32::from_le_bytes(field)
        } else {
            u32::from_be_bytes(field)
        };
        let end = 16 + usize::try_from(caplen).ok()?;
        records.push((record.to_vec(), rest.get(16..end)?.to_vec()));
        rest = rest.get(end..)?;
    }
    Some((header.to_vec(), records))
}

#[test]
fn damaged_copies_of_the_original_captures_do_not_crash() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let Ok(entries) = std::fs::read_dir(&tests_dir) else {
        panic!("the original is missing, clone its release tag into upstream/");
    };
    let mut files: Vec<_> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "pcap"))
        .collect();
    files.sort();
    let jobs: Vec<(String, Vec<u8>, &[&str])> = files
        .iter()
        .enumerate()
        .filter_map(|(index, path)| {
            let (header, records) = pcap_records(&std::fs::read(path).ok()?)?;
            let little = header.first() != Some(&0xa1);
            let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (index as u64 + 1));
            let mut file = header;
            for (record, data) in records.iter().take(50) {
                for _ in 0..32 {
                    let mut data = data.clone();
                    mutate(&mut data, &mut rng);
                    let caplen = u32::try_from(data.len()).expect("a small packet");
                    let caplen = if little {
                        caplen.to_le_bytes()
                    } else {
                        caplen.to_be_bytes()
                    };
                    file.extend_from_slice(record.get(..8).expect("a record header"));
                    file.extend_from_slice(&caplen);
                    file.extend_from_slice(record.get(12..).expect("a record header"));
                    file.extend_from_slice(&data);
                }
            }
            let options: &[&str] = match index % 3 {
                0 => &["-v"],
                1 => &["-vvv", "-e"],
                _ => &[],
            };
            let name = path.file_name()?.to_string_lossy().into_owned();
            Some((name, file, options))
        })
        .collect();
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    let crashes = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for chunk in jobs.chunks(jobs.len().div_ceil(workers)) {
            let crashes = &crashes;
            scope.spawn(move || {
                for (name, file, options) in chunk {
                    let (status, _) = run_with(&format!("damaged-{name}"), file, options);
                    if status != Some(0) && status != Some(1) {
                        crashes
                            .lock()
                            .expect("the list")
                            .push(format!("{name} {status:?}"));
                    }
                }
            });
        }
    });
    let crashes = crashes.into_inner().expect("the list");
    assert!(crashes.is_empty(), "{crashes:?}");
}
