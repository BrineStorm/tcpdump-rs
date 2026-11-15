//! Damaged and hostile capture files that must not crash the program.

use std::path::Path;
use std::process::Command;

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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("robust");
    std::fs::create_dir_all(&dir).expect("a directory for the test files");
    let path = dir.join(name);
    std::fs::write(&path, file).expect("the test file");
    let output = Command::new(env!("CARGO_BIN_EXE_tcpdump"))
        .arg("-n")
        .arg("-r")
        .arg(&path)
        .output()
        .expect("the program runs");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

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
