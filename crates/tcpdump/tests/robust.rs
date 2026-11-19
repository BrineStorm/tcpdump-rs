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
    run_with(name, file, &[])
}

/// Runs the program on `file` with `-n` and the options in `args`.
fn run_with(name: &str, file: &[u8], args: &[&str]) -> (Option<i32>, String) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("robust");
    std::fs::create_dir_all(&dir).expect("a directory for the test files");
    let path = dir.join(name);
    std::fs::write(&path, file).expect("the test file");
    let output = Command::new(env!("CARGO_BIN_EXE_tcpdump"))
        .arg("-n")
        .args(args)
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
