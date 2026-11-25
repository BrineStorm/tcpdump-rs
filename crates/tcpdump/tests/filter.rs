//! The filter tests of libpcap. `testprogs/TESTrun` of the master branch
//! lists filter expressions with the programs that `filtertest` prints for
//! them. The tests run the compiler of the port on each expression and
//! compare the program in the format of `-d`.
//!
//! The tests that pass are recorded in `tests/FILTER_PASSING.txt`. The
//! record only grows, and a recorded test that fails stops the run.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use tcpdump_rs::pcap::bpf::BpfInsn;
use tcpdump_rs::pcap::bpf_dump::bpf_dump;
use tcpdump_rs::pcap::bpf_filter::{bpf_filter, validate_filter};
use tcpdump_rs::pcap::dlt::pcap_datalink_name_to_val;
use tcpdump_rs::pcap::gencode::{Handle, compile_with_names};
use tcpdump_rs::pcap::nametoaddr::{Names, find_ether, find_network};
use tcpdump_rs::pcap::{Savefile, TstampPrecision};

use crate::oracle::update_record;

/// The test script of the master branch of libpcap.
const TESTRUN: &str = "upstream-libpcap-master/testprogs/TESTrun";

/// `MAXIMUM_SNAPLEN` of filtertest.c.
const MAXIMUM_SNAPLEN: u32 = 262_144;

/// `PCAP_NETMASK_UNKNOWN`.
const NETMASK_UNKNOWN: u32 = 0xffff_ffff;

/// A token of the Perl code that defines the tests.
#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Str(String),
    Word(String),
    Num(u32),
    Punct(&'static str),
}

/// Splits the Perl code into tokens. The code of the test blocks uses
/// single-quoted strings, numbers, calls of the skip functions and the
/// punctuation of lists and hashes.
fn tokenize(text: &str) -> Vec<Tok> {
    let bytes = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while let Some(&c) = bytes.get(i) {
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'#' => {
                while bytes.get(i).is_some_and(|&c| c != b'\n') {
                    i += 1;
                }
            }
            b'\'' => {
                // In a single-quoted string only `\\` and `\'` are escapes.
                let mut s = Vec::new();
                i += 1;
                loop {
                    match (bytes[i], bytes.get(i + 1)) {
                        (b'\'', _) => break,
                        (b'\\', Some(&next)) if next == b'\\' || next == b'\'' => {
                            s.push(next);
                            i += 2;
                        }
                        (c, _) => {
                            s.push(c);
                            i += 1;
                        }
                    }
                }
                i += 1;
                toks.push(Tok::Str(String::from_utf8(s).expect("UTF-8 string")));
            }
            b'0'..=b'9' => {
                let start = i;
                while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                toks.push(Tok::Num(text[start..i].parse().expect("number")));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while bytes
                    .get(i)
                    .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    i += 1;
                }
                toks.push(Tok::Word(text[start..i].to_string()));
            }
            _ => {
                let punct = [
                    "=>", "||", "&&", "{", "}", "[", "]", "(", ")", ",", ".", ";",
                ]
                .into_iter()
                .find(|p| text[i..].starts_with(p))
                .unwrap_or_else(|| panic!("unexpected text in {TESTRUN}: {}", &text[i..i + 40]));
                toks.push(Tok::Punct(punct));
                i += punct.len();
            }
        }
    }
    toks
}

/// A value of a key of a test block.
#[derive(Debug, Clone)]
enum Value {
    Str(String),
    List(Vec<String>),
    Num(u32),
    Undef,
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Tok {
        let tok = self.toks[self.pos].clone();
        self.pos += 1;
        tok
    }

    fn punct(&mut self, p: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Punct(q)) if *q == p) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, p: &str) {
        assert!(self.punct(p), "expected {p} at {:?}", self.peek());
    }

    /// A string with the `.` concatenation.
    fn string(&mut self) -> String {
        let mut s = String::new();
        loop {
            match self.next() {
                Tok::Str(part) => s.push_str(&part),
                tok => panic!("expected a string, found {tok:?}"),
            }
            if !self.punct(".") {
                return s;
            }
        }
    }

    /// The list of test blocks, `( { ... }, ... )`.
    fn blocks(&mut self) -> Vec<BTreeMap<String, Value>> {
        self.expect("(");
        let mut blocks = Vec::new();
        while !self.punct(")") {
            self.expect("{");
            let mut block = BTreeMap::new();
            while !self.punct("}") {
                let Tok::Word(key) = self.next() else {
                    panic!("expected a key at {:?}", self.peek());
                };
                self.expect("=>");
                let value = self.value();
                block.insert(key, value);
                self.punct(",");
            }
            blocks.push(block);
            self.punct(",");
        }
        blocks
    }

    fn value(&mut self) -> Value {
        match self.peek() {
            Some(Tok::Str(_)) => Value::Str(self.string()),
            Some(Tok::Num(n)) => {
                let n = *n;
                self.pos += 1;
                Value::Num(n)
            }
            Some(Tok::Word(w)) if w == "undef" => {
                self.pos += 1;
                Value::Undef
            }
            Some(Tok::Punct("[")) => {
                self.pos += 1;
                let mut list = Vec::new();
                while !self.punct("]") {
                    list.push(self.string());
                    self.punct(",");
                }
                Value::List(list)
            }
            _ => Value::Str(self.or_expr()),
        }
    }

    /// The skip expressions, with the precedence and the values of Perl.
    fn or_expr(&mut self) -> String {
        let mut left = self.and_expr();
        while self.punct("||") {
            let right = self.and_expr();
            if left.is_empty() {
                left = right;
            }
        }
        left
    }

    fn and_expr(&mut self) -> String {
        let mut left = self.primary();
        while self.punct("&&") {
            let right = self.primary();
            if !left.is_empty() {
                left = right;
            }
        }
        left
    }

    fn primary(&mut self) -> String {
        if self.punct("(") {
            let value = self.or_expr();
            self.expect(")");
            return value;
        }
        let Tok::Word(name) = self.next() else {
            panic!("expected a skip function at {:?}", self.peek());
        };
        let mut arg = None;
        if self.punct("(") && !self.punct(")") {
            arg = Some(self.string());
            self.expect(")");
        }
        skip_function(&name, arg.as_deref())
    }
}

/// The skip functions of TESTrun and TESTlib.pm for the platform of the
/// expected outputs of tcpdump, Linux with glibc on little-endian x86-64.
/// The name databases have the lines that TESTrun asks for.
fn skip_function(name: &str, arg: Option<&str>) -> String {
    const OS: &str = "linux";
    let arg = arg.unwrap_or_default();
    match name {
        "skip_os" if arg == OS => format!("is {arg}"),
        "skip_os" => String::new(),
        "skip_os_not" if arg != OS => format!("is not {arg}"),
        "skip_os_not" => String::new(),
        // The port has neither the Linux extensions nor NO_PROTOCHAIN.
        "skip_config_def1" => String::new(),
        "skip_config_not_def1" => format!("{arg}!=1"),
        "skip_big_endian" => String::new(),
        "skip_little_endian" => "little-endian".to_string(),
        "skip_igrp9" => "is not dragonfly".to_string(),
        "skip_igrp88" => String::new(),
        "skip_no_hosts"
        | "skip_no_hosts_casecmp"
        | "skip_no_ethers"
        | "skip_no_ethers_casecmp"
        | "skip_no_networks"
        | "skip_no_networks_casecmp" => String::new(),
        _ => panic!("unknown skip function {name}"),
    }
}

/// `normalise_expected_output` of TESTrun. Leading tabs go, and so do the
/// empty lines.
fn normalise(text: &str) -> String {
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.trim_start_matches('\t');
        if line.chars().count() >= 2 {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The name databases with the lines of `@hosts_lines`, `@ethers_lines`
/// and `@networks_lines` of TESTrun, which compare names without case like
/// glibc.
#[derive(Debug)]
struct TestNames {
    hosts: String,
    ethers: String,
    networks: String,
}

impl TestNames {
    fn new(testrun: &str) -> TestNames {
        let lines = |var: &str| {
            let start = format!("my @{var} = split /\\n/, <<EOF;\n");
            let (_, rest) = testrun
                .split_once(&start)
                .expect("the lines of a name database");
            let (text, _) = rest.split_once("\nEOF\n").expect("the end of the lines");
            text.to_string()
        };
        TestNames {
            hosts: lines("hosts_lines"),
            ethers: lines("ethers_lines"),
            networks: lines("networks_lines"),
        }
    }
}

impl Names for TestNames {
    /// The order of getaddrinfo in glibc follows RFC 6724 and the system.
    /// The IPv4 addresses sorted and then the IPv6 addresses sorted is one
    /// possible order and the one that libpcap master sorts into.
    fn addrinfo(&self, name: &str) -> Option<Vec<IpAddr>> {
        let mut addrs: Vec<IpAddr> = self
            .hosts
            .lines()
            .filter_map(|line| {
                let (addr, host) = line.split_once(' ')?;
                host.eq_ignore_ascii_case(name)
                    .then(|| addr.parse().expect("an address"))
            })
            .collect();
        addrs.sort_by_key(|addr| (addr.is_ipv6(), *addr));
        (!addrs.is_empty()).then_some(addrs)
    }

    fn ether_hostton(&self, name: &str) -> Option<[u8; 6]> {
        find_ether(&self.ethers, name)
    }

    fn nametonetaddr(&self, name: &str) -> u32 {
        find_network(&self.networks, name)
    }
}

/// One test of an accept block.
struct AcceptTest {
    label: String,
    dlt: String,
    expr: String,
    snaplen: u32,
    netmask: u32,
    optimize: bool,
    expected: String,
}

/// The tests of the accept blocks and the number of tests that skip.
fn accept_tests(root: &Path) -> (Vec<AcceptTest>, usize) {
    let text = fs::read_to_string(root.join(TESTRUN)).expect("TESTrun of libpcap");
    const START: &str = "my @filter_accept_blocks = ";
    let start = text.find(START).expect("the accept blocks") + START.len();
    let mut parser = Parser {
        toks: tokenize(&text[start..text[start..].find("\n);\n").unwrap() + start + 3]),
        pos: 0,
    };
    let blocks = parser.blocks();
    let mut tests = Vec::new();
    let mut skipped = 0;
    for block in blocks {
        let get = |key: &str| block.get(key);
        let str_of = |key: &str| match get(key) {
            Some(Value::Str(s)) => Some(s.clone()),
            Some(Value::Num(n)) => Some(n.to_string()),
            _ => None,
        };
        let name = str_of("name").expect("name");
        let Some(Value::List(aliases)) = get("aliases") else {
            panic!("{name}: no aliases");
        };
        let (unopt, opt) = match get("optunopt") {
            Some(Value::Str(both)) => (Some(both.clone()), Some(both.clone())),
            _ => (str_of("unopt"), str_of("opt")),
        };
        let mut skip = str_of("skip").unwrap_or_default();
        if matches!(get("linuxext"), Some(Value::Num(1))) {
            skip = "Linux extensions".to_string();
        }
        if str_of("generate_offline_filter").is_some_and(|s| !s.is_empty()) {
            skip = "filters for savefiles of libpcap master".to_string();
        }
        let snaplen = match get("snaplen") {
            Some(Value::Num(n)) => *n,
            _ => MAXIMUM_SNAPLEN,
        };
        let netmask = str_of("netmask").map_or(NETMASK_UNKNOWN, |s| {
            let addr: std::net::Ipv4Addr = s.parse().expect("netmask");
            u32::from(addr)
        });
        for (kind, expected) in [("unopt", unopt), ("opt", opt)] {
            let Some(expected) = expected else { continue };
            for (i, expr) in aliases.iter().enumerate() {
                if !skip.is_empty() {
                    skipped += 1;
                    continue;
                }
                tests.push(AcceptTest {
                    label: format!("accept_{name}_{kind}_{i}"),
                    dlt: str_of("DLT").expect("DLT"),
                    expr: expr.clone(),
                    snaplen,
                    netmask,
                    optimize: kind == "opt",
                    expected: normalise(&expected),
                });
            }
        }
    }
    (tests, skipped)
}

/// filtertest.c, the output of `filtertest -d` or the error message.
fn run_accept(test: &AcceptTest, names: &TestNames) -> Result<String, String> {
    let dlt = match pcap_datalink_name_to_val(&test.dlt) {
        Some(dlt) => dlt,
        None => test
            .dlt
            .parse()
            .map_err(|_| format!("invalid data link type {}", test.dlt))?,
    };
    let prog = compile_with_names(
        test.expr.as_bytes(),
        Handle::LINUX,
        dlt,
        test.snaplen,
        test.optimize,
        test.netmask,
        names,
    )?;
    if !validate_filter(&prog) {
        return Err("Filter doesn't pass validation".to_string());
    }
    let mut out = Vec::new();
    bpf_dump(&prog, 1, &mut out).expect("output to a vector");
    String::from_utf8(out).map_err(|e| e.to_string())
}

#[test]
fn filter_accept_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join(TESTRUN).exists() {
        eprintln!("{TESTRUN} is missing, the filter tests skip");
        return;
    }
    let (tests, skipped) = accept_tests(&root);
    let names =
        TestNames::new(&fs::read_to_string(root.join(TESTRUN)).expect("TESTrun of libpcap"));
    let differs = master_differs(&root);
    let mut passed = BTreeSet::new();
    let mut failed = 0;
    let mut wrong = Vec::new();
    let mut stale = Vec::new();
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut errors = String::new();
    for test in &tests {
        let marked = differs.contains(&test.label);
        let reason = match run_accept(test, &names) {
            Ok(out) if out == test.expected => {
                if marked {
                    stale.push(test.label.as_str());
                }
                passed.insert(test.label.clone());
                continue;
            }
            Ok(out) => {
                let reason = if marked {
                    "the program of libpcap 1.10.7"
                } else {
                    "wrong program"
                };
                wrong.push((test, out, marked));
                reason.to_string()
            }
            Err(e) => {
                errors.push_str(&format!("{}\t{}\t{e}\n", test.label, test.expr));
                // A test that master accepts and the code of libpcap 1.10.7
                // rejects.
                if marked && !e.starts_with("** Not implemented") {
                    "rejected by libpcap 1.10.7".to_string()
                } else {
                    e
                }
            }
        };
        failed += 1;
        *reasons.entry(reason).or_default() += 1;
    }
    eprintln!(
        "filter accept tests: {} passed, {failed} failed, {skipped} skipped",
        passed.len(),
    );
    // All the wrong programs go to a file, and the first few to the output.
    let mut report = String::new();
    for (test, out, _) in &wrong {
        report.push_str(&format!(
            "{} `{}`\nexpected:\n{}got:\n{out}\n",
            test.label, test.expr, test.expected
        ));
    }
    let report_path = root.join("target/tmp/filter-wrong.txt");
    fs::create_dir_all(root.join("target/tmp")).expect("target/tmp");
    fs::write(&report_path, &report).expect("the report of wrong programs");
    // The tests that fail without a program, with the error.
    let errors_path = root.join("target/tmp/filter-errors.txt");
    fs::write(&errors_path, &errors).expect("the report of errors");
    let unmarked: Vec<_> = wrong.iter().filter(|w| !w.2).collect();
    for (test, _, _) in unmarked.iter().take(3) {
        eprintln!("wrong program for {} `{}`", test.label, test.expr);
    }
    if !unmarked.is_empty() {
        eprintln!("the programs are in {}", report_path.display());
    }
    let mut reasons: Vec<_> = reasons.into_iter().collect();
    reasons.sort_by_key(|r| std::cmp::Reverse(r.1));
    for (reason, n) in reasons.iter().take(12) {
        eprintln!("{n:6}  {reason}");
    }
    assert!(
        stale.is_empty(),
        "tests/FILTER_DIFFERS.txt marks the passing tests {stale:?}"
    );
    if let Err(e) = update_record(&root.join("tests/FILTER_PASSING.txt"), &passed) {
        panic!("{e}");
    }
}

/// One reject test of TESTrun, from tests/FILTER_REJECTS.txt.
struct RejectTest {
    label: String,
    dlt: String,
    netmask: String,
    expr: String,
    errstr: String,
    savefile: String,
    skip: String,
}

/// The rows of a file that maint/filter_tests.py writes, each with `N`
/// fields.
fn escaped_rows<const N: usize>(path: &Path) -> Vec<[String; N]> {
    let text = fs::read_to_string(path).expect("the tests of maint/filter_tests.py");
    let unescape = |field: &str| {
        let mut out = String::new();
        let mut chars = field.chars();
        while let Some(c) = chars.next() {
            match (c, c == '\\') {
                (_, true) => match chars.next() {
                    Some('t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    Some(other) => out.push(other),
                    None => {}
                },
                (c, false) => out.push(c),
            }
        }
        out
    };
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<String> = line.split('\t').map(unescape).collect();
            <[String; N]>::try_from(f).expect("the number of fields")
        })
        .collect()
}

/// The reject tests that maint/filter_tests.py takes from TESTrun.
fn reject_tests(root: &Path) -> Vec<RejectTest> {
    escaped_rows(&root.join("tests/FILTER_REJECTS.txt"))
        .into_iter()
        .map(
            |[label, dlt, netmask, expr, errstr, savefile, skip]| RejectTest {
                label,
                dlt,
                netmask,
                expr,
                errstr,
                savefile,
                skip,
            },
        )
        .collect()
}

/// inet_pton of filtertest.c for `-m`, then the order of the host. No
/// netmask is `PCAP_NETMASK_UNKNOWN`.
fn parse_netmask(text: &str) -> Result<u32, String> {
    if text.is_empty() {
        return Ok(NETMASK_UNKNOWN);
    }
    text.parse::<Ipv4Addr>()
        .map(u32::from)
        .map_err(|_| format!("invalid netmask {text}"))
}

/// One apply block of TESTrun, from tests/FILTER_APPLIES.txt.
struct ApplyBlock {
    label: String,
    netmask: String,
    expr: String,
    savefile: String,
    results: String,
    skip: String,
}

/// filtertest.c with `-r`, the result of the filter for every packet of the
/// savefile, one per line. test-util.c, print_filtering_results prints the
/// result of pcap_offline_filter with `%d`.
fn run_apply(
    root: &Path,
    block: &ApplyBlock,
    optimize: bool,
    names: &TestNames,
) -> Result<String, String> {
    let path = root
        .join("upstream-libpcap-master/tests/filter")
        .join(&block.savefile);
    let mut file = Savefile::open(OsStr::new(&path), TstampPrecision::Micro)
        .map_err(|e| format!("Failed opening: {e}"))?;
    let netmask = parse_netmask(&block.netmask)?;
    let prog = compile_with_names(
        block.expr.as_bytes(),
        Handle {
            savefile: true,
            swapped: file.is_swapped(),
            ..Handle::LINUX
        },
        file.datalink(),
        file.snapshot(),
        optimize,
        netmask,
        names,
    )?;
    if !validate_filter(&prog) {
        return Err("Filter doesn't pass validation".to_string());
    }
    let mut out = String::new();
    while let Some((h, data)) = file
        .next_packet()
        .map_err(|e| format!("pcap_next_ex() failed: {e}"))?
    {
        // The cast of `%d` to an int.
        out.push_str(&format!("{}\n", bpf_filter(&prog, data, h.len) as i32));
    }
    Ok(out)
}

#[test]
fn filter_apply_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join(TESTRUN).exists() {
        eprintln!("{TESTRUN} is missing, the filter tests skip");
        return;
    }
    let names =
        TestNames::new(&fs::read_to_string(root.join(TESTRUN)).expect("TESTrun of libpcap"));
    let differs = master_differs(&root);
    let blocks: Vec<ApplyBlock> = escaped_rows(&root.join("tests/FILTER_APPLIES.txt"))
        .into_iter()
        .map(
            |[label, netmask, expr, savefile, results, skip]| ApplyBlock {
                label,
                netmask,
                expr,
                savefile,
                results,
                skip,
            },
        )
        .collect();
    let mut passed = BTreeSet::new();
    let (mut failed, mut skipped) = (0, 0);
    let mut stale = Vec::new();
    let mut report = String::new();
    for block in &blocks {
        // TESTrun, the expected output of filtertest.
        let expected: String = block.results.split(',').map(|r| format!("{r}\n")).collect();
        for (suffix, optimize) in [("unopt", false), ("opt", true)] {
            let label = format!("{}_{suffix}", block.label);
            if !block.skip.is_empty() {
                skipped += 1;
                continue;
            }
            let got = run_apply(&root, block, optimize, &names);
            if got.as_deref() == Ok(expected.as_str()) {
                if differs.contains(&label) {
                    stale.push(label.clone());
                }
                passed.insert(label);
                continue;
            }
            failed += 1;
            let got = got.unwrap_or_else(|e| e).replace('\n', ",");
            report.push_str(&format!(
                "{label}\t{}\t{}\t{}\t{got}\n",
                block.savefile, block.expr, block.results
            ));
        }
    }
    eprintln!(
        "filter apply tests: {} passed, {failed} failed, {skipped} skipped",
        passed.len()
    );
    fs::create_dir_all(root.join("target/tmp")).expect("target/tmp");
    fs::write(root.join("target/tmp/filter-applies.txt"), &report).expect("the report of applies");
    let unmarked: Vec<&str> = report
        .lines()
        .filter(|line| {
            line.split('\t')
                .next()
                .is_some_and(|l| !differs.contains(l))
        })
        .take(3)
        .collect();
    for line in &unmarked {
        eprintln!("{line}");
    }
    assert!(
        stale.is_empty(),
        "tests/FILTER_DIFFERS.txt marks the passing tests {stale:?}"
    );
    if let Err(e) = update_record(&root.join("tests/FILTER_APPLY_PASSING.txt"), &passed) {
        panic!("{e}");
    }
}

/// The instructions of a cbpf-savefile, 8 bytes each with the code, the two
/// jumps and the operand in network byte order. test-util.c, read_cbpffile.
fn decode_program(hex: &str) -> Vec<BpfInsn> {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex of a program"))
        .collect();
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&[c0, c1, jt, jf, k0, k1, k2, k3]| BpfInsn {
            code: u16::from_be_bytes([c0, c1]),
            jt,
            jf,
            k: u32::from_be_bytes([k0, k1, k2, k3]),
        })
        .collect()
}

/// The tests of TESTrun on BPF programs written by hand. fcodetest.c without
/// `-r` validates the program and prints it with bpf_dump, and with `-r` it
/// prints the result of every packet without validating the program.
#[test]
fn filter_fcode_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join(TESTRUN).exists() {
        eprintln!("{TESTRUN} is missing, the filter tests skip");
        return;
    }
    let differs = master_differs(&root);
    let mut passed = BTreeSet::new();
    let (mut failed, mut skipped) = (0, 0);
    let mut stale = Vec::new();
    let mut report = String::new();
    for [name, code, valid, dump, savefile, results, skip] in
        escaped_rows::<7>(&root.join("tests/FILTER_FCODES.txt"))
    {
        let name = name.strip_prefix("fcode_").expect("an fcode test");
        let prog = decode_program(&code);
        let valid = valid == "1";
        let validate_label = if valid { "accept" } else { "reject" };
        let mut runs = vec![(format!("{validate_label}_fcode_{name}"), None)];
        runs.push((format!("apply_fcode_{name}"), Some(savefile.as_str())));
        for (label, savefile) in runs {
            if !skip.is_empty() {
                skipped += 1;
                continue;
            }
            let (got, expected) = match savefile {
                // TESTrun, run_fcode_accept_test passes `-q` for an empty dump.
                None => {
                    let got = if !validate_filter(&prog) {
                        Err("Filter doesn't pass validation".to_string())
                    } else if dump.is_empty() {
                        Ok(String::new())
                    } else {
                        let mut out = Vec::new();
                        bpf_dump(&prog, 1, &mut out).expect("a dump into memory");
                        Ok(String::from_utf8(out).expect("a dump in UTF-8"))
                    };
                    let expected = if valid {
                        Ok(dump.clone())
                    } else {
                        Err("Filter doesn't pass validation".to_string())
                    };
                    (got, expected)
                }
                Some(savefile) => {
                    let path = root
                        .join("upstream-libpcap-master/tests/filter")
                        .join(savefile);
                    let mut file = Savefile::open(OsStr::new(&path), TstampPrecision::Micro)
                        .expect("a savefile of libpcap");
                    let mut out = String::new();
                    while let Some((h, data)) = file.next_packet().expect("a packet") {
                        // pcap.c, pcap_offline_filter returns 0 for a program
                        // without instructions, which read_cbpffile leaves
                        // without a buffer.
                        let result = if prog.is_empty() {
                            0
                        } else {
                            bpf_filter(&prog, data, h.len)
                        };
                        out.push_str(&format!("{}\n", result as i32));
                    }
                    let expected = results.split(',').map(|r| format!("{r}\n")).collect();
                    (Ok(out), Ok(expected))
                }
            };
            if got == expected {
                if differs.contains(&label) {
                    stale.push(label.clone());
                }
                passed.insert(label);
                continue;
            }
            failed += 1;
            let escape = |r: Result<String, String>| {
                r.unwrap_or_else(|e| e)
                    .replace('\t', "\\t")
                    .replace('\n', "\\n")
            };
            let (got, expected) = (escape(got), escape(expected));
            report.push_str(&format!("{label}\t{got}\t{expected}\n"));
        }
    }
    eprintln!(
        "filter fcode tests: {} passed, {failed} failed, {skipped} skipped",
        passed.len()
    );
    fs::create_dir_all(root.join("target/tmp")).expect("target/tmp");
    fs::write(root.join("target/tmp/filter-fcodes.txt"), &report).expect("the report of fcodes");
    assert!(
        stale.is_empty(),
        "tests/FILTER_DIFFERS.txt marks the passing tests {stale:?}"
    );
    if let Err(e) = update_record(&root.join("tests/FILTER_FCODE_PASSING.txt"), &passed) {
        panic!("{e}");
    }
}

/// filtertest.c, the error that filtertest prints for a reject test, or
/// None when it accepts the filter. A savefile alone fails to open, and an
/// expression is compiled with the optimizer.
fn run_reject(root: &Path, test: &RejectTest, names: &TestNames) -> Option<String> {
    if !test.savefile.is_empty() {
        let path = root
            .join("upstream-libpcap-master/tests")
            .join(&test.savefile);
        return match Savefile::open(OsStr::new(&path), TstampPrecision::Micro) {
            Ok(_) => None,
            Err(e) => Some(format!("Failed opening: {e}")),
        };
    }
    let dlt = match pcap_datalink_name_to_val(&test.dlt) {
        Some(dlt) => dlt,
        None => match test.dlt.parse() {
            Ok(dlt) => dlt,
            Err(_) => return Some(format!("invalid data link type {}", test.dlt)),
        },
    };
    let netmask = match parse_netmask(&test.netmask) {
        Ok(netmask) => netmask,
        Err(e) => return Some(e),
    };
    let prog = match compile_with_names(
        test.expr.as_bytes(),
        Handle::LINUX,
        dlt,
        MAXIMUM_SNAPLEN,
        true,
        netmask,
        names,
    ) {
        Ok(prog) => prog,
        Err(e) => return Some(e),
    };
    (!validate_filter(&prog)).then(|| "Filter doesn't pass validation".to_string())
}

#[test]
fn filter_reject_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join(TESTRUN).exists() {
        eprintln!("{TESTRUN} is missing, the filter tests skip");
        return;
    }
    let names =
        TestNames::new(&fs::read_to_string(root.join(TESTRUN)).expect("TESTrun of libpcap"));
    let differs = master_differs(&root);
    let tests = reject_tests(&root);
    let mut passed = BTreeSet::new();
    let mut skipped = 0;
    let mut stale = Vec::new();
    let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
    let mut report = String::new();
    for test in &tests {
        if !test.skip.is_empty() {
            skipped += 1;
            continue;
        }
        let marked = differs.contains(&test.label);
        let got = run_reject(&root, test, &names);
        if got.as_deref().is_some_and(|e| e.contains(&test.errstr)) {
            if marked {
                stale.push(test.label.as_str());
            }
            passed.insert(test.label.clone());
            continue;
        }
        let reason = match (&got, marked) {
            (_, true) => "differs in libpcap 1.10.7",
            (None, false) => "accepted",
            (Some(_), false) => "another error",
        };
        *reasons.entry(reason).or_default() += 1;
        report.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            test.label,
            test.dlt,
            test.expr,
            test.errstr,
            got.as_deref().unwrap_or("<accepted>").replace('\n', "\\n")
        ));
    }
    eprintln!(
        "filter reject tests: {} passed, {} failed, {skipped} skipped",
        passed.len(),
        tests.len() - passed.len() - skipped,
    );
    for (reason, n) in &reasons {
        eprintln!("{n:6}  {reason}");
    }
    fs::create_dir_all(root.join("target/tmp")).expect("target/tmp");
    fs::write(root.join("target/tmp/filter-rejects.txt"), &report).expect("the report of rejects");
    let unmarked: Vec<&str> = report
        .lines()
        .filter(|line| {
            line.split('\t')
                .next()
                .is_some_and(|l| !differs.contains(l))
        })
        .take(3)
        .collect();
    for line in &unmarked {
        eprintln!("{line}");
    }
    assert!(
        stale.is_empty(),
        "tests/FILTER_DIFFERS.txt marks the passing tests {stale:?}"
    );
    if let Err(e) = update_record(&root.join("tests/FILTER_REJECT_PASSING.txt"), &passed) {
        panic!("{e}");
    }
}

/// The tests that tests/FILTER_DIFFERS.txt marks. Their expected programs
/// come from libpcap master and differ from the programs of 1.10.7, which
/// the port follows.
fn master_differs(root: &Path) -> BTreeSet<String> {
    let text = fs::read_to_string(root.join("tests/FILTER_DIFFERS.txt")).unwrap_or_default();
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .filter_map(|line| line.split('\t').next())
        .map(str::to_string)
        .collect()
}

#[test]
fn normalise_follows_testrun() {
    // The regular expression of TESTrun, `^[\t]*([^\t].+)$`, keeps lines
    // of at least two characters after the leading tabs.
    assert_eq!(normalise("\n\t\t(000) ret #1\n\t\tx\n\n"), "(000) ret #1\n");
}

#[test]
fn perl_values() {
    let toks = tokenize(
        r"( { name => 'a\'b\\c\d', aliases => ['x' . 'y', 'z',], skip => skip_os_not ('linux') || skip_big_endian(), n => 5, o => undef, }, )",
    );
    let blocks = Parser { toks, pos: 0 }.blocks();
    let block = &blocks[0];
    assert!(matches!(&block["name"], Value::Str(s) if s == r"a'b\c\d"));
    assert!(matches!(&block["aliases"], Value::List(l) if l == &["xy", "z"]));
    assert!(matches!(&block["skip"], Value::Str(s) if s.is_empty()));
    assert!(matches!(block["n"], Value::Num(5)));
    assert!(matches!(block["o"], Value::Undef));
}
