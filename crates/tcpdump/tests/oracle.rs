//! Runs the test suite of the original the way its `tests/TESTrun` script
//! does and compares the output with the expected files byte for byte.
//!
//! The tests that pass are recorded in `tests/PASSING.txt`, and in
//! `tests/PASSING_SMB.txt` for the build with the feature `smb`. The record
//! only grows. A recorded test that fails breaks the run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Build settings of config.h that the port stands for. TESTrun reads them
/// from config.h, and the port has no such file.
#[cfg(not(feature = "smb"))]
const CONFIG_H: &[&str] = &["HAVE_LIBCRYPTO"];
#[cfg(feature = "smb")]
const CONFIG_H: &[&str] = &["HAVE_LIBCRYPTO", "ENABLE_SMB"];

/// The record of passing tests. The build with SMB skips the tests of the
/// build without it, so it has a record of its own.
const RECORD: &str = if cfg!(feature = "smb") {
    "tests/PASSING_SMB.txt"
} else {
    "tests/PASSING.txt"
};

/// The build settings of a run. TESTrun, loadconfighash, adds to config.h
/// what the program answers to `--fp-type` and `--time-t-size`.
fn config(bin: &Path) -> &'static [String] {
    static CONFIG: OnceLock<Vec<String>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        let ask = |option: &str| {
            let out = Command::new(bin)
                .arg(option)
                .output()
                .unwrap_or_else(|e| panic!("{} {option}: {e}", bin.display()));
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let mut config: Vec<String> = CONFIG_H.iter().map(|&k| k.to_owned()).collect();
        // Perl compares the line with `==`, as numbers.
        let fp_type = ask("--fp-type").parse::<f64>().ok();
        config.push(if fp_type == Some(9877.895) {
            "HAVE_FPTYPE1".to_owned()
        } else {
            "HAVE_FPTYPE2".to_owned()
        });
        if ask("--time-t-size").parse::<f64>().ok() == Some(64.0) {
            config.push("HAVE_TIME_T_64".to_owned());
        }
        config
    })
}

/// A run that takes longer counts as a failure, so that an endless loop on a
/// damaged packet cannot stall the suite.
const TIME_LIMIT: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Clone, PartialEq)]
pub struct TestCase {
    pub name: String,
    pub input: String,
    pub output: String,
    pub args: String,
    config_set: Option<String>,
    config_unset: Option<String>,
}

impl TestCase {
    /// Test names repeat in TESTLIST, the pair of name and output file is unique.
    pub fn id(&self) -> String {
        format!("{} {}", self.name, self.output)
    }

    /// The file that keeps the output of the test, unique in TESTrun.
    fn output_file(&self) -> String {
        format!("{}.{}", self.name, self.output)
    }

    /// TESTrun, runOneComplexTest.
    fn is_skipped<S: AsRef<str>>(&self, config: &[S]) -> bool {
        let has = |key: &Option<String>| {
            key.as_deref()
                .is_some_and(|k| config.iter().any(|c| c.as_ref() == k))
        };
        (self.config_set.is_some() && !has(&self.config_set)) || has(&self.config_unset)
    }

    /// The command line that TESTrun builds in runtest.
    fn command_args(&self, tests_dir: &Path) -> Vec<String> {
        let test_args = if self.args.contains("SPECIAL_t") {
            self.args.replacen(" SPECIAL_t", "", 1)
        } else {
            format!("-tttt {}", self.args)
        };
        let test_args = test_args.replacen("@TESTDIR@", &tests_dir.to_string_lossy(), 1);
        let input = tests_dir.join(&self.input).to_string_lossy().into_owned();
        let mut args = vec!["-#".to_owned(), "-n".to_owned(), "-r".to_owned(), input];
        args.extend(split_args(&test_args));
        args
    }
}

/// TESTrun, runSimpleTests.
fn parse_testlist(text: &str) -> Vec<TestCase> {
    let mut cases = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut words = line.split_whitespace();
        let mut field = || words.next().map(str::to_owned);
        let (Some(name), Some(input), Some(output)) = (field(), field(), field()) else {
            panic!("TESTLIST line with less than three fields: {line}");
        };
        let args = words.collect::<Vec<_>>().join(" ");
        cases.push(TestCase {
            name,
            input,
            output,
            args,
            ..TestCase::default()
        });
    }
    cases
}

/// Reads a `*.tests` file. It is a Perl list of hashes with string values in
/// single quotes, and this is all of Perl that the reader knows.
fn parse_complex_tests(text: &str) -> Vec<TestCase> {
    let mut cases = Vec::new();
    let mut fields: Option<BTreeMap<String, String>> = None;
    let mut key: Option<String> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '{' => {
                fields = Some(BTreeMap::new());
                key = None;
            }
            '}' => {
                if let Some(mut fields) = fields.take() {
                    let mut required = |key: &str| {
                        fields
                            .remove(key)
                            .unwrap_or_else(|| panic!("test without {key}"))
                    };
                    cases.push(TestCase {
                        name: required("name"),
                        input: required("input"),
                        output: required("output"),
                        args: fields.remove("args").unwrap_or_default(),
                        config_set: fields.remove("config_set"),
                        config_unset: fields.remove("config_unset"),
                    });
                }
            }
            '\'' => {
                let value: String = chars.by_ref().take_while(|&c| c != '\'').collect();
                if let (Some(fields), Some(key)) = (fields.as_mut(), key.take()) {
                    fields.insert(key, value);
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(&next) = chars.peek() {
                    if !next.is_ascii_alphanumeric() && next != '_' {
                        break;
                    }
                    word.push(next);
                    chars.next();
                }
                key = Some(word);
            }
            _ => {}
        }
    }
    cases
}

/// Splits a command line like the shell does. The test lists quote with
/// double quotes only.
fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current: Option<String> = None;
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.get_or_insert_default();
            }
            c if c.is_whitespace() && !quoted => args.extend(current.take()),
            c => current.get_or_insert_default().push(c),
        }
    }
    args.extend(current);
    args
}

/// TESTrun runs TESTLIST first and the `*.tests` files after it.
pub fn load_cases(tests_dir: &Path) -> Vec<TestCase> {
    let read = |path: &Path| {
        let bytes = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let mut cases = parse_testlist(&read(&tests_dir.join("TESTLIST")));
    let mut files: Vec<PathBuf> = fs::read_dir(tests_dir)
        .expect("tests directory of the original")
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "tests"))
        .collect();
    files.sort();
    for file in files {
        cases.extend(parse_complex_tests(&read(&file)));
    }
    cases
}

#[derive(Debug, Clone, PartialEq)]
enum Outcome {
    Passed,
    Failed(String),
    /// The program panicked or the system stopped it, which no input may
    /// cause.
    Crashed(String),
    Skipped,
}

/// The start of the message of a panic on stderr.
const PANIC: &[u8] = b"panicked at";

/// Whether an exit status comes from a panic, which exits with 101, or
/// from the system, such as a stack overflow. The original exits with 0, 1
/// or 2.
fn crashed(code: Option<i32>) -> bool {
    !matches!(code, Some(0..=100))
}

/// Describes the first line that differs, with the column of the first
/// differing byte. Lines are cut to a window around that column.
fn first_difference(expected: &[u8], actual: &[u8]) -> String {
    const BEFORE: usize = 40;
    const WIDTH: usize = 120;
    let mut want = expected.split(|&b| b == b'\n');
    let mut got = actual.split(|&b| b == b'\n');
    let mut number = 1;
    loop {
        let (w, g) = (want.next(), got.next());
        if w != g || w.is_none() {
            let (wl, gl) = (w.unwrap_or_default(), g.unwrap_or_default());
            let column = wl.iter().zip(gl).take_while(|(a, b)| a == b).count();
            let from = column.saturating_sub(BEFORE);
            let show = |line: Option<&[u8]>| match line {
                Some(line) => {
                    let part = line.get(from..).unwrap_or_default();
                    let cut = part.get(..WIDTH).unwrap_or(part);
                    let dots = |more: bool| if more { "..." } else { "" };
                    format!(
                        "{}{}{}",
                        dots(from > 0),
                        cut.escape_ascii(),
                        dots(cut.len() < part.len())
                    )
                }
                None => "<end of output>".to_owned(),
            };
            return format!(
                "line {number}, column {}\n    want: {}\n    got:  {}",
                column + 1,
                show(w),
                show(g)
            );
        }
        number += 1;
    }
}

/// The line that TESTrun appends to the output on Windows when the exit
/// status is not zero. Perl's system() gives the low 8 bits of the status,
/// shifted left.
fn exit_line(code: i32) -> Option<String> {
    let code = code & 0xff;
    (code != 0).then(|| format!("EXIT CODE {:08x}: dump:0 code: {code}\n", code << 8))
}

/// Checks the run against the record of passing tests and adds the new ones.
/// The record is replaced as a whole, so that an interrupted run cannot
/// leave it cut.
pub(crate) fn update_record(path: &Path, passed: &BTreeSet<String>) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let recorded: BTreeSet<&str> = text.lines().collect();
    let lost: Vec<&str> = recorded
        .iter()
        .copied()
        .filter(|id| !passed.contains(*id))
        .collect();
    if !lost.is_empty() {
        return Err(format!(
            "tests recorded in {} fail now: {lost:?}",
            path.display()
        ));
    }
    if passed.len() == recorded.len() {
        return Ok(());
    }
    let mut text = String::new();
    for id in passed {
        text.push_str(id);
        text.push('\n');
    }
    let temp = path.with_extension("txt.new");
    let replace = || -> io::Result<()> {
        fs::write(&temp, &text)?;
        fs::rename(&temp, path)
    };
    replace().map_err(|e| format!("{}: {e}", path.display()))
}

/// TESTrun, runtest.
fn run_case(bin: &Path, tests_dir: &Path, new_dir: &Path, case: &TestCase) -> Outcome {
    if case.is_skipped(config(bin)) {
        return Outcome::Skipped;
    }
    let expected_path = tests_dir.join(&case.output);
    // TESTrun compares the standard error stream as well when a file with
    // the expected one exists. No test of this version has such a file.
    if tests_dir.join(format!("{}.stderr", case.output)).exists() {
        return Outcome::Failed("an expected standard error stream is not supported".to_owned());
    }
    let base = case.output_file();
    let out_path = new_dir.join(&base);
    let create = |path: &Path| File::create(path).expect("file for the output of a test");
    let err_path = new_dir.join(format!("{base}.stderr"));
    let child = Command::new(bin)
        .args(case.command_args(tests_dir))
        .env("TZ", "GMT0")
        .stdin(Stdio::null())
        .stdout(create(&out_path))
        .stderr(create(&err_path))
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) => return Outcome::Failed(format!("failed to run: {e}")),
    };
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < TIME_LIMIT => thread::sleep(Duration::from_millis(2)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Outcome::Failed("no exit within the time limit".to_owned());
            }
        }
    };
    if crashed(status.code()) {
        return Outcome::Crashed(format!("crashed with {status}"));
    }
    // A panic exits with 101, and its message goes to stderr in any case.
    let errors = fs::read(&err_path).unwrap_or_default();
    if errors.windows(PANIC.len()).any(|w| w == PANIC) {
        return Outcome::Crashed(format!("panicked, exit {status}"));
    }
    let mut actual = fs::read(&out_path).expect("output of a test");
    if let Some(line) = exit_line(status.code().unwrap_or(-1)) {
        actual.extend(crate::text(&line).bytes());
    }
    match fs::read(&expected_path) {
        Ok(expected) => {
            let expected = crate::text_bytes(&expected);
            if expected == actual {
                Outcome::Passed
            } else {
                Outcome::Failed(first_difference(&expected, &actual))
            }
        }
        Err(e) => Outcome::Failed(format!("{}: {e}", expected_path.display())),
    }
}

fn run_all(bin: &Path, tests_dir: &Path, new_dir: &Path, cases: &[TestCase]) -> Vec<Outcome> {
    let next = AtomicUsize::new(0);
    let outcomes = Mutex::new(vec![Outcome::Skipped; cases.len()]);
    let workers = thread::available_parallelism().map_or(4, |n| n.get());
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(case) = cases.get(index) else { break };
                    let outcome = run_case(bin, tests_dir, new_dir, case);
                    outcomes.lock().expect("no worker panics with the lock")[index] = outcome;
                }
            });
        }
    });
    outcomes
        .into_inner()
        .expect("no worker panics with the lock")
}

#[test]
fn original_test_suite() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let tests_dir = root.join("upstream/tests");
    assert!(
        tests_dir.join("TESTLIST").is_file(),
        "the original is missing, clone its release tag into upstream/"
    );
    let cases = load_cases(&tests_dir);
    // The file system of Windows ignores the case of letters.
    let files: BTreeSet<String> = cases
        .iter()
        .map(|case| case.output_file().to_lowercase())
        .collect();
    assert_eq!(
        files.len(),
        cases.len(),
        "the output file of a test repeats"
    );

    let new_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("NEW");
    fs::create_dir_all(&new_dir).expect("directory for the output of the tests");
    let bin = Path::new(env!("CARGO_BIN_EXE_tcpdump"));
    let outcomes = run_all(bin, &tests_dir, &new_dir, &cases);

    let mut passed = BTreeSet::new();
    let mut failed = Vec::new();
    let mut crashes = Vec::new();
    let mut skipped = 0;
    for (case, outcome) in cases.iter().zip(&outcomes) {
        match outcome {
            Outcome::Passed => {
                passed.insert(case.id());
            }
            Outcome::Failed(why) => failed.push((case, why)),
            Outcome::Crashed(why) => crashes.push(format!("{}: {why}", case.id())),
            Outcome::Skipped => skipped += 1,
        }
    }
    println!(
        "original test suite: {} passed, {} failed, {skipped} skipped",
        passed.len(),
        failed.len() + crashes.len()
    );
    for (case, why) in failed.iter().take(5) {
        println!("  {}: {why}", case.id());
    }

    if let Err(e) = update_record(&root.join(RECORD), &passed) {
        panic!("{e}");
    }
    assert!(
        crashes.is_empty(),
        "crashes:
{}",
        crashes.join(
            "
"
        )
    );
}

/// `-T` sends every UDP packet to the printer of the type. The ports of
/// these files lead to the same printer, so the output stays that of the
/// test. print-udp.c, udp_print.
#[test]
fn t_sends_udp_to_the_printer_of_the_type() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream/tests");
    let new_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("packet-type");
    fs::create_dir_all(&new_dir).expect("directory for the output of the tests");
    let bin = Path::new(env!("CARGO_BIN_EXE_tcpdump"));
    for (name, args) in [
        ("vxlan", "-T vxlan -e"),
        ("someip1", "-T someip"),
        ("someip2", "-T someip"),
    ] {
        let case = TestCase {
            name: name.to_owned(),
            input: format!("{name}.pcap"),
            output: format!("{name}.out"),
            args: args.to_owned(),
            ..TestCase::default()
        };
        let outcome = run_case(bin, &tests_dir, &new_dir, &case);
        assert_eq!(outcome, Outcome::Passed, "{args} on {name}");
    }
}

/// Runs the cases of `tests/<dir>/CASES`, one per line with the name, the
/// capture, the expected output and the options, and returns their number.
fn run_extra_cases(dir: &str) -> usize {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests")
        .join(dir);
    let new_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(dir);
    fs::create_dir_all(&new_dir).expect("directory for the output of the tests");
    let bin = Path::new(env!("CARGO_BIN_EXE_tcpdump"));
    let cases = fs::read_to_string(tests_dir.join("CASES")).expect("CASES");
    let mut count = 0;
    for line in cases.lines() {
        let mut parts = line.splitn(4, ' ');
        let mut next = || parts.next().unwrap_or_default().to_owned();
        let mut case = TestCase {
            name: next(),
            input: next(),
            output: next(),
            args: next(),
            ..TestCase::default()
        };
        // The SMB build of the original prints some packets in full, and
        // maint/smb_outputs.py writes its output where it differs.
        if cfg!(feature = "smb") {
            let smb = case.output.replace(".out", ".smb.out");
            if tests_dir.join(&smb).exists() {
                case.output = smb;
            }
        }
        let outcome = run_case(bin, &tests_dir, &new_dir, &case);
        assert_eq!(outcome, Outcome::Passed, "{line}");
        count += 1;
    }
    count
}

/// The tests of the original have no IS-IS or RSVP signature and no valid
/// TCP-MD5 one. maint/signed_pcaps.py writes captures with them, and their
/// expected outputs come from a build of the original.
#[test]
fn signatures_check_with_the_secret_of_m() {
    assert_eq!(run_extra_cases("signed"), 6);
}

/// The tests of the original never reach some printers.
/// maint/printer_pcaps.py writes captures for them, and their expected
/// outputs come from a build of the original.
#[test]
fn printers_without_original_tests_match_the_original() {
    assert_eq!(run_extra_cases("printers"), 209);
}

/// Captures where the port once printed something else than the original.
/// Their expected outputs come from a build of the original, written by
/// maint/regress_outputs.py.
#[test]
fn regressions_match_the_original() {
    assert_eq!(run_extra_cases("regress"), 10);
}

/// Some CVEs of the original were fixed without a test. maint/cve_pcaps.py
/// writes captures for them, and their expected outputs come from a build
/// of the original.
#[test]
fn cves_without_original_tests_match_the_original() {
    assert_eq!(run_extra_cases("cve"), 14);
}

/// The tests of the original reach little of the SMB printer.
/// maint/smb_pcaps.py writes captures for it, and their expected outputs
/// come from the SMB build of the original.
#[cfg(feature = "smb")]
#[test]
fn smb_matches_the_original() {
    assert_eq!(run_extra_cases("smb"), 7);
}

#[test]
fn panics_and_system_stops_are_crashes() {
    assert!(!crashed(Some(0)));
    assert!(!crashed(Some(1)));
    assert!(crashed(Some(101)));
    // A stack overflow on Windows.
    assert!(crashed(Some(0xC00000FDu32 as i32)));
    // A signal on Unix.
    assert!(crashed(None));
}

#[test]
fn testlist_lines_are_split_into_fields() {
    let text = "# comment\n\nprint-x\t\tprint-flags.pcap\tprint-x.out\t-x\n\
                tcp_rst_data tcp_rst_data.pcap tcp_rst_data.out\n\
                nano t.pcap t.out -q --nano SPECIAL_t\n";
    let cases = parse_testlist(text);
    assert_eq!(cases.len(), 3);
    assert_eq!(cases[0].id(), "print-x print-x.out");
    assert_eq!(cases[0].input, "print-flags.pcap");
    assert_eq!(cases[0].args, "-x");
    assert_eq!(cases[1].args, "");
    assert_eq!(cases[2].args, "-q --nano SPECIAL_t");
}

#[test]
fn complex_tests_are_read_from_perl_hashes() {
    let text = "# -*- perl -*-\n# It isn't Perl that reads this.\n$testlist = [\n    {\n\
                \tconfig_set => 'HAVE_LIBCRYPTO',\n\tconfig_unset => 'HAVE_CAPSICUM',\n\
                \tname => 'esp4', # the name\n\tinput => 'in.pcap',\n\toutput => 'esp2.out',\n\
                \targs   => '-E \"file @TESTDIR@/esp-secrets.txt\"',\n    },\n\n\
                    {\n\tname => 'eapon1',\n\tinput => 'eapon1.pcap',\n\toutput => 'eapon1.out'\n    },\n];\n\n1;\n";
    let cases = parse_complex_tests(text);
    assert_eq!(cases.len(), 2);
    assert_eq!(cases[0].name, "esp4");
    assert_eq!(cases[0].config_set.as_deref(), Some("HAVE_LIBCRYPTO"));
    assert_eq!(cases[0].config_unset.as_deref(), Some("HAVE_CAPSICUM"));
    assert_eq!(cases[0].args, "-E \"file @TESTDIR@/esp-secrets.txt\"");
    assert_eq!(
        cases[1],
        TestCase {
            name: "eapon1".to_owned(),
            input: "eapon1.pcap".to_owned(),
            output: "eapon1.out".to_owned(),
            ..TestCase::default()
        }
    );
}

#[test]
fn tests_are_skipped_by_the_build_settings() {
    let case = |set: Option<&str>, unset: Option<&str>| TestCase {
        config_set: set.map(str::to_owned),
        config_unset: unset.map(str::to_owned),
        ..TestCase::default()
    };
    let config = ["HAVE_TIME_T_64"];
    assert!(!case(None, None).is_skipped(&config));
    assert!(!case(Some("HAVE_TIME_T_64"), None).is_skipped(&config));
    assert!(case(Some("ENABLE_SMB"), None).is_skipped(&config));
    assert!(!case(None, Some("ENABLE_SMB")).is_skipped(&config));
    assert!(case(None, Some("HAVE_TIME_T_64")).is_skipped(&config));
    assert!(case(Some("HAVE_TIME_T_64"), Some("HAVE_TIME_T_64")).is_skipped(&config));
}

#[test]
fn command_line_follows_testrun() {
    let dir = Path::new("T");
    let input = dir.join("a.pcap").to_string_lossy().into_owned();
    let case = |args: &str| TestCase {
        input: "a.pcap".to_owned(),
        args: args.to_owned(),
        ..TestCase::default()
    };
    assert_eq!(
        case("").command_args(dir),
        ["-#", "-n", "-r", &input, "-tttt"]
    );
    assert_eq!(
        case("-T lmp -v").command_args(dir),
        ["-#", "-n", "-r", &input, "-tttt", "-T", "lmp", "-v"]
    );
    assert_eq!(
        case("-q --nano SPECIAL_t").command_args(dir),
        ["-#", "-n", "-r", &input, "-q", "--nano"]
    );
    assert_eq!(
        case("-E \"file @TESTDIR@/s.txt\"").command_args(dir),
        ["-#", "-n", "-r", &input, "-tttt", "-E", "file T/s.txt"]
    );
}

#[test]
fn arguments_are_split_like_in_the_shell() {
    assert_eq!(split_args("  -v   -e "), ["-v", "-e"]);
    assert_eq!(split_args("-E \"a b\"c \"\""), ["-E", "a bc", ""]);
    assert!(split_args(" ").is_empty());
}

#[test]
fn first_difference_names_the_line_and_column() {
    let report = first_difference(b"a\nb\nc\n", b"a\nx\nc\n");
    assert_eq!(report, "line 2, column 1\n    want: b\n    got:  x");
    let report = first_difference(b"a\n", b"a\nb\n");
    assert_eq!(report, "line 2, column 1\n    want: \n    got:  b");
    let report = first_difference(b"a\nb", b"a");
    assert_eq!(
        report,
        "line 2, column 1\n    want: b\n    got:  <end of output>"
    );
    let report = first_difference(b"ab\tc\r\n", b"ab\tc\n");
    assert_eq!(
        report,
        "line 1, column 5\n    want: ab\\tc\\r\n    got:  ab\\tc"
    );
}

#[test]
fn first_difference_shows_a_window_around_the_column() {
    let want = [b"x".repeat(200), b"A".to_vec(), b"y".repeat(200)].concat();
    let got = [b"x".repeat(200), b"B".to_vec(), b"y".repeat(200)].concat();
    let report = first_difference(&want, &got);
    let line = |c: &str| format!("...{}{c}{}...", "x".repeat(40), "y".repeat(79));
    assert_eq!(
        report,
        format!(
            "line 1, column 201\n    want: {}\n    got:  {}",
            line("A"),
            line("B")
        )
    );
}

#[test]
fn exit_line_follows_testrun_on_windows() {
    assert_eq!(exit_line(0), None);
    assert_eq!(exit_line(256), None);
    assert_eq!(
        exit_line(1).as_deref(),
        Some("EXIT CODE 00000100: dump:0 code: 1\n")
    );
    assert_eq!(
        exit_line(-1).as_deref(),
        Some("EXIT CODE 0000ff00: dump:0 code: 255\n")
    );
}

/// The CVE numbers in a text, such as `CVE-2017-12893`, in order and without
/// repeats. CHANGES also names further CVEs of the same year by number alone,
/// as in `CVE-2015-2153, 2154, 2155`.
fn cve_numbers(text: &str) -> BTreeSet<String> {
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let mut found = BTreeSet::new();
    for (at, _) in text.match_indices("CVE-") {
        let rest = &text[at + 4..];
        let year = digits(rest);
        let mut tail = rest.get(year + 1..).unwrap_or("");
        let id = digits(tail);
        if year != 4 || rest.as_bytes().get(4) != Some(&b'-') || id < 4 {
            continue;
        }
        found.insert(format!("CVE-{}", &rest[..year + 1 + id]));
        tail = &tail[id..];
        while let Some(next) = tail.strip_prefix(',') {
            let next = next.trim_start();
            let id = digits(next);
            if id < 4 {
                break;
            }
            found.insert(format!("CVE-{}-{}", &rest[..year], &next[..id]));
            tail = &next[id..];
        }
    }
    found
}

/// `tests/CVE.txt`, which `maint/cve_corpus.py` writes from the history of
/// the original, names a line for every CVE of its CHANGES file and of its
/// commit messages with the tests that came with the fix or that this
/// project has for it. Each test of the original passes, in the build with
/// SMB or without it, unless both builds skip it.
#[test]
fn tests_of_fixed_cves_pass() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read =
        |path: &str| fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
    let corpus = read("tests/CVE.txt");
    let listed: BTreeSet<String> = corpus
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    let missing: Vec<String> = cve_numbers(&read("upstream/CHANGES"))
        .difference(&listed)
        .cloned()
        .collect();
    assert!(missing.is_empty(), "not in tests/CVE.txt: {missing:?}");

    let passing: BTreeSet<String> = [read("tests/PASSING.txt"), read("tests/PASSING_SMB.txt")]
        .iter()
        .flat_map(|record| record.lines().filter_map(|l| l.split_whitespace().next()))
        .map(str::to_owned)
        .collect();
    let cases = load_cases(&root.join("upstream/tests"));
    let builds: [&[&str]; 2] = [
        &["HAVE_LIBCRYPTO", "HAVE_FPTYPE1", "HAVE_TIME_T_64"],
        &[
            "HAVE_LIBCRYPTO",
            "HAVE_FPTYPE1",
            "HAVE_TIME_T_64",
            "ENABLE_SMB",
        ],
    ];
    let unit_tests = read("crates/tcpdump/src/tcpdump.rs");
    for line in corpus.lines() {
        for test in line.split_whitespace().skip(1).filter(|&t| t != "-") {
            if let Some(name) = test.strip_prefix("unit/") {
                assert!(
                    unit_tests.contains(&format!("    #[test]\n    fn {name}() {{")),
                    "{line}: no test {test}"
                );
                continue;
            }
            // A capture of this project, which the tests of its folder run.
            if let Some((dir, name)) = test.split_once('/') {
                let listed = read(&format!("tests/{dir}/CASES"));
                assert!(
                    listed.lines().any(|l| l.split(' ').next() == Some(name)),
                    "{line}: no case {test}"
                );
                continue;
            }
            let named: Vec<&TestCase> = cases.iter().filter(|c| c.name == test).collect();
            assert!(!named.is_empty(), "{line}: no test {test}");
            let skipped = named
                .iter()
                .all(|c| builds.iter().all(|config| c.is_skipped(config)));
            assert!(
                passing.contains(test) || skipped,
                "{line}: {test} does not pass"
            );
        }
    }
}

#[test]
fn cve_numbers_are_found_in_text() {
    let found = cve_numbers(
        "CVE-2017-12893/SMB, (CVE-2018-14468) CVE-2016- CVE-201-1234 CVE-2015-2153, 2154, 2155: kday, 12",
    );
    let expected: BTreeSet<String> = [
        "CVE-2017-12893",
        "CVE-2018-14468",
        "CVE-2015-2153",
        "CVE-2015-2154",
        "CVE-2015-2155",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    assert_eq!(found, expected);
}

#[test]
fn record_of_passing_tests_only_grows() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("record");
    fs::create_dir_all(&dir).expect("directory for the test");
    let path = dir.join("PASSING.txt");
    let set = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect();

    let _ = fs::remove_file(&path);
    let missing = update_record(&path, &set(&["a"]));
    assert!(missing.is_err(), "a missing record is an error");

    fs::write(&path, "").expect("record");
    assert_eq!(update_record(&path, &set(&["b x", "a y"])), Ok(()));
    assert_eq!(
        fs::read_to_string(&path).ok().as_deref(),
        Some("a y\nb x\n")
    );

    assert_eq!(update_record(&path, &set(&["a y", "b x", "c z"])), Ok(()));
    assert_eq!(
        fs::read_to_string(&path).ok().as_deref(),
        Some("a y\nb x\nc z\n")
    );

    let lost = update_record(&path, &set(&["a y", "d"]));
    assert!(lost.is_err_and(|e| e.contains("[\"b x\", \"c z\"]")));
    assert_eq!(
        fs::read_to_string(&path).ok().as_deref(),
        Some("a y\nb x\nc z\n"),
        "a failed check leaves the record alone"
    );
}
