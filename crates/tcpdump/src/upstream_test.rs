//! Helpers for the tests that compare constants and tables with the sources
//! of the original in `upstream/`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The text of `name`, a path relative to `upstream/`.
pub fn read(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../upstream")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A decimal or hexadecimal number of C or Rust. The unsigned suffix of
/// C, as in `48U`, is dropped.
pub fn number(text: &str) -> Option<u64> {
    let text = text.strip_suffix(['u', 'U']).unwrap_or(text);
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// The `#define NAME NUMBER` and `#define NAME (1 << NUMBER)` lines of a C
/// source. Function-like macros and other values are left out.
pub fn c_defines(source: &str) -> BTreeMap<&str, u64> {
    source
        .lines()
        .filter_map(|line| {
            let line = line.trim_start().strip_prefix('#')?.trim_start();
            let mut words = line.strip_prefix("define")?.split_whitespace();
            let name = words.next()?;
            let value = words.next()?;
            if value == "(1" && words.next() == Some("<<") {
                let shift = number(words.next()?.strip_suffix(')')?)?;
                return Some((name, 1u64.checked_shl(u32::try_from(shift).ok()?)?));
            }
            Some((name, number(value)?))
        })
        .collect()
}

/// The members `NAME = NUMBER` of the enums of a C source, which tables
/// name like defines.
pub fn c_enums(source: &str) -> BTreeMap<&str, u64> {
    let mut members = BTreeMap::new();
    let mut in_enum = false;
    for line in source.lines() {
        let line = line.split("/*").next().unwrap_or("").trim();
        if line.starts_with("enum ") && line.ends_with('{') {
            in_enum = true;
        } else if line.starts_with('}') {
            in_enum = false;
        } else if in_enum && let Some((name, value)) = line.split_once('=') {
            let value = value.trim().trim_end_matches(',').trim();
            if let Some(value) = number(value) {
                members.insert(name.trim(), value);
            }
        }
    }
    members
}

/// The `pub const NAME: TYPE = NUMBER;` lines of a Rust source.
pub fn rust_constants(source: &str) -> BTreeMap<&str, u64> {
    source
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.strip_prefix("pub const ")?.split_once(": ")?;
            let value = rest.split_once(" = ")?.1.strip_suffix(';')?;
            Some((name, number(value)?))
        })
        .collect()
}

/// The strings of the array `name` of a C source, up to its closing NULL.
pub fn c_strings<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
    let start = format!("*{name}[] = {{");
    let at = source.find(&start).expect(name) + start.len();
    let body = source.get(at..).expect(name);
    body.lines()
        .map(str::trim)
        .take_while(|line| *line != "NULL")
        .filter_map(|line| line.strip_prefix('"')?.strip_suffix("\","))
        .collect()
}

/// The rows `{ VALUE, "text" }` of the `struct tok` table `table` in a C
/// source. The closing row with NULL has no text and is left out.
pub fn c_table<'a>(source: &'a str, table: &str) -> Vec<(&'a str, &'a str)> {
    // The spaces around `=` vary between the tables of the original.
    let start = format!("{table}[]");
    let body = source
        .match_indices(&start)
        .find_map(|(at, _)| {
            let rest = source.get(at + start.len()..)?;
            let (between, body) = rest.split_once('{')?;
            (between.trim() == "=").then_some(body)
        })
        .expect(table);
    body.lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with("};"))
        .filter_map(|line| {
            // The text may have braces, as in the AS path segments of
            // print-bgp.c.
            let (value, text) = line.strip_prefix('{')?.split_once(',')?;
            let text = text.trim_start().strip_prefix('"')?.split_once('"')?.0;
            Some((value.trim(), text))
        })
        .collect()
}

/// The value of a C expression of numbers and names joined with `|`.
pub fn eval(expression: &str, defines: &BTreeMap<&str, u64>) -> u64 {
    expression
        .split('|')
        .map(str::trim)
        .map(|word| {
            number(word)
                .or_else(|| defines.get(word).copied())
                .unwrap_or_else(|| panic!("unknown value {word}"))
        })
        .fold(0, |all, value| all | value)
}

/// The rows of a C table with their values, for a comparison with a table
/// of the port.
pub fn c_table_values<'a>(
    source: &'a str,
    table: &str,
    defines: &BTreeMap<&str, u64>,
) -> Vec<(u64, &'a str)> {
    c_table(source, table)
        .into_iter()
        .map(|(value, text)| (eval(value, defines), text))
        .collect()
}

/// The rows of a table of the port with their values widened.
pub fn values<T: Copy + Into<u64>>(table: &[(T, &'static str)]) -> Vec<(u64, &'static str)> {
    table
        .iter()
        .map(|&(value, text)| (value.into(), text))
        .collect()
}
