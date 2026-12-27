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

/// A decimal, hexadecimal or octal number of C or Rust. The unsigned suffix
/// of C, as in `48U`, is dropped.
pub fn number(text: &str) -> Option<u64> {
    let text = text.strip_suffix(['u', 'U']).unwrap_or(text);
    if let Some(hex) = text.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).ok();
    }
    // C writes octal as 0177 and Rust as 0o177. Clippy rejects the C form
    // in Rust, so a leading zero is octal in both.
    let octal = text.strip_prefix("0o").or_else(|| text.strip_prefix('0'));
    match octal {
        Some(digits) if !digits.is_empty() => u64::from_str_radix(digits, 8).ok(),
        _ => text.parse().ok(),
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
        let enum_start = line.starts_with("enum ") || line.starts_with("typedef enum ");
        if enum_start && line.ends_with('{') {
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

/// The strings of the array `name` of a C source, up to its closing NULL
/// or brace.
pub fn c_strings<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
    let start = format!("*{name}[] = {{");
    let at = source.find(&start).expect(name) + start.len();
    let body = source.get(at..).expect(name);
    body.lines()
        .map(str::trim)
        .take_while(|line| *line != "NULL" && *line != "};")
        .filter_map(|line| Some(line.strip_prefix('"')?.split_once('"')?.0))
        .collect()
}

/// The macro that the compilers of a system define.
const SYSTEM_MACROS: [(&str, bool); 4] = [
    ("__FreeBSD__", cfg!(target_os = "freebsd")),
    ("__NetBSD__", cfg!(target_os = "netbsd")),
    ("__OpenBSD__", cfg!(target_os = "openbsd")),
    ("__APPLE__", cfg!(target_vendor = "apple")),
];

/// A C source without the lines of other systems, those in the branches of
/// `#if defined(__FreeBSD__)` and the like. Other conditions stay.
pub fn of_this_system(source: &str) -> String {
    let condition = |line: &str| {
        let name = line.split_once("defined(")?.1.strip_suffix(')')?;
        let (_, ours) = SYSTEM_MACROS.iter().find(|(macro_, _)| *macro_ == name)?;
        Some(*ours)
    };
    let mut out = String::new();
    // For each open condition, whether its branch is of this system. None
    // is a condition that says nothing of the system.
    let mut open: Vec<Option<bool>> = Vec::new();
    for line in source.lines() {
        let directive = line.trim();
        if directive.starts_with("#if") {
            open.push(condition(directive));
            if open.last() != Some(&None) {
                continue;
            }
        } else if let Some(Some(ours)) = open.last_mut() {
            if directive.starts_with("#elif") {
                *ours = condition(directive).expect("a system");
                continue;
            }
            assert!(!directive.starts_with("#else"), "{line}");
        }
        if directive.starts_with("#endif") && open.pop().flatten().is_some() {
            continue;
        }
        if !open.contains(&Some(false)) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The rows `{ VALUE, "text" }` of the `struct tok` table `table` in a C
/// source. The closing row with NULL has no text and is left out.
pub fn c_table<'a>(source: &'a str, table: &str) -> Vec<(&'a str, &'a str)> {
    // The spaces around `[]` and `=` vary between the tables of the
    // original, as in `nsh_flags [] =` of print-nsh.c.
    let body = source
        .match_indices(table)
        .find_map(|(at, _)| {
            let before = source.get(..at)?.chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                return None;
            }
            let rest = source.get(at + table.len()..)?;
            let rest = rest.trim_start().strip_prefix("[]")?;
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

/// The value of a C expression of a table key, such as `A | B` or
/// `1U << A`.
pub fn eval(expression: &str, defines: &BTreeMap<&str, u64>) -> u64 {
    c_eval(expression, defines).unwrap_or_else(|| panic!("unknown value {expression}"))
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

/// The value of a constant expression of C or Rust with numbers, names of
/// `defines`, parentheses and the operators `~ * << - + |`. `~` flips 32
/// bits like for the `unsigned int` of the original. `None` for anything
/// else, such as a name that `defines` lacks.
pub fn c_eval(expression: &str, defines: &BTreeMap<&str, u64>) -> Option<u64> {
    let mut tokens = Vec::new();
    let mut rest = expression.trim();
    while !rest.is_empty() {
        let len = if rest.starts_with("<<") {
            2
        } else if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len())
        } else {
            1
        };
        let (token, after) = rest.split_at(len);
        tokens.push(token);
        rest = after.trim_start();
    }
    let mut parser = Expr {
        tokens: &tokens,
        at: 0,
        defines,
    };
    let value = parser.or()?;
    (parser.at == tokens.len()).then_some(value)
}

/// A parser of `c_eval` with the precedence of C.
struct Expr<'a> {
    tokens: &'a [&'a str],
    at: usize,
    defines: &'a BTreeMap<&'a str, u64>,
}

impl Expr<'_> {
    fn next_if(&mut self, token: &str) -> bool {
        let found = self.tokens.get(self.at) == Some(&token);
        self.at += usize::from(found);
        found
    }

    fn or(&mut self) -> Option<u64> {
        let mut value = self.shift()?;
        while self.next_if("|") {
            value |= self.shift()?;
        }
        Some(value)
    }

    fn shift(&mut self) -> Option<u64> {
        let mut value = self.sum()?;
        while self.next_if("<<") {
            value = value.checked_shl(u32::try_from(self.sum()?).ok()?)?;
        }
        Some(value)
    }

    fn sum(&mut self) -> Option<u64> {
        let mut value = self.product()?;
        loop {
            if self.next_if("+") {
                value = value.checked_add(self.product()?)?;
            } else if self.next_if("-") {
                value = value.checked_sub(self.product()?)?;
            } else {
                return Some(value);
            }
        }
    }

    fn product(&mut self) -> Option<u64> {
        let mut value = self.unary()?;
        while self.next_if("*") {
            value = value.checked_mul(self.unary()?)?;
        }
        Some(value)
    }

    fn unary(&mut self) -> Option<u64> {
        if self.next_if("~") {
            return Some(!self.unary()? & 0xffff_ffff);
        }
        if self.next_if("(") {
            let value = self.or()?;
            return self.next_if(")").then_some(value);
        }
        let token = *self.tokens.get(self.at)?;
        self.at += 1;
        let digits = token.trim_end_matches(['u', 'U', 'l', 'L']);
        number(digits).or_else(|| self.defines.get(token).copied())
    }
}

/// The object-like `#define` lines of the C sources in order whose value
/// `c_eval` knows, with the lines that end with a backslash joined. A
/// later source may use the names of an earlier one.
pub fn c_constants<'a>(sources: &[&'a str]) -> BTreeMap<&'a str, u64> {
    let mut defines = BTreeMap::new();
    for source in sources {
        let mut lines = source.lines();
        while let Some(line) = lines.next() {
            let Some(line) = line.trim_start().strip_prefix('#') else {
                continue;
            };
            let Some(line) = line.trim_start().strip_prefix("define") else {
                continue;
            };
            let line = line.trim_start();
            let name_end = line
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(line.len());
            let (name, value) = line.split_at(name_end);
            if value.starts_with('(') {
                // A function-like macro.
                continue;
            }
            let mut value = value.to_string();
            while value.ends_with('\\') {
                value.pop();
                value.push_str(lines.next().unwrap_or(""));
            }
            if let Some((code, _)) = value.split_once("/*") {
                value.truncate(code.len());
            }
            if let Some(number) = c_eval(&value, &defines) {
                defines.insert(name, number);
            }
        }
    }
    defines
}

/// The top-level `const NAME: TYPE = VALUE;` lines of a Rust source, public
/// or not, with a value that `c_eval` knows without names.
pub fn module_constants(source: &str) -> BTreeMap<&str, u64> {
    let none = BTreeMap::new();
    source
        .lines()
        .filter_map(|line| {
            let line = line.strip_prefix("pub ").unwrap_or(line);
            let (name, rest) = line.strip_prefix("const ")?.split_once(": ")?;
            let value = rest.split_once(" = ")?.1.strip_suffix(';')?;
            Some((name, c_eval(&value.replace('_', ""), &none)?))
        })
        .collect()
}

/// The size of a struct of the original with fixed-size fields.
pub fn c_struct_size(source: &str, name: &str) -> u32 {
    let start = source.find(&format!("struct {name} {{")).expect("struct");
    let body = source.get(start..).expect("struct");
    let body = body.get(..body.find("\n}").expect("end")).expect("end");
    body.lines()
        .skip(1)
        .map(|line| {
            let field = line.trim();
            let count = field.split_once('[').map_or(1, |(_, n)| {
                n.split_once(']').expect("count").0.parse().expect("count")
            });
            let size = match field.split_whitespace().next() {
                Some("nd_uint8_t" | "nd_byte" | "char") => 1,
                Some("nd_uint16_t") => 2,
                Some("nd_uint24_t") => 3,
                Some("nd_uint32_t" | "nd_ipv4") => 4,
                Some("nd_mac_addr") => 6,
                Some("nd_uint64_t") => 8,
                Some("nd_ipv6") => 16,
                _ => 0,
            };
            size * count
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_eval_follows_the_precedence_of_c() {
        let mut defines = BTreeMap::new();
        defines.insert("A", 1);
        defines.insert("B", 4);
        assert_eq!(c_eval("(1U << (B - A))", &defines), Some(8));
        assert_eq!(c_eval("(~(A | 1U <<1 | \\x))", &defines), None);
        assert_eq!(c_eval("(~(A | 1U <<1))", &defines), Some(0xffff_fffc));
        assert_eq!(c_eval("(((1U <<4) - 1) << 8)", &defines), Some(0xf00));
        assert_eq!(c_eval("0xffU", &defines), Some(0xff));
        assert_eq!(c_eval("0177", &defines), Some(127));
        assert_eq!(c_eval("0o17", &defines), Some(15));
        assert_eq!(c_eval("0", &defines), Some(0));
        assert_eq!(c_eval("09", &defines), None);
        assert_eq!(c_eval("C", &defines), None);
        assert_eq!(c_eval("(1 << 2", &defines), None);
        assert_eq!(c_eval("1 2", &defines), None);
    }

    #[test]
    fn c_constants_join_lines_and_skip_macros() {
        let header = "#define X 2U\n#define F(a) (a)\n";
        let source = "#define Y (1U << X) /* bit */\n#define Z (Y | \\\n  1)\n#define S \"s\"\n";
        let defines = c_constants(&[header, source]);
        assert_eq!(
            defines.into_iter().collect::<Vec<_>>(),
            [("X", 2), ("Y", 4), ("Z", 5)]
        );
        let rust = "const A: u32 = 1 << 3;\npub const B: u16 = 0x10;\n    const C: u8 = 1;\n";
        assert_eq!(
            module_constants(rust).into_iter().collect::<Vec<_>>(),
            [("A", 8), ("B", 16)]
        );
    }
}

/// A leaf of a C initializer, a string with its escapes undone or any other
/// token as written.
#[derive(Debug, Clone, PartialEq)]
pub enum CLeaf {
    Str(String),
    Tok(String),
}

impl CLeaf {
    pub fn tok(text: &str) -> Self {
        Self::Tok(text.to_owned())
    }

    /// NULL for `None`, the string for `Some`.
    pub fn opt_str(text: Option<&str>) -> Self {
        text.map_or_else(|| Self::tok("NULL"), |s| Self::Str(s.to_owned()))
    }
}

/// The text of a C string literal without its quotes.
fn c_unescape(literal: &str) -> String {
    let mut out = String::new();
    let mut chars = literal.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(d @ '0'..='7') => {
                let mut value = d.to_digit(8).expect("octal");
                for _ in 0..2 {
                    match chars.peek().and_then(|c| c.to_digit(8)) {
                        Some(v) => {
                            value = value * 8 + v;
                            chars.next();
                        }
                        None => break,
                    }
                }
                out.push(char::from_u32(value).expect("octal"));
            }
            Some(other) => out.push(other),
            None => panic!("escape at the end of {literal}"),
        }
    }
    out
}

/// The rows of the array `name` of a C source, each flattened into its
/// leaves. Adjacent strings are joined as in C. Macros stay tokens.
pub fn c_initializer(source: &str, name: &str) -> Vec<Vec<CLeaf>> {
    let start = source
        .match_indices(name)
        .find_map(|(at, _)| {
            let before = source.get(..at)?.chars().next_back()?;
            if before.is_ascii_alphanumeric() || before == '_' {
                return None;
            }
            let rest = source.get(at + name.len()..)?.trim_start();
            let rest = rest.strip_prefix('[')?;
            let (_, rest) = rest.split_once(']')?;
            let rest = rest.trim_start().strip_prefix('=')?.trim_start();
            rest.strip_prefix('{')
        })
        .expect(name);
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut depth = 1;
    let mut joined = false;
    let mut rest = start;
    while depth > 0 {
        let c = rest.chars().next().expect("end of the initializer");
        if let Some(after) = rest.strip_prefix("/*") {
            rest = after.split_once("*/").expect("comment").1;
            continue;
        }
        if let Some(after) = rest.strip_prefix("//") {
            rest = after.split_once('\n').map_or("", |(_, r)| r);
            continue;
        }
        if c == '"' {
            let body = rest.get(1..).expect("string");
            let mut end = 0;
            let mut escaped = false;
            for (i, c) in body.char_indices() {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    end = i;
                    break;
                }
            }
            let text = c_unescape(body.get(..end).expect("string"));
            rest = body.get(end + 1..).expect("string");
            match row.last_mut() {
                Some(CLeaf::Str(prev)) if joined => prev.push_str(&text),
                _ => row.push(CLeaf::Str(text)),
            }
            joined = true;
            continue;
        }
        if !c.is_whitespace() {
            joined = false;
        }
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            let len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(rest.len());
            row.push(CLeaf::tok(rest.get(..len).expect("token")));
            rest = rest.get(len..).expect("token");
            continue;
        }
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 1 {
                    rows.push(std::mem::take(&mut row));
                }
            }
            ',' => {}
            c if c.is_whitespace() => {}
            other => panic!("{name}: unexpected {other:?}"),
        }
        rest = rest.get(c.len_utf8()..).expect("char");
    }
    rows
}

#[test]
fn c_initializer_flattens_rows() {
    let source = r#"
static const struct x table[] = {
    { 1, "a" "b", { NULL, -1 } }, /* note } */
    // line comment {
    { DEF, "q\"\101\n" },
    { 0, NULL }
};"#;
    let rows = c_initializer(source, "table");
    assert_eq!(
        rows,
        vec![
            vec![
                CLeaf::tok("1"),
                CLeaf::opt_str(Some("ab")),
                CLeaf::tok("NULL"),
                CLeaf::tok("-1")
            ],
            vec![CLeaf::tok("DEF"), CLeaf::opt_str(Some("q\"A\n"))],
            vec![CLeaf::tok("0"), CLeaf::opt_str(None)],
        ]
    );
}
