//! Command line parsing after `getopt_long` of the GNU C library, which the
//! original uses on Linux.
//!
//! Options and operands may come in any order, the operands are collected
//! for the filter expression, and `--` ends the options.

use std::ffi::OsString;

/// An entry of the table of long options, `struct option`.
pub struct LongOption {
    pub name: &'static str,
    pub has_arg: bool,
    /// What the option stands for, a short option or a value above 127.
    pub val: i32,
}

/// One result of the parsing.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// An option with its argument.
    Option(i32, Option<OsString>),
    /// A bad option, with the message that getopt prints after the name
    /// of the program. The parsing stops at the first one.
    Error(String),
}

pub struct Getopt {
    pub options: Vec<Parsed>,
    pub operands: Vec<OsString>,
}

/// Whether a short option exists and takes an argument.
fn short_option(shortopts: &str, c: char) -> Option<bool> {
    if c == ':' {
        return None;
    }
    let (_, after) = shortopts.split_once(c)?;
    Some(after.starts_with(':'))
}

/// Finds a long option by its name or by a prefix of one name. glibc,
/// process_long_option.
fn long_option<'a>(longopts: &'a [LongOption], text: &str) -> Result<&'a LongOption, String> {
    let name = text.split_once('=').map_or(text, |(name, _)| name);
    if let Some(exact) = longopts.iter().find(|o| o.name == name) {
        return Ok(exact);
    }
    let matches: Vec<_> = longopts
        .iter()
        .filter(|o| o.name.starts_with(name))
        .collect();
    match matches.as_slice() {
        [] => Err(format!("unrecognized option '--{text}'")),
        [first, others @ ..] => {
            // Prefixes of several names are fine when the names mean the
            // same thing.
            if others
                .iter()
                .all(|o| o.has_arg == first.has_arg && o.val == first.val)
            {
                Ok(first)
            } else {
                let names: Vec<_> = matches.iter().map(|o| format!(" '--{}'", o.name)).collect();
                Err(format!(
                    "option '--{text}' is ambiguous; possibilities:{}",
                    names.concat()
                ))
            }
        }
    }
}

/// Parses `args`, the first being the name of the program.
pub fn getopt_long(args: &[OsString], shortopts: &str, longopts: &[LongOption]) -> Getopt {
    let mut options = Vec::new();
    let mut operands = Vec::new();
    let mut rest = args.iter().skip(1);
    'args: while let Some(arg) = rest.next() {
        let text = arg.to_string_lossy();
        if text == "--" {
            operands.extend(rest.cloned());
            break;
        }
        if let Some(long) = text.strip_prefix("--") {
            let option = match long_option(longopts, long) {
                Ok(option) => option,
                Err(message) => {
                    options.push(Parsed::Error(message));
                    break;
                }
            };
            let value = long.split_once('=').map(|(_, value)| OsString::from(value));
            if option.has_arg {
                match value.or_else(|| rest.next().cloned()) {
                    Some(value) => options.push(Parsed::Option(option.val, Some(value))),
                    None => {
                        options.push(Parsed::Error(format!(
                            "option '--{}' requires an argument",
                            option.name
                        )));
                        break;
                    }
                }
            } else if value.is_some() {
                options.push(Parsed::Error(format!(
                    "option '--{}' doesn't allow an argument",
                    option.name
                )));
                break;
            } else {
                options.push(Parsed::Option(option.val, None));
            }
            continue;
        }
        let Some(body) = text.strip_prefix('-').filter(|body| !body.is_empty()) else {
            operands.push(arg.clone());
            continue;
        };
        for (i, c) in body.char_indices() {
            let code = i32::try_from(u32::from(c)).unwrap_or(i32::MAX);
            match short_option(shortopts, c) {
                None => {
                    options.push(Parsed::Error(format!("invalid option -- '{c}'")));
                    break 'args;
                }
                Some(false) => options.push(Parsed::Option(code, None)),
                Some(true) => {
                    // The argument is the rest of this word or the next word.
                    let attached = body.get(i + c.len_utf8()..).unwrap_or_default();
                    let value = if attached.is_empty() {
                        rest.next().cloned()
                    } else {
                        Some(OsString::from(attached))
                    };
                    match value {
                        Some(value) => options.push(Parsed::Option(code, Some(value))),
                        None => {
                            options.push(Parsed::Error(format!(
                                "option requires an argument -- '{c}'"
                            )));
                            break 'args;
                        }
                    }
                    continue 'args;
                }
            }
        }
    }
    Getopt { options, operands }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONGOPTS: &[LongOption] = &[
        LongOption {
            name: "nano",
            has_arg: false,
            val: 134,
        },
        LongOption {
            name: "number",
            has_arg: false,
            val: '#' as i32,
        },
        LongOption {
            name: "snapshot-length",
            has_arg: true,
            val: 's' as i32,
        },
        LongOption {
            name: "snaplen-alias",
            has_arg: true,
            val: 's' as i32,
        },
    ];

    fn parse(line: &[&str]) -> (Vec<Parsed>, Vec<&'static str>) {
        let mut args = vec![OsString::from("tcpdump")];
        args.extend(line.iter().map(OsString::from));
        let parsed = getopt_long(&args, "ab:c#", LONGOPTS);
        let operands = parsed
            .operands
            .iter()
            .map(|o| &*o.to_string_lossy().into_owned().leak())
            .collect();
        (parsed.options, operands)
    }

    fn opt(c: char, value: Option<&str>) -> Parsed {
        Parsed::Option(c as i32, value.map(OsString::from))
    }

    #[test]
    fn short_options_can_be_grouped() {
        let (options, operands) = parse(&["-ab", "x", "-#bvalue", "-a", "-b", "-c"]);
        assert_eq!(
            options,
            [
                opt('a', None),
                opt('b', Some("x")),
                opt('#', None),
                opt('b', Some("value")),
                opt('a', None),
                opt('b', Some("-c")),
            ]
        );
        assert!(operands.is_empty());
    }

    #[test]
    fn operands_may_come_between_options() {
        let (options, operands) = parse(&["tcp", "-a", "-", "port", "--", "-c", "--nano"]);
        assert_eq!(options, [opt('a', None)]);
        assert_eq!(operands, ["tcp", "-", "port", "-c", "--nano"]);
    }

    #[test]
    fn long_options_take_prefixes_and_values() {
        let (options, _) = parse(&["--nano", "--num", "--snapshot=5", "--snapshot-length", "6"]);
        assert_eq!(
            options,
            [
                Parsed::Option(134, None),
                opt('#', None),
                opt('s', Some("5")),
                opt('s', Some("6")),
            ]
        );
        // Both names that start with "snap" mean -s.
        assert_eq!(parse(&["--snap=1"]).0, [opt('s', Some("1"))]);
        assert_eq!(parse(&["--snapshot-length="]).0, [opt('s', Some(""))]);
    }

    #[test]
    fn bad_options_stop_the_parsing() {
        let error = |text: &str| Parsed::Error(text.to_owned());
        assert_eq!(
            parse(&["-a", "-ax", "-a"]).0,
            [
                opt('a', None),
                opt('a', None),
                error("invalid option -- 'x'")
            ]
        );
        assert_eq!(parse(&["-:"]).0, [error("invalid option -- ':'")]);
        assert_eq!(
            parse(&["-ab"]).0,
            [opt('a', None), error("option requires an argument -- 'b'")]
        );
        assert_eq!(
            parse(&["--n=1"]).0,
            [error(
                "option '--n=1' is ambiguous; possibilities: '--nano' '--number'"
            )]
        );
        assert_eq!(
            parse(&["--nanos"]).0,
            [error("unrecognized option '--nanos'")]
        );
        assert_eq!(
            parse(&["--nano=1"]).0,
            [error("option '--nano' doesn't allow an argument")]
        );
        assert_eq!(
            parse(&["--snapshot-length"]).0,
            [error("option '--snapshot-length' requires an argument")]
        );
    }
}
