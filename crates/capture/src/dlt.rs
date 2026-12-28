//! The numbers of the link-layer types that differ between the systems,
//! pcap/dlt.h of libpcap. The program uses the numbers of Linux on every
//! system, and libpcap uses those of the system it runs on.

use std::env::consts::OS;

/// The numbers of a system beside those of Linux. The same numbers are on
/// both sides, so that no two types of a system get one number. Only the 149
/// of macOS stands for two types.
fn numbers(os: &str) -> &'static [(i32, i32)] {
    match os {
        // DLT_LOOP, DLT_ENC, DLT_RAW and DLT_PFSYNC.
        "openbsd" => &[
            (12, 108),
            (13, 109),
            (14, 12),
            (18, 246),
            (108, 14),
            (109, 13),
            (246, 18),
        ],
        // DLT_SLIP_BSDOS, DLT_PPP_BSDOS, DLT_HDLC and DLT_PFSYNC. The
        // number 15 is DLT_HIPPI, which Linux lacks.
        "netbsd" => &[
            (13, 15),
            (14, 16),
            (15, 13),
            (16, 112),
            (18, 246),
            (112, 14),
            (246, 18),
        ],
        // DLT_SLIP_BSDOS, DLT_PPP_BSDOS and DLT_PFSYNC, which has the
        // number of DLT_HHDLC.
        "freebsd" => &[
            (13, 15),
            (14, 16),
            (15, 13),
            (16, 14),
            (121, 246),
            (246, 121),
        ],
        // DLT_PFSYNC and DLT_PKTAP, which has the number of DLT_USER2.
        "macos" => &[(18, 246), (149, 258), (246, 18)],
        "dragonfly" => &[(18, 246), (246, 18)],
        _ => &[],
    }
}

fn from_system_of(os: &str, dlt: i32) -> i32 {
    let found = numbers(os).iter().find(|(system, _)| *system == dlt);
    found.map_or(dlt, |(_, linux)| *linux)
}

fn to_system_of(os: &str, dlt: i32) -> i32 {
    let found = numbers(os).iter().find(|(_, linux)| *linux == dlt);
    found.map_or(dlt, |(system, _)| *system)
}

/// The number that the program has for a link-layer type of libpcap.
pub(crate) fn from_system(dlt: i32) -> i32 {
    from_system_of(OS, dlt)
}

/// The number that libpcap has for a link-layer type of the program.
pub(crate) fn to_system(dlt: i32) -> i32 {
    to_system_of(OS, dlt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::Path;

    /// The systems and the macro that their compilers define.
    const SYSTEMS: &[(&str, &str)] = &[
        ("linux", "__linux__"),
        ("macos", "__APPLE__"),
        ("freebsd", "__FreeBSD__"),
        ("netbsd", "__NetBSD__"),
        ("openbsd", "__OpenBSD__"),
        ("dragonfly", "__DragonFly__"),
    ];

    /// Whether a condition of the header is true on the system, such as
    /// `defined(A) || defined(B)` or `!defined(A) && !defined(B)`.
    fn holds(condition: &str, system: &str) -> bool {
        let term = |term: &str| {
            let term = term.trim();
            let (negated, term) = match term.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, term),
            };
            let name = term
                .strip_prefix("defined(")
                .and_then(|t| t.strip_suffix(')'))
                .unwrap_or_else(|| panic!("unknown condition {condition:?}"));
            (name == system) != negated
        };
        if condition.contains("&&") {
            condition.split("&&").all(term)
        } else {
            condition.split("||").any(term)
        }
    }

    /// The link-layer types of pcap/dlt.h on the system.
    fn types_of(header: &str, system: &str) -> HashMap<String, i32> {
        let mut types: HashMap<String, i32> = HashMap::new();
        let mut active: Vec<bool> = Vec::new();
        for line in header.replace("\\\n", " ").lines() {
            let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            match word {
                "#if" => active.push(holds(rest, system)),
                "#ifdef" => active.push(rest.trim() == system),
                "#ifndef" => active.push(rest.trim() != system),
                "#else" => {
                    let last = active.last_mut().unwrap();
                    *last = !*last;
                }
                "#endif" => {
                    active.pop().unwrap();
                }
                "#define" if active.iter().all(|a| *a) => {
                    let mut words = rest.split_whitespace();
                    let (Some(name), Some(value)) = (words.next(), words.next()) else {
                        continue;
                    };
                    let value = value.parse().ok().or(types.get(value).copied());
                    if let (true, Some(value)) = (name.starts_with("DLT_"), value) {
                        types.insert(name.to_owned(), value);
                    }
                }
                _ => {}
            }
        }
        assert!(active.is_empty());
        types
    }

    #[test]
    fn the_numbers_are_those_of_libpcap() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../upstream-libpcap/pcap/dlt.h");
        let header = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .replace("\r\n", "\n");
        let linux = types_of(&header, "__linux__");
        assert!(linux.len() > 150, "{} types", linux.len());
        for (os, system) in SYSTEMS {
            for (name, value) in types_of(&header, system) {
                // macOS has one number for both.
                if (*os, name.as_str()) == ("macos", "DLT_USER2") {
                    continue;
                }
                let here = from_system_of(os, value);
                match linux.get(&name) {
                    Some(expected) => assert_eq!(here, *expected, "{name} on {os}"),
                    None => assert!(
                        !linux.values().any(|v| *v == here),
                        "{name} on {os} has the number of another type"
                    ),
                }
            }
        }
    }

    #[test]
    fn the_numbers_translate_back() {
        for (os, _) in SYSTEMS {
            for dlt in -1..=400 {
                if *os == "macos" && matches!(dlt, 149 | 258) {
                    continue;
                }
                assert_eq!(to_system_of(os, from_system_of(os, dlt)), dlt, "{os}");
                assert_eq!(from_system_of(os, to_system_of(os, dlt)), dlt, "{os}");
            }
        }
        // DLT_USER2 and DLT_PKTAP of the program.
        assert_eq!(to_system_of("macos", 149), 149);
        assert_eq!(to_system_of("macos", 258), 149);
        assert_eq!(from_system_of("macos", 149), 258);
    }
}
