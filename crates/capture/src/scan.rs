//! The numbers of strtol, strtoul and sscanf as glibc reads them, for the
//! names of devices, the files of `/sys` and `/dev` and the release of the
//! kernel that libpcap parses with them.

/// The digits of strtol and strtoul with the base 0 (decimal, octal or
/// hexadecimal by the prefix) or 10: whether a minus came first, the value,
/// None past `u64::MAX`, and the number of bytes taken, 0 when there is no
/// number. Blanks and a sign may come first.
fn digits(text: &[u8], base: u32) -> (bool, Option<u64>, usize) {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let mut at = text.iter().take_while(|b| space(b)).count();
    let negative = text.get(at) == Some(&b'-');
    if matches!(text.get(at), Some(b'-' | b'+')) {
        at += 1;
    }
    let digit = |at: usize, radix: u32| text.get(at).and_then(|&b| char::from(b).to_digit(radix));
    let mut radix = base;
    if base == 0 {
        radix = 10;
        if text.get(at) == Some(&b'0') {
            radix = 8;
            // "0x" with no digit after it is the number 0 and the letter x.
            if matches!(text.get(at + 1), Some(b'x' | b'X')) && digit(at + 2, 16).is_some() {
                radix = 16;
                at += 2;
            }
        }
    }
    let start = at;
    let mut value = Some(0u64);
    while let Some(d) = digit(at, radix) {
        value = value
            .and_then(|v| v.checked_mul(u64::from(radix)))
            .and_then(|v| v.checked_add(u64::from(d)));
        at += 1;
    }
    if at == start {
        return (false, Some(0), 0);
    }
    (negative, value, at)
}

/// strtol, the value and the number of bytes it takes, 0 when there is no
/// number. The value stops at the limits of a long.
pub(crate) fn strtol(text: &[u8], base: u32) -> (i64, usize) {
    let (negative, value, len) = digits(text, base);
    let value = if negative {
        value
            .and_then(|v| 0i64.checked_sub_unsigned(v))
            .unwrap_or(i64::MIN)
    } else {
        value
            .and_then(|v| i64::try_from(v).ok())
            .unwrap_or(i64::MAX)
    };
    (value, len)
}

/// The number of sscanf with `%d`: strtol, of which the int keeps the low
/// bits on Linux. None without a digit.
pub(crate) fn scan_int(text: &[u8]) -> Option<i32> {
    let (value, len) = strtol(text, 10);
    let [a, b, c, d, ..] = value.to_le_bytes();
    (len > 0).then_some(i32::from_le_bytes([a, b, c, d]))
}

/// The number of sscanf with `%u`: strtoul, which negates a number after a
/// minus, and of which the unsigned int keeps the low bits. None without a
/// digit.
pub(crate) fn scan_unsigned(text: &[u8]) -> Option<u32> {
    let (negative, value, len) = digits(text, 10);
    let value = match value {
        Some(v) if negative => v.wrapping_neg(),
        Some(v) => v,
        None => u64::MAX,
    };
    let [a, b, c, d, ..] = value.to_le_bytes();
    (len > 0).then_some(u32::from_le_bytes([a, b, c, d]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtol_reads_as_glibc() {
        let cases: &[(&str, i64, usize)] = &[
            ("5", 5, 1),
            ("  12,", 12, 4),
            ("+7", 7, 2),
            ("-1", -1, 2),
            ("0x1f", 31, 4),
            ("0X1F", 31, 4),
            ("0x", 0, 1),
            ("0xg", 0, 1),
            ("017", 15, 3),
            ("08", 0, 1),
            ("x", 0, 0),
            ("-", 0, 0),
            ("", 0, 0),
            ("99999999999999999999", i64::MAX, 20),
            ("-99999999999999999999", i64::MIN, 21),
            ("9223372036854775807", i64::MAX, 19),
            ("-9223372036854775808", i64::MIN, 20),
            ("9223372036854775808", i64::MAX, 19),
        ];
        for &(text, value, len) in cases {
            assert_eq!(strtol(text.as_bytes(), 0), (value, len), "{text}");
        }
        // The base 10 of sscanf reads the prefixes as decimal.
        assert_eq!(strtol(b"017", 10), (17, 3));
        assert_eq!(strtol(b"0x1f", 10), (0, 1));
    }

    #[test]
    fn numbers_are_read_like_scanf() {
        assert_eq!(scan_unsigned(b"772\n"), Some(772));
        assert_eq!(scan_unsigned(b" +1"), Some(1));
        assert_eq!(scan_unsigned(b"-1"), Some(u32::MAX));
        assert_eq!(scan_unsigned(b"-2"), Some(u32::MAX - 1));
        // strtoul gives the number whole, and the unsigned int its low bits.
        assert_eq!(scan_unsigned(b"4294967297"), Some(1));
        // strtoul stops at ULONG_MAX, with a minus too.
        assert_eq!(scan_unsigned(b"99999999999999999999"), Some(u32::MAX));
        assert_eq!(scan_unsigned(b"-99999999999999999999"), Some(u32::MAX));
        assert_eq!(scan_unsigned(b"-18446744073709551615"), Some(1));
        assert_eq!(scan_unsigned(b"x"), None);
        assert_eq!(scan_int(b"3"), Some(3));
        assert_eq!(scan_int(b"-2x"), Some(-2));
        assert_eq!(scan_int(b"4294967297"), Some(1));
        assert_eq!(scan_int(b"99999999999999999999"), Some(-1));
        assert_eq!(scan_int(b""), None);
        assert_eq!(scan_int(b"x1"), None);
    }
}
