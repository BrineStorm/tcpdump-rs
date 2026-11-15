//! Port of tcpdump to Rust.
//!
//! The output follows the original byte for byte. The test suite of the
//! original decides what is correct.

#![forbid(unsafe_code)]

pub mod netdissect;
pub mod pcap;
pub mod print;
pub mod print_ascii;
pub mod print_unsupported;
pub mod util_print;

use std::ffi::OsString;
use std::io::Write;

/// Exit statuses of the original, `status_exit_codes_t` in status-exit-codes.h.
pub const S_SUCCESS: u8 = 0;
pub const S_ERR_HOST_PROGRAM: u8 = 1;
pub const S_ERR_ND_MEM_ALLOC: u8 = 12;
pub const S_ERR_ND_OPEN_FILE: u8 = 13;
pub const S_ERR_ND_WRITE_FILE: u8 = 14;
pub const S_ERR_ND_ESP_SECRET: u8 = 15;

/// Runs the program with the given command line, `args[0]` being the program
/// name, and returns its exit status.
///
/// Whatever the port cannot do yet is reported with a `** Not implemented`
/// line on the standard output. The original never prints such a line, so a
/// test that depends on a missing part fails in the comparison.
pub fn run(_args: &[OsString], out: &mut dyn Write, _err: &mut dyn Write) -> u8 {
    match writeln!(out, "** Not implemented: reading capture files") {
        Ok(()) => S_SUCCESS,
        Err(_) => S_ERR_ND_WRITE_FILE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_parts_are_reported_on_the_standard_output() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let status = run(&[OsString::from("tcpdump")], &mut out, &mut err);
        assert_eq!(status, S_SUCCESS);
        assert!(out.starts_with(b"** Not implemented"));
        assert!(err.is_empty());
    }
}
