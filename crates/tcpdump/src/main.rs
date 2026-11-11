#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut err = stderr.lock();
    let status = tcpdump_rs::run(&args, &mut out, &mut err);
    // The exit status of a failed flush follows ndo_printf in print.c.
    let status = match out.flush() {
        Ok(()) => status,
        Err(_) => tcpdump_rs::S_ERR_ND_WRITE_FILE,
    };
    ExitCode::from(status)
}
