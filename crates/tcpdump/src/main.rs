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
    // The original leaves the last flush of stdout to exit(), which ignores
    // its error. Failed writes during the run are the job of `run`, like
    // ndo_printf in print.c.
    let _ = out.flush();
    ExitCode::from(status)
}
