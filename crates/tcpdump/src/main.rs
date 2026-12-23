#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;
use std::thread;

/// The stack of the run. Printers call each other for nested headers like
/// in the original, so a damaged file can nest them as deep as a packet of
/// 64 KiB allows. The stack is only reserved, the memory is used as the
/// nesting grows.
const STACK_SIZE: usize = 256 << 20;

/// The exit status of a panic.
const PANIC_STATUS: u8 = 101;

fn main() -> ExitCode {
    match thread::Builder::new().stack_size(STACK_SIZE).spawn(|| {
        let _ending = Ending;
        run()
    }) {
        // A panic exits with the status that Rust gives it on the main
        // thread, so that it stands apart from the statuses of the
        // original.
        Ok(handle) => handle.join().unwrap_or(ExitCode::from(PANIC_STATUS)),
        Err(e) => {
            let _ = writeln!(io::stderr(), "tcpdump: running with the default stack: {e}");
            run()
        }
    }
}

/// Tells the signal handler at the end of the reading thread, also after a
/// panic, that the thread is going away.
struct Ending;

impl Drop for Ending {
    fn drop(&mut self) {
        tcpdump_sys::reader_ending();
    }
}

fn run() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let stdout = io::stdout();
    // The original on Windows has the text mode of the C runtime.
    #[cfg(windows)]
    let mut out = io::BufWriter::new(tcpdump_rs::TextMode::stdout(stdout.lock()));
    #[cfg(not(windows))]
    let mut out = io::BufWriter::new(stdout.lock());
    // Unlocked, since the thread of `-v -w` writes to it during a capture.
    #[cfg(windows)]
    let mut err = tcpdump_rs::TextMode::stderr(io::stderr());
    #[cfg(not(windows))]
    let mut err = io::stderr();
    let status = tcpdump_rs::run(&args, &mut out, &mut err);
    // The original leaves the last flush of stdout to exit(), which ignores
    // its error. Failed writes during the run are the job of `run`, like
    // ndo_printf in print.c.
    let _ = out.flush();
    ExitCode::from(status)
}
