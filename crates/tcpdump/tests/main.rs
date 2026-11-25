//! Integration tests. All of them live in this one executable.

mod dump;
mod filter;
mod oracle;
mod robust;
mod savefile;

/// What the program writes for `text`. On Windows the original has the
/// text mode of the C runtime, which writes every line feed as CR LF.
fn text(text: &str) -> String {
    String::from_utf8(text_bytes(text.as_bytes())).expect("UTF-8 stays UTF-8")
}

/// The same as `text` for bytes.
fn text_bytes(text: &[u8]) -> Vec<u8> {
    let mut written = Vec::with_capacity(text.len());
    for &byte in text {
        if cfg!(windows) && byte == b'\n' {
            written.push(b'\r');
        }
        written.push(byte);
    }
    written
}
