//! Sets `own_capture` where the crate captures through a packet socket of
//! its own, Linux on the 64-bit little-endian systems whose socket calls
//! the crate knows.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(own_capture)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let endian = std::env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    if os == "linux" && matches!(arch.as_str(), "x86_64" | "aarch64") && endian == "little" {
        println!("cargo::rustc-cfg=own_capture");
    }
}
