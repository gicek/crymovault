//! `crymomount`: protect a directory with a CrymoVault and mount it in place. The command line
//! lives in `cli.rs`; it drives the macOS NFS client and `getmntinfo`, so the binary is a
//! stub elsewhere.

#[cfg(target_os = "macos")]
mod cli;
#[cfg(target_os = "macos")]
mod out;

#[cfg(target_os = "macos")]
fn main() {
    cli::main();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("crymomount: macOS only");
    std::process::exit(2);
}
