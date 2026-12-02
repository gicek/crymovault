//! ONC RPC records arrive from the local NFS client before any handle is authenticated.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[cfg(target_os = "macos")]
fuzz_target!(|data: &[u8]| {
    let _ = crymomount::nfs3::rpc::parse_call(data);
});

#[cfg(not(target_os = "macos"))]
fuzz_target!(|_data: &[u8]| {});
