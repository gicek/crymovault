//! Thumbnails handed in by applications are parsed and cleaned before they are written.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = crymovault::thumbnail::clean(data);
});
