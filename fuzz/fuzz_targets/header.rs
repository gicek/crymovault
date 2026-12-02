//! The vault header is parsed (CBOR, bounded) before its MAC can be checked.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = crymovault::header::decode(data);
});
