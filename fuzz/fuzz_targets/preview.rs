//! The preview probe reads a file's bytes before anything about them is trusted.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let size = data.len() as u64;
    let _ = crymovault::preview::inspect(size, |offset, len| {
        let start = offset.min(size) as usize;
        let end = offset.saturating_add(len).min(size) as usize;
        Ok(data[start..end].to_vec())
    });
});
