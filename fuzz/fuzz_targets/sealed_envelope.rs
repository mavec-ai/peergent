#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = std::str::from_utf8(data) {
        let _ = peergent_crypto::validate_sealed_envelope(envelope, 48 * 1024);
    }
});
