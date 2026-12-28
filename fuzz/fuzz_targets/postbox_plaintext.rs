#![no_main]

use libfuzzer_sys::fuzz_target;
use peergent_postbox::PostboxPlaintext;

fuzz_target!(|data: &[u8]| {
    if let Ok(plaintext) = serde_json::from_slice::<PostboxPlaintext>(data) {
        let _ = plaintext.envelope.validate_basic(0);
        let _ = serde_json::to_vec(&plaintext);
    }
});
