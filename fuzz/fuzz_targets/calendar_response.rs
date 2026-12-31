#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = peergent_connector::backend::parse_freebusy_response_body(data, 0, 1_000_000);
});
