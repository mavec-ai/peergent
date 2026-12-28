#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = peergent_transport::noise::fuzz_read_responder_handshake(data);
});
