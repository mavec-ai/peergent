#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = peergent_connector::backend::parse_freebusy_response_body(data, 0, 1_000_000);

    // Derive arbitrary 64-bit windows from the fuzz input, including equal,
    // inverted, year-9999, and u64::MAX boundaries.
    let mut window_bytes = [0u8; 16];
    if !data.is_empty() {
        for (index, byte) in window_bytes.iter_mut().enumerate() {
            *byte = data[index % data.len()];
        }
    }
    let start = u64::from_le_bytes(window_bytes[..8].try_into().unwrap());
    let end = u64::from_le_bytes(window_bytes[8..].try_into().unwrap());

    let _ = peergent_connector::parse_caldav_freebusy_body(data, start, end);
    let _ = peergent_connector::parse_caldav_freebusy_body(data, start, start);
    let _ = peergent_connector::parse_caldav_freebusy_body(data, end, start);
    let _ = peergent_connector::parse_caldav_freebusy_body(data, 0, u64::MAX);
    let _ = peergent_connector::parse_caldav_freebusy_body(data, u64::MAX - 1, u64::MAX);
    let _ = peergent_connector::parse_caldav_freebusy_body(data, 0, 253_402_300_799_000);
    let _ = peergent_connector::parse_caldav_freebusy_body(data, 253_402_300_798_000, 253_402_300_799_000);

    let _ = peergent_connector::build_caldav_freebusy_query(start, end);
    let _ = peergent_connector::build_caldav_freebusy_query(0, 253_402_300_799_000);
});
