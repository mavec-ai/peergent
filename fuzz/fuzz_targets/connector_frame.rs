#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    if let Ok(value) = peergent_connector::protocol::read_frame(&mut cursor) {
        let _ = peergent_connector::protocol::Request::from_value(value.clone());
        let _ = peergent_connector::protocol::Response::from_value(value);
    }
});
