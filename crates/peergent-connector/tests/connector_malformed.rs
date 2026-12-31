use std::io::Cursor;

use peergent_connector::{
    ConnectorErrorCode,
    backend::parse_freebusy_response_body,
    build_caldav_freebusy_query, parse_caldav_freebusy_body,
    protocol::{Request, Response, read_frame},
    parse_switch_state_bytes, validate_endpoint_url,
};
use serde_json::{Value, json};

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

#[test]
fn seeded_malformed_connector_frames_and_messages_never_panic() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    for i in 0..512 {
        let len = (rng.next() % 256) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        if i % 3 == 0 {
            // Valid length prefix followed by truncated/garbage JSON.
            let payload_len = (rng.next() % 128) as u32;
            let mut framed = payload_len.to_be_bytes().to_vec();
            framed.extend_from_slice(&bytes);
            bytes = framed;
        }
        let mut cursor = Cursor::new(bytes);
        let _ = read_frame(&mut cursor);
    }
    // Mutated/truncated valid requests and responses: strict closed errors, no panic.
    let valid_reqs = [
        json!({"v": 1, "op": "ping", "token": "a".repeat(64)}),
        json!({"v": 1, "op": "plan", "token": "a".repeat(64), "account_handle": format!("acct_{}", "0".repeat(32)), "action": {"id": "calendar.freebusy.read", "start_ms": 0, "end_ms": 10}}),
        json!({"v": 1, "op": "execute", "token": "a".repeat(64), "account_handle": format!("acct_{}", "0".repeat(32)), "action_id": format!("act_{}", "0".repeat(32)), "planned_hash": format!("sha256:{}", "0".repeat(64))}),
    ];
    for req in valid_reqs {
        assert!(Request::from_value(req.clone()).is_ok());
        let text = req.to_string();
        for cut in [0, 1, text.len() / 2, text.len().saturating_sub(1)] {
            let mutated = &text[..cut.min(text.len())];
            if let Ok(value) = serde_json::from_str::<Value>(mutated) {
                let _ = Request::from_value(value);
            }
        }
        if let Value::Object(mut obj) = req {
            obj.insert("extra".to_string(), json!(true));
            assert!(Request::from_value(Value::Object(obj)).is_err());
        }
    }
    let valid_resp = json!({"v": 1, "ok": true, "version": 1, "slots": [{"start_ms": 1, "end_ms": 2, "busy": true}]});
    assert!(Response::from_value(valid_resp.clone()).is_ok());
    let mut extra = valid_resp.clone();
    extra["slots"][0]["extra"] = json!(1);
    assert!(Response::from_value(extra).is_err());
    let mut too_many = json!({"v": 1, "ok": true, "version": 1, "slots": []});
    for i in 0..257 {
        too_many["slots"]
            .as_array_mut()
            .unwrap()
            .push(json!({"start_ms": i * 2 + 1, "end_ms": i * 2 + 2, "busy": false}));
    }
    assert!(Response::from_value(too_many).is_err());
}

#[test]
fn seeded_malformed_calendar_response_and_endpoint_validation_are_closed() {
    let mut rng = XorShift64(0xA24B_AED4_963E_E407);
    for _ in 0..512 {
        let len = (rng.next() % 512) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let parsed = parse_freebusy_response_body(&bytes, 0, 100);
        assert!(
            parsed.is_err(),
            "random bytes must not parse as a valid slots body"
        );
    }
    // Empty body keeps its prior closed ProviderBadResponse code (not ResponseTooLarge).
    let empty = parse_freebusy_response_body(b"", 0, 100).unwrap_err();
    assert_eq!(empty.code(), ConnectorErrorCode::ProviderBadResponse);
    // Valid body normalizes; strict unknown/truncated/oversize raw slots fail.
    let ok = parse_freebusy_response_body(
        br#"{"slots":[{"start_ms":50,"end_ms":80,"busy":true},{"start_ms":10,"end_ms":20,"busy":false}]}"#,
        0,
        100,
    )
    .unwrap();
    assert_eq!(ok.len(), 2);
    assert_eq!((ok[0].start_ms, ok[0].end_ms, ok[0].busy), (10, 20, false));
    for bad in [
        br#"{"slots":[{"start_ms":1,"end_ms":2,"busy":true,"extra":1}]}"#.as_slice(),
        br#"{"slots":["#.as_slice(),
        br#"{"slots":[],"extra":1}"#.as_slice(),
        br#"{"slots":[{"start_ms":5,"end_ms":5,"busy":true}]}"#.as_slice(),
        br#"{"slots":[{"start_ms":1,"end_ms":2,"busy":"yes"}]}"#.as_slice(),
    ] {
        assert!(parse_freebusy_response_body(bad, 0, 100).is_err());
    }
    let mut raw_slots = Vec::new();
    for i in 0..1025u64 {
        raw_slots.push(format!(
            r#"{{"start_ms":{},"end_ms":{},"busy":false}}"#,
            i * 2,
            i * 2 + 1
        ));
    }
    let too_many = format!(r#"{{"slots":[{}]}}"#, raw_slots.join(","));
    assert!(parse_freebusy_response_body(too_many.as_bytes(), 0, 10_000).is_err());

    for bad in [
        "http://example.com/freebusy",
        "https://localhost/freebusy",
        "https://127.0.0.1/freebusy",
        "https://169.254.169.254/latest",
        "https://[::1]/freebusy",
        "https://user:pass@example.com/freebusy",
        "https://example.com/freebusy?x=1",
        "https://example.com/freebusy#frag",
        "https://example.com:8443/freebusy",
        "https://example.com/../admin",
        "https://example.com/",
        "https://example.com/a b",
        "https://exämple.com/freebusy",
    ] {
        assert!(validate_endpoint_url(bad).is_err(), "must reject {bad}");
    }
    for _ in 0..256 {
        let len = (rng.next() % 80) as usize;
        let s: String = (0..len)
            .map(|_| char::from(0x20 + (rng.byte() % 0x5f)))
            .collect();
        let _ = validate_endpoint_url(&s);
    }
}

#[test]
fn seeded_malformed_caldav_bodies_and_windows_are_closed() {
    let mut rng = XorShift64(0xC0DA_7A11_5EED_1234);
    let windows = [
        (0u64, 100u64),
        (0, 253_402_300_799_000),
        (10, 10),
        (10, 5),
        (u64::MAX - 1, u64::MAX),
        (0, u64::MAX),
    ];
    for i in 0..512usize {
        let len = (rng.next() % 384) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let (start, end) = windows[i % windows.len()];
        if let Err(err) = parse_caldav_freebusy_body(&bytes, start, end) {
            let rendered = format!("{err} {err:?}");
            assert!(!rendered.contains("CALDAV-CANARY"));
            assert!(matches!(
                err.code(),
                ConnectorErrorCode::ProviderBadResponse
                    | ConnectorErrorCode::InvalidWindow
                    | ConnectorErrorCode::ResponseTooLarge
            ));
        }
    }
    // Empty/oversize and body-cap precedence.
    assert_eq!(
        parse_caldav_freebusy_body(b"", 0, 10).unwrap_err().code(),
        ConnectorErrorCode::ProviderBadResponse
    );
    assert_eq!(
        parse_caldav_freebusy_body(b"", 10, 10).unwrap_err().code(),
        ConnectorErrorCode::InvalidWindow
    );
    let oversize = vec![b'a'; 262_145];
    let err = parse_caldav_freebusy_body(&oversize, 10, 10).unwrap_err();
    assert_eq!(err.code(), ConnectorErrorCode::ResponseTooLarge);

    // Canary event content/XML/multistatus fail closed without leaking text.
    let canary = "CALDAV-CANARY-TITLE-7f3a9b2c";
    for bad in [
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nSUMMARY:{canary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        ),
        format!(
            "<D:multistatus xmlns:D=\"DAV:\"><D:response>{canary}</D:response></D:multistatus>"
        ),
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nSUMMARY:{canary}\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
        ),
    ] {
        let err = parse_caldav_freebusy_body(bad.as_bytes(), 0, 100).unwrap_err();
        assert_eq!(err.code(), ConnectorErrorCode::ProviderBadResponse);
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains(canary));
    }

    // Period-count/coalescing caps are closed.
    let periods_1025 = vec!["19700101T000000Z/PT1S"; 1025].join(",");
    let body_1025 = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nFREEBUSY:{periods_1025}\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    );
    assert_eq!(
        parse_caldav_freebusy_body(body_1025.as_bytes(), 0, 100_000)
            .unwrap_err()
            .code(),
        ConnectorErrorCode::ProviderBadResponse
    );
    let mut intervals_257 = String::new();
    for i in 0..257u64 {
        if i > 0 {
            intervals_257.push(',');
        }
        let secs = i * 2;
        intervals_257.push_str(&format!(
            "19700101T{:02}{:02}{:02}Z/PT1S",
            secs / 3600,
            (secs % 3600) / 60,
            secs % 60
        ));
    }
    let body_257 = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VFREEBUSY\r\nFREEBUSY:{intervals_257}\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    );
    assert_eq!(
        parse_caldav_freebusy_body(body_257.as_bytes(), 0, 100_000_000)
            .unwrap_err()
            .code(),
        ConnectorErrorCode::ProviderBadResponse
    );

    // Builder closed-window checks and max-year boundary.
    for (start, end) in [(0, 0), (10, 5), (0, u64::MAX), (0, 253_402_300_799_001)] {
        assert_eq!(
            build_caldav_freebusy_query(start, end).unwrap_err().code(),
            ConnectorErrorCode::InvalidWindow
        );
    }
    assert!(build_caldav_freebusy_query(0, 253_402_300_799_000).is_ok());
}


#[test]
fn seeded_malformed_switch_state_bytes_never_panic() {
    let mut rng = XorShift64(0x5EED_C0DE_1234_ABCD);
    for _ in 0..512 {
        let len = (rng.next() % 640) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let _ = parse_switch_state_bytes(&bytes);
    }
    // Valid shape parses; any single invalid field/byte fails closed.
    let nonce = "a".repeat(64);
    let valid = format!(
        "{{\"version\":1,\"enabled\":true,\"generation\":7,\"nonce\":\"{nonce}\",\"changed_at_ms\":9}}"
    );
    assert!(parse_switch_state_bytes(valid.as_bytes()).is_ok());
    for bad in [
        valid.replace("\"version\":1", "\"version\":2"),
        valid.replace("\"generation\":7", "\"generation\":0"),
        valid.replace("\"changed_at_ms\":9", "\"changed_at_ms\":0"),
        valid.replace(&nonce, &"A".repeat(64)),
        valid.replace("\"enabled\":true", "\"enabled\":\"yes\""),
        format!("{valid},\"extra\":1"),
        format!("{valid} trailing"),
        valid.bytes().take(10).map(char::from).collect::<String>(),
    ] {
        assert!(parse_switch_state_bytes(bad.as_bytes()).is_err());
    }
    assert!(parse_switch_state_bytes(&vec![b'x'; 513]).is_err());
}
