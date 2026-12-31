use std::io::Cursor;

use peergent_connector::{
    ConnectorErrorCode,
    backend::parse_freebusy_response_body,
    protocol::{Request, Response, read_frame},
    validate_endpoint_url,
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
