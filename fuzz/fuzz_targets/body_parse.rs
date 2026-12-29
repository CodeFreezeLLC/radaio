#![no_main]
//! Sealed bodies (text, delivered, read, rekey, rekey_ack) from arbitrary bytes: parse or None.
use libfuzzer_sys::fuzz_target;
use radaio_core::body::{parse_body, Body};

fuzz_target!(|data: &[u8]| {
    if let Some(b) = parse_body(data) {
        match b {
            Body::Text(t) => assert!(t.text.chars().count() <= radaio_core::normalize::MAX_TEXT_CHARS),
            Body::Delivered(ids) | Body::Read(ids) => assert!(!ids.is_empty() && ids.len() <= 64),
            Body::Rekey(r) | Body::RekeyAck(r) => assert!(r.grant.len() <= 4096 && r.cert.len() <= 4096),
        }
    }
});
