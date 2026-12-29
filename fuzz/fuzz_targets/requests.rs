#![no_main]
//! Signed control-plane requests (register, certreq) from arbitrary JSON: refuse cleanly.
use libfuzzer_sys::fuzz_target;
use radaio_core::request::{verify_certreq, verify_register, SignedRequest};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(req) = serde_json::from_str::<SignedRequest>(text) else { return };
    let now = 1_700_000_000u64;
    assert!(verify_register(&req, now).is_err());
    assert!(verify_certreq(&req, |_| None, now).is_err());
});
