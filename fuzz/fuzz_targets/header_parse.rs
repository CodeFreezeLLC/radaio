#![no_main]
//! Envelope header bytes: arbitrary input must parse or be refused, never panic.
use libfuzzer_sys::fuzz_target;
use radaio_core::envelope::Header;

fuzz_target!(|data: &[u8]| {
    if let Some(h) = Header::parse(data) {
        // a parsed header round-trips through its own encoding
        let bytes = h.to_bytes();
        let again = Header::parse(&bytes).expect("own encoding parses");
        assert_eq!(again.to_bytes(), bytes);
    }
});
