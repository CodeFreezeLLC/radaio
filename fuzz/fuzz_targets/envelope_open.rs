#![no_main]
//! A relay-delivered `env` frame: JSON from the wire into `Envelope`, then `open` against fixed recipient keys and a
//! fixed sender identity. Every failure must be a clean `OpenError`; a success is impossible here (the fuzzer does
//! not hold the sender's key), so one would be a bug too.
use libfuzzer_sys::fuzz_target;
use radaio_core::envelope::{open, Envelope};
use radaio_core::identity::IdentityKey;
use radaio_core::kem::EncSecret;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(env) = serde_json::from_str::<Envelope>(text) else { return };
    let me = IdentityKey::from_seed([0x11; 32]);
    let k1 = EncSecret::from_seed([0x22; 32]);
    let k2 = EncSecret::from_seed([0x33; 32]);
    let sender = IdentityKey::from_seed([0x44; 32]);
    let keys = [&k1, &k2];
    for now in [0u64, 1_700_000_000, u64::MAX / 2] {
        if let Ok(body) = open(&me.fingerprint(), &keys, &sender.public(), &env, now) {
            panic!("opened an envelope the fuzzer could not have sealed ({} bytes)", body.len());
        }
    }
});
