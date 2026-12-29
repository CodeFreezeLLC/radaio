#![no_main]
//! Tokens from arbitrary text: cert, contact grant, invite, owner proof. Each verifier must refuse
//! or accept without panicking, and never accept something not signed by the expected key.
use libfuzzer_sys::fuzz_target;
use radaio_core::identity::IdentityKey;
use radaio_core::token::{verify_cert, verify_contact, verify_invite, verify_opproof};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else { return };
    let ca = IdentityKey::from_seed([0xCA; 32]);
    let me = IdentityKey::from_seed([0x01; 32]);
    let owner = IdentityKey::from_seed([0x0E; 32]);
    let now = 1_700_000_000u64;
    // nothing the fuzzer produces carries a signature by these keys
    assert!(verify_cert(raw, &ca.public(), now).is_err());
    assert!(verify_contact(raw, Some(&me.fingerprint()), None, now).is_err());
    assert!(verify_contact(raw, None, None, now).is_err());
    assert!(verify_invite(raw, now).is_err());
    assert!(verify_opproof(raw, &[("owner".to_string(), owner.public())], &me.fingerprint(), now).is_err());
});
