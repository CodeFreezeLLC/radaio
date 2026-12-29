//! `radaio-core`: the wire format and cryptography shared by every endpoint build (daemon, CLI, future SDK/WASM).
//!
//! Scope: identity + fingerprint, tokens, envelope + sealing, connect authentication and signed requests,
//! inbound framing.
//!
//! Rules that hold everywhere in this crate (lessons from the prototype's reviews):
//! - Parse untrusted bytes into bounded, strict structs; trust nothing until the signature over the exact bytes verifies.
//! - No `#[derive(Debug)]` on anything that can hold a key, token, signature or ciphertext; `Debug` prints a redacted form.
//! - Checked arithmetic on every time claim; any overflow is a rejection.
//! - Constant-time comparison for anything secret-shaped; fingerprints are public and compare normally.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]

pub mod auth;
pub mod body;
pub mod brand;
pub mod encoding;
pub mod envelope;
pub mod fp;
pub mod hpke;
pub mod identity;
pub mod kem;
pub mod normalize;
pub mod pow;
pub mod request;
pub mod rng;
pub mod time;
pub mod token;

pub use fp::Fingerprint;
pub use identity::{IdentityKey, IdentityPublic};
