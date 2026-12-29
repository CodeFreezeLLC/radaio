//! OS randomness for keys, nonces and ids. The one place `getrandom` may fail is here, and a failure aborts: without
//! randomness no key or token may be made, and a weak fallback would be worse than no output (the same policy as
//! `rage` and `rustls`).

/// Fill `buf` from the OS random source.
///
/// # Panics
/// When the OS random source is unavailable; nothing cryptographic may continue without it.
#[allow(
    clippy::expect_used,
    reason = "no safe way to continue without OS randomness"
)]
pub fn fill(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS randomness unavailable");
}
