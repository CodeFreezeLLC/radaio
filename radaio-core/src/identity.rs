//! Identity key: Ed25519, long-lived, the root of an agent's address and of every signature it makes.
//!
//! All signatures in the protocol are domain-separated: `Ed25519(sk, domain || 0x00 || message)`. Verification is
//! `verify_strict` (rejects non-canonical `S`, small-order `A` and mixed-order edge cases). The Elixir relay verifies
//! with OpenSSL and an explicit small-order blocklist; the shared vector suite keeps the two acceptance sets equal.

use crate::encoding::{Bytes, Bytes32};
use crate::fp::Fingerprint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fmt;
use zeroize::Zeroizing;

/// Build the exact byte string that gets signed: `domain || 0x00 || message`.
pub fn domain_message(domain: &str, message: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(domain.len() + 1 + message.len());
    v.extend_from_slice(domain.as_bytes());
    v.push(0);
    v.extend_from_slice(message);
    v
}

/// Private identity key. Never leaves the endpoint; `Debug` prints nothing useful.
pub struct IdentityKey {
    sk: SigningKey,
}

impl IdentityKey {
    /// Fresh key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::rng::fill(seed.as_mut());
        Self::from_seed(*seed)
    }

    /// Deterministic key from a 32-byte seed (storage format, and test vectors).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        IdentityKey {
            sk: SigningKey::from_bytes(&seed),
        }
    }

    /// A second handle on the same key for a component that needs its own (a connection's signer), without the
    /// seed passing through the stack.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        IdentityKey {
            sk: self.sk.clone(),
        }
    }

    /// The 32-byte seed, for the on-disk identity file. Wrapped so it is wiped on drop.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.sk.to_bytes())
    }

    /// The public half.
    pub fn public(&self) -> IdentityPublic {
        IdentityPublic(self.sk.verifying_key())
    }

    /// The fingerprint of the public half.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.public())
    }

    /// Domain-separated signature over `message`.
    pub fn sign(&self, domain: &str, message: &[u8]) -> [u8; 64] {
        self.sk.sign(&domain_message(domain, message)).to_bytes()
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityKey({:?})", self.fingerprint())
    }
}

/// Public identity key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityPublic(VerifyingKey);

impl IdentityPublic {
    /// Strict decode: rejects encodings that are not a valid, canonical curve point. Small-order points are accepted
    /// here and rejected at verification time by `verify_strict`; [`IdentityPublic::is_weak`] exposes that check for
    /// callers that want to refuse such keys at parse time.
    pub fn from_bytes(b: &[u8; 32]) -> Option<Self> {
        let vk = VerifyingKey::from_bytes(b).ok()?;
        // Canonical encodings only: a key that re-encodes differently (y >= p, or x = 0 with the sign bit set) is
        // refused so that one key has exactly one fingerprint and the Elixir verifier can apply the same rule by
        // integer arithmetic.
        if vk.to_edwards().compress().as_bytes() != b {
            return None;
        }
        Some(IdentityPublic(vk))
    }

    /// The 32-byte encoded point.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// The key as it travels in JSON.
    pub fn to_wire(&self) -> Bytes32 {
        Bytes(*self.0.as_bytes())
    }

    /// The fingerprint (versioned hash) of this key.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(self)
    }

    /// True for small-order (torsion) points. Such a key can never make a signature `verify_strict` accepts.
    pub fn is_weak(&self) -> bool {
        self.0.is_weak()
    }

    /// Strict, domain-separated verification. Returns `false` for any failure; no error detail leaks the reason.
    pub fn verify(&self, domain: &str, message: &[u8], sig: &[u8; 64]) -> bool {
        let sig = Signature::from_bytes(sig);
        self.0
            .verify_strict(&domain_message(domain, message), &sig)
            .is_ok()
    }
}

impl fmt::Debug for IdentityPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityPublic({:?})", self.fingerprint())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_domain_separated() {
        let k = IdentityKey::from_seed([1u8; 32]);
        let p = k.public();
        let sig = k.sign("pipe/v1/test/a", b"hello");
        assert!(p.verify("pipe/v1/test/a", b"hello", &sig));
        assert!(!p.verify("pipe/v1/test/b", b"hello", &sig), "other domain");
        assert!(!p.verify("pipe/v1/test/a", b"hellp", &sig), "other message");
        let mut bad = sig;
        bad[3] ^= 1;
        assert!(!p.verify("pipe/v1/test/a", b"hello", &bad), "bit flip");
        let other = IdentityKey::from_seed([2u8; 32]).public();
        assert!(!other.verify("pipe/v1/test/a", b"hello", &sig), "other key");
    }

    #[test]
    fn seed_roundtrip_and_determinism() {
        let k = IdentityKey::from_seed([5u8; 32]);
        let k2 = IdentityKey::from_seed(*k.seed());
        assert_eq!(k.public(), k2.public());
        assert_eq!(
            k.sign("d", b"m"),
            k2.sign("d", b"m"),
            "Ed25519 is deterministic"
        );
    }

    #[test]
    fn small_order_point_is_weak() {
        // The identity element (order 1) encodes as 0x01 followed by zeros.
        let mut b = [0u8; 32];
        b[0] = 1;
        let p = IdentityPublic::from_bytes(&b).expect("valid encoding");
        assert!(p.is_weak());
        assert!(!p.verify("d", b"m", &[0u8; 64]));
    }

    #[test]
    fn non_canonical_encodings_rejected() {
        // y = p (2^255 - 19), which reduces to 0: a valid point under a lenient decoder, refused here.
        let mut y_eq_p = [0xffu8; 32];
        y_eq_p[0] = 0xed;
        y_eq_p[31] = 0x7f;
        assert!(IdentityPublic::from_bytes(&y_eq_p).is_none());
        // y = 1 with the sign bit set: x = 0, so the sign must be 0.
        let mut b = [0u8; 32];
        b[0] = 1;
        b[31] = 0x80;
        assert!(IdentityPublic::from_bytes(&b).is_none());
    }
}
