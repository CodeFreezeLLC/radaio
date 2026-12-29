//! Encryption keys: X-Wing (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem) via the `RustCrypto` `x-wing` crate.
//! The combiner is the crate's (the draft's construction and vectors); nothing is hand-rolled here.
//!
//! An agent's encryption key rotates with every device cert; the 32-byte decapsulation seed is what
//! the daemon stores, the 1216-byte encapsulation key is what the cert publishes.

use sha2::{Digest, Sha256};
use std::fmt;
#[allow(unused_imports)]
use x_wing::KeyExport as _;
use x_wing::{Decapsulate, Decapsulator, Encapsulate, EncapsulationKey};
use zeroize::Zeroizing;

/// Encapsulation (public) key length, bytes.
pub const EK_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE; // 1216
/// Ciphertext length, bytes.
pub const CT_LEN: usize = x_wing::CIPHERTEXT_SIZE; // 1120
/// Seed (stored secret) length, bytes.
pub const SEED_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE; // 32
/// Shared-secret length, bytes.
pub const SS_LEN: usize = 32;
/// Short identifier of an encryption key carried in the header: `SHA-256(ek)[0..8]`.
pub const EKID_LEN: usize = 8;

/// The private side. `Debug` prints only the key id.
pub struct EncSecret {
    seed: Zeroizing<[u8; SEED_LEN]>,
    dk: x_wing::DecapsulationKey,
}

impl fmt::Debug for EncSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EncSecret(ekid {:02x?})", self.ekid())
    }
}

impl EncSecret {
    /// Fresh key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        crate::rng::fill(seed.as_mut());
        Self::from_seed(*seed)
    }

    /// Deterministic expansion from the stored 32-byte seed (the draft's `expandDecapsulationKey`).
    pub fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        EncSecret {
            seed: Zeroizing::new(seed),
            dk: x_wing::DecapsulationKey::from(seed),
        }
    }

    /// The 32-byte seed the key expands from, for the on-disk key file.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The public encapsulation key, as published in the cert.
    pub fn public_bytes(&self) -> [u8; EK_LEN] {
        let ek = self.dk.encapsulation_key();
        let bytes = x_wing::KeyExport::to_bytes(ek);
        let mut out = [0u8; EK_LEN];
        out.copy_from_slice(bytes.as_ref());
        out
    }

    /// The key id of the public key (`SHA-256(ek)[0..8]`).
    pub fn ekid(&self) -> [u8; EKID_LEN] {
        ekid(&self.public_bytes())
    }

    /// Recover the shared secret from an X-Wing ciphertext. `None` only for a wrong-length ciphertext: X-Wing
    /// decapsulation is implicit-rejection, so a forged ciphertext yields a wrong key and the AEAD fails instead.
    pub fn decapsulate(&self, ct: &[u8]) -> Option<Zeroizing<[u8; SS_LEN]>> {
        if ct.len() != CT_LEN {
            return None;
        }
        let ct = x_wing::Ciphertext::try_from(ct).ok()?;
        let ss = self.dk.decapsulate(&ct);
        let mut out = Zeroizing::new([0u8; SS_LEN]);
        out.copy_from_slice(ss.as_ref());
        Some(out)
    }
}

/// `SHA-256(ek)[0..8]` over the exact encapsulation-key bytes.
pub fn ekid(ek: &[u8]) -> [u8; EKID_LEN] {
    let h: [u8; 32] = Sha256::digest(ek).into();
    let mut out = [0u8; EKID_LEN];
    out.copy_from_slice(&h[..EKID_LEN]);
    out
}

/// Parse a published encapsulation key.
pub fn parse_ek(bytes: &[u8]) -> Option<EncapsulationKey> {
    if bytes.len() != EK_LEN {
        return None;
    }
    EncapsulationKey::try_from(bytes).ok()
}

/// Encapsulate to a recipient key: `(ciphertext, shared_secret)` with fresh randomness.
pub fn encapsulate(ek: &EncapsulationKey) -> ([u8; CT_LEN], Zeroizing<[u8; SS_LEN]>) {
    let (ct, ss) = ek.encapsulate();
    let mut ct_out = [0u8; CT_LEN];
    ct_out.copy_from_slice(ct.as_ref());
    let mut ss_out = Zeroizing::new([0u8; SS_LEN]);
    ss_out.copy_from_slice(ss.as_ref());
    (ct_out, ss_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_determinism() {
        let a = EncSecret::from_seed([7u8; 32]);
        let b = EncSecret::from_seed([7u8; 32]);
        assert_eq!(a.public_bytes(), b.public_bytes(), "seed → same key");
        let ek = parse_ek(&a.public_bytes()).unwrap();
        let (ct, ss) = encapsulate(&ek);
        let ss2 = a.decapsulate(&ct).unwrap();
        assert_eq!(*ss, *ss2);
        let other = EncSecret::from_seed([8u8; 32]);
        assert_ne!(
            *other.decapsulate(&ct).unwrap(),
            *ss,
            "implicit rejection yields a different key"
        );
        assert!(a.decapsulate(&ct[..CT_LEN - 1]).is_none());
        assert_eq!(a.ekid(), ekid(&a.public_bytes()));
        assert!(parse_ek(&[0u8; EK_LEN - 1]).is_none());
    }
}
