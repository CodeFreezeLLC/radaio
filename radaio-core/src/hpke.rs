//! HPKE base mode (RFC 9180 §5.1) with HKDF-SHA256 and ChaCha20-Poly1305, over a KEM that already yields a uniform
//! shared secret and an encapsulation (X-Wing: KEM id 0x647a, draft-ietf-hpke-pq). This module is the key schedule
//! and the single-shot seal/open; the KEM lives in `kem.rs`.
//!
//! The schedule is verified against RFC 9180 Appendix A.2 (DHKEM(X25519), HKDF-SHA256, ChaCha20-Poly1305, base
//! mode) in the tests, with DHKEM implemented in the test only. Changing a label, order or length breaks that test.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// HPKE KEM id for X-Wing (draft-connolly-cfrg-xwing-kem).
pub const KEM_ID_XWING: u16 = 0x647a;
/// HPKE KEM id for DHKEM(X25519, HKDF-SHA256) (RFC 9180).
pub const KEM_ID_DHKEM_X25519: u16 = 0x0020;
/// HPKE KDF id for HKDF-SHA256.
pub const KDF_ID_HKDF_SHA256: u16 = 0x0001;
/// HPKE AEAD id for ChaCha20-Poly1305.
pub const AEAD_ID_CHACHA20POLY1305: u16 = 0x0003;
const NK: usize = 32;
const NN: usize = 12;
const MODE_BASE: u8 = 0x00;

fn suite_id(kem_id: u16) -> [u8; 10] {
    let mut s = *b"HPKE\0\0\0\0\0\0";
    s[4..6].copy_from_slice(&kem_id.to_be_bytes());
    s[6..8].copy_from_slice(&KDF_ID_HKDF_SHA256.to_be_bytes());
    s[8..10].copy_from_slice(&AEAD_ID_CHACHA20POLY1305.to_be_bytes());
    s
}

/// `LabeledExtract(salt, label, ikm)` for a given suite id (10 bytes for HPKE, 5 for a KEM).
pub fn labeled_extract(
    suite: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> (Hkdf<Sha256>, [u8; 32]) {
    let mut labeled = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    let (prk, hk) = Hkdf::<Sha256>::extract(Some(salt), &labeled);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    (hk, out)
}

/// `LabeledExpand(prk, label, info, L)`.
#[allow(
    clippy::expect_used,
    reason = "the output length is a compile-time constant within HKDF's limit"
)]
pub fn labeled_expand(suite: &[u8], hk: &Hkdf<Sha256>, label: &[u8], info: &[u8], out: &mut [u8]) {
    let mut labeled = Vec::with_capacity(2 + 7 + suite.len() + label.len() + info.len());
    labeled.extend_from_slice(&(out.len() as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    hk.expand(&labeled, out).expect("HKDF expand length");
}

/// Key schedule for `mode_base`: `(key, base_nonce)`.
pub fn key_schedule_base(
    kem_id: u16,
    shared_secret: &[u8; 32],
    info: &[u8],
) -> (Zeroizing<[u8; NK]>, [u8; NN]) {
    let suite = suite_id(kem_id);
    let (_, psk_id_hash) = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let (_, info_hash) = labeled_extract(&suite, b"", b"info_hash", info);
    let mut ctx = Vec::with_capacity(1 + 64);
    ctx.push(MODE_BASE);
    ctx.extend_from_slice(&psk_id_hash);
    ctx.extend_from_slice(&info_hash);
    let (secret, _) = labeled_extract(&suite, shared_secret, b"secret", b"");
    let mut key = Zeroizing::new([0u8; NK]);
    labeled_expand(&suite, &secret, b"key", &ctx, key.as_mut());
    let mut base_nonce = [0u8; NN];
    labeled_expand(&suite, &secret, b"base_nonce", &ctx, &mut base_nonce);
    (key, base_nonce)
}

/// Single-shot seal (sequence number 0, so the nonce is the base nonce).
#[allow(
    clippy::expect_used,
    reason = "key and nonce lengths are fixed by the types that produce them"
)]
pub fn seal(
    kem_id: u16,
    shared_secret: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let (key, nonce) = key_schedule_base(kem_id, shared_secret, info);
    let key = Key::try_from(key.as_ref()).expect("32-byte key");
    let nonce = Nonce::try_from(&nonce[..]).expect("12-byte nonce");
    let cipher = ChaCha20Poly1305::new(&key);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AEAD seal")
}

/// Single-shot open. `None` on any failure; no reason is reported.
pub fn open(
    kem_id: u16,
    shared_secret: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let (key, nonce) = key_schedule_base(kem_id, shared_secret, info);
    let key = Key::try_from(key.as_ref()).ok()?;
    let nonce = Nonce::try_from(&nonce[..]).ok()?;
    let cipher = ChaCha20Poly1305::new(&key);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // DHKEM(X25519, HKDF-SHA256) ExtractAndExpand, only to run the RFC vector (RFC 9180 §4.1).
    fn dhkem_x25519_shared_secret(dh: &[u8; 32], enc: &[u8; 32], pk_r: &[u8; 32]) -> [u8; 32] {
        let mut kem_suite = *b"KEM\0\0";
        kem_suite[3..5].copy_from_slice(&KEM_ID_DHKEM_X25519.to_be_bytes());
        let (eae_prk, _) = labeled_extract(&kem_suite, b"", b"eae_prk", dh);
        let mut kem_context = Vec::with_capacity(64);
        kem_context.extend_from_slice(enc);
        kem_context.extend_from_slice(pk_r);
        let mut ss = [0u8; 32];
        labeled_expand(
            &kem_suite,
            &eae_prk,
            b"shared_secret",
            &kem_context,
            &mut ss,
        );
        ss
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn rfc9180_a2_base_mode() {
        // Appendix A.2: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, mode_base.
        let info = h("4f6465206f6e2061204772656369616e2055726e");
        let sk_e: [u8; 32] = h("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600")
            .try_into()
            .unwrap();
        let pk_r: [u8; 32] = h("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
            .try_into()
            .unwrap();
        let enc: [u8; 32] = h("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
            .try_into()
            .unwrap();
        let ss_expected = h("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7");
        let key_expected = h("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91");
        let nonce_expected = h("5c4d98150661b848853b547f");

        let sk = x25519_dalek::StaticSecret::from(sk_e);
        assert_eq!(
            x25519_dalek::PublicKey::from(&sk).to_bytes(),
            enc,
            "enc = pkE"
        );
        let dh = sk
            .diffie_hellman(&x25519_dalek::PublicKey::from(pk_r))
            .to_bytes();
        let ss = dhkem_x25519_shared_secret(&dh, &enc, &pk_r);
        assert_eq!(ss.to_vec(), ss_expected, "DHKEM shared secret");

        let (key, nonce) = key_schedule_base(KEM_ID_DHKEM_X25519, &ss, &info);
        assert_eq!(key.to_vec(), key_expected, "key");
        assert_eq!(nonce.to_vec(), nonce_expected, "base_nonce");

        // encryption 0
        let aad = h("436f756e742d30");
        let pt = h("4265617574792069732074727574682c20747275746820626561757479");
        let ct = h("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");
        assert_eq!(seal(KEM_ID_DHKEM_X25519, &ss, &info, &aad, &pt), ct);
        assert_eq!(
            open(KEM_ID_DHKEM_X25519, &ss, &info, &aad, &ct).unwrap(),
            pt
        );
        assert!(open(KEM_ID_DHKEM_X25519, &ss, &info, b"other aad", &ct).is_none());
    }

    #[test]
    fn xwing_suite_id_differs() {
        let ss = [1u8; 32];
        let (k1, _) = key_schedule_base(KEM_ID_XWING, &ss, b"i");
        let (k2, _) = key_schedule_base(KEM_ID_DHKEM_X25519, &ss, b"i");
        assert_ne!(k1.as_ref(), k2.as_ref());
    }
}
