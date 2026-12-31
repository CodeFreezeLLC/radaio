//! The message envelope: a cleartext JSON frame the relay routes by, a fixed 160-byte header that
//! is the AEAD's associated data, and a ciphertext sealed to the recipient's current X-Wing key with an inner
//! Ed25519 signature by the sender's identity over `hdr ‖ body`.
//!
//! ```text
//! hdr = "pipe/v1/env" ‖ v=1 ‖ kind=1 ‖ from_fp(32) ‖ to_fp(32) ‖ id(16) ‖ ekid(8) ‖ ts(8 BE) ‖ ttl_s(4 BE)
//!       ‖ SHA-256(token)(32) ‖ reserved(15, zero)                                    = 160 bytes
//! plaintext = body_len(4 BE) ‖ body ‖ sig(64) ‖ zero padding to a multiple of 256
//! sig = Ed25519(sender, "pipe/v1/msg" ‖ 0x00 ‖ hdr ‖ body)
//! ct  = xwing_ct(1120) ‖ HPKE.Seal(info = "pipe/v1/hpke" ‖ from_fp ‖ to_fp, aad = hdr, plaintext)
//! ```

use crate::encoding::{b64_decode, b64_encode, Bytes, Bytes16};
use crate::fp::Fingerprint;
use crate::hpke;
use crate::identity::{IdentityKey, IdentityPublic};
use crate::kem::{self, EncSecret, CT_LEN, EKID_LEN};
use crate::time::SKEW_S;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Length of the binary header that is authenticated as AEAD associated data.
pub const HEADER_LEN: usize = 160;
/// Magic bytes that open every header.
pub const HEADER_MAGIC: &[u8; 11] = b"pipe/v1/env";
/// Header `kind` for a message.
pub const KIND_MSG: u8 = 1;
/// Longest plaintext body, in bytes.
pub const MAX_BODY: usize = 60_000;
/// Plaintext is padded to a multiple of this, in bytes, before sealing.
pub const PAD_BLOCK: usize = 256;
/// Longest time-to-live a sender may ask for, in seconds.
pub const MAX_TTL_S: u32 = 300;
/// Signing domain of the sender's signature inside the plaintext.
pub const MSG_SIG_DOMAIN: &str = "pipe/v1/msg";
/// Prefix of the HPKE `info` string.
pub const HPKE_INFO_PREFIX: &[u8] = b"pipe/v1/hpke";
/// Outer frame cap for `send`-scope envelopes.
pub const MAX_FRAME: usize = 96 * 1024;

/// The authenticated header fields.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    /// Sender fingerprint.
    pub from: Fingerprint,
    /// Recipient fingerprint.
    pub to: Fingerprint,
    /// Message id, 16 random bytes.
    pub id: [u8; 16],
    /// Id of the recipient encryption key the message was sealed to.
    pub ekid: [u8; EKID_LEN],
    /// Sent at, Unix seconds.
    pub ts: u64,
    /// Time to live, seconds; the relay drops the frame after `ts + ttl_s`.
    pub ttl_s: u32,
    /// SHA-256 of the grant token presented with the frame.
    pub token_sha256: [u8; 32],
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("ts", &self.ts)
            .finish_non_exhaustive()
    }
}

impl Header {
    /// The fixed-length binary form (magic, version, then the fields in order).
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[0..11].copy_from_slice(HEADER_MAGIC);
        h[11] = VERSION_BYTE;
        h[12] = KIND_MSG;
        h[13..45].copy_from_slice(self.from.as_bytes());
        h[45..77].copy_from_slice(self.to.as_bytes());
        h[77..93].copy_from_slice(&self.id);
        h[93..101].copy_from_slice(&self.ekid);
        h[101..109].copy_from_slice(&self.ts.to_be_bytes());
        h[109..113].copy_from_slice(&self.ttl_s.to_be_bytes());
        h[113..145].copy_from_slice(&self.token_sha256);
        // 145..160 reserved, zero
        h
    }

    /// Strict parse: magic, version, kind and zero reserved bytes are all required.
    pub fn parse(b: &[u8]) -> Option<Header> {
        if b.len() != HEADER_LEN
            || &b[0..11] != HEADER_MAGIC
            || u64::from(b[11]) != VERSION
            || b[12] != KIND_MSG
        {
            return None;
        }
        if b[145..160].iter().any(|x| *x != 0) {
            return None;
        }
        Some(Header {
            from: Fingerprint::from_bytes(b[13..45].try_into().ok()?),
            to: Fingerprint::from_bytes(b[45..77].try_into().ok()?),
            id: b[77..93].try_into().ok()?,
            ekid: b[93..101].try_into().ok()?,
            ts: u64::from_be_bytes(b[101..109].try_into().ok()?),
            ttl_s: u32::from_be_bytes(b[109..113].try_into().ok()?),
            token_sha256: b[113..145].try_into().ok()?,
        })
    }
}

/// The envelope protocol version this code reads and writes (the header's version byte and the frame's `v`).
pub const VERSION: u64 = VERSION_BYTE as u64;
const VERSION_BYTE: u8 = 1;

/// The cleartext frame as the relay sees it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(rename = "type")]
    /// Frame type, always `env`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// Message id.
    pub id: Bytes16,
    /// Payload kind (`msg`).
    pub kind: String,
    /// Sender fingerprint.
    pub from: Fingerprint,
    /// Recipient fingerprint.
    pub to: Fingerprint,
    /// Id of the recipient encryption key used.
    pub ekid: Bytes<EKID_LEN>,
    /// Sent at, Unix seconds.
    pub ts: u64,
    /// Time to live, seconds.
    pub ttl_s: u32,
    /// The sender's grant token, verbatim.
    pub token: String,
    /// The HPKE ciphertext, base64url.
    pub ct: String,
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envelope")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("ts", &self.ts)
            .finish_non_exhaustive()
    }
}

impl Envelope {
    /// The header these frame fields imply. The receiver recomputes it; the AEAD proves the sender used the same.
    pub fn header(&self) -> Header {
        Header {
            from: self.from,
            to: self.to,
            id: self.id.0,
            ekid: self.ekid.0,
            ts: self.ts,
            ttl_s: self.ttl_s,
            token_sha256: Sha256::digest(self.token.as_bytes()).into(),
        }
    }

    /// Cheap structural checks before any cryptography: version, kind, ttl, distinct parties.
    pub fn shape_ok(&self) -> bool {
        self.t == "env"
            && self.v == VERSION
            && self.kind == "msg"
            && self.ttl_s >= 1
            && self.ttl_s <= MAX_TTL_S
            && self.from != self.to
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Why sealing was refused.
pub enum SealError {
    /// The body exceeds [`MAX_BODY`].
    TooLarge,
    /// The recipient's encryption key does not parse.
    BadRecipientKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Why an envelope was refused on receipt. Coarse on purpose.
pub enum OpenError {
    /// Structural checks failed ([`Envelope::shape_ok`]).
    Shape,
    /// Addressed to another fingerprint.
    NotForMe,
    /// Sealed to an encryption key this endpoint no longer holds.
    UnknownEkid,
    /// Past `ts + ttl_s`, or too far in the future.
    Stale,
    /// The AEAD rejected the ciphertext.
    Ciphertext,
    /// The sender's signature inside the plaintext does not verify.
    Signature,
    /// The plaintext body is not a valid body (see [`crate::body`]).
    Body,
}

fn hpke_info(from: &Fingerprint, to: &Fingerprint) -> Vec<u8> {
    let mut info = Vec::with_capacity(HPKE_INFO_PREFIX.len() + 64);
    info.extend_from_slice(HPKE_INFO_PREFIX);
    info.extend_from_slice(from.as_bytes());
    info.extend_from_slice(to.as_bytes());
    info
}

/// Seal `body` from `sender` to `to`, whose current encapsulation key is `recipient_ek` (from its cert), under the
/// contact grant `token`. `id` must be fresh random bytes; `ts` is the sender's clock.
pub fn seal(
    sender: &IdentityKey,
    to: &Fingerprint,
    recipient_ek: &[u8],
    token: &str,
    body: &[u8],
    id: [u8; 16],
    ts: u64,
    ttl_s: u32,
) -> Result<Envelope, SealError> {
    if body.len() > MAX_BODY {
        return Err(SealError::TooLarge);
    }
    let ek = kem::parse_ek(recipient_ek).ok_or(SealError::BadRecipientKey)?;
    let from = sender.fingerprint();
    let header = Header {
        from,
        to: *to,
        id,
        ekid: kem::ekid(recipient_ek),
        ts,
        ttl_s: ttl_s.clamp(1, MAX_TTL_S),
        token_sha256: Sha256::digest(token.as_bytes()).into(),
    };
    let hdr = header.to_bytes();

    // plaintext = len ‖ body ‖ sig ‖ pad
    let mut signed = Vec::with_capacity(HEADER_LEN + body.len());
    signed.extend_from_slice(&hdr);
    signed.extend_from_slice(body);
    let sig = sender.sign(MSG_SIG_DOMAIN, &signed);
    let raw_len = 4 + body.len() + 64;
    let padded_len = raw_len.div_ceil(PAD_BLOCK) * PAD_BLOCK;
    let mut pt = Vec::with_capacity(padded_len);
    pt.extend_from_slice(&(body.len() as u32).to_be_bytes());
    pt.extend_from_slice(body);
    pt.extend_from_slice(&sig);
    pt.resize(padded_len, 0);

    let (kem_ct, ss) = kem::encapsulate(&ek);
    let aead_ct = hpke::seal(hpke::KEM_ID_XWING, &ss, &hpke_info(&from, to), &hdr, &pt);
    let mut ct = Vec::with_capacity(CT_LEN + aead_ct.len());
    ct.extend_from_slice(&kem_ct);
    ct.extend_from_slice(&aead_ct);

    Ok(Envelope {
        t: "env".into(),
        v: 1,
        id: Bytes(id),
        kind: "msg".into(),
        from,
        to: *to,
        ekid: Bytes(header.ekid),
        ts,
        ttl_s: header.ttl_s,
        token: token.to_string(),
        ct: b64_encode(&ct),
    })
}

/// Open an envelope addressed to `me` with one of my encryption keys, authenticating the sender by its identity key
/// (learned at pairing). Replay and grant checks are the caller's (they need its state).
#[allow(
    clippy::unwrap_used,
    reason = "the slice lengths are checked just above"
)]
pub fn open(
    me: &Fingerprint,
    keys: &[&EncSecret],
    sender_identity: &IdentityPublic,
    env: &Envelope,
    now: u64,
) -> Result<Vec<u8>, OpenError> {
    if !env.shape_ok() {
        return Err(OpenError::Shape);
    }
    if &env.to != me {
        return Err(OpenError::NotForMe);
    }
    if env.from != sender_identity.fingerprint() {
        return Err(OpenError::Signature);
    }
    if env.ts > now.saturating_add(SKEW_S)
        || env
            .ts
            .saturating_add(u64::from(env.ttl_s))
            .saturating_add(SKEW_S)
            < now
    {
        return Err(OpenError::Stale);
    }
    let key = keys
        .iter()
        .find(|k| k.ekid() == env.ekid.0)
        .ok_or(OpenError::UnknownEkid)?;
    let ct = b64_decode(&env.ct).ok_or(OpenError::Shape)?;
    if ct.len() < CT_LEN + 16 {
        return Err(OpenError::Shape);
    }
    let header = env.header();
    let hdr = header.to_bytes();
    let ss = key
        .decapsulate(&ct[..CT_LEN])
        .ok_or(OpenError::Ciphertext)?;
    let pt = hpke::open(
        hpke::KEM_ID_XWING,
        &ss,
        &hpke_info(&env.from, &env.to),
        &hdr,
        &ct[CT_LEN..],
    )
    .ok_or(OpenError::Ciphertext)?;
    if pt.len() < 4 + 64 {
        return Err(OpenError::Body);
    }
    let body_len = u32::from_be_bytes(pt[0..4].try_into().unwrap()) as usize;
    if body_len > MAX_BODY || 4 + body_len + 64 > pt.len() {
        return Err(OpenError::Body);
    }
    let body = &pt[4..4 + body_len];
    let sig: [u8; 64] = pt[4 + body_len..4 + body_len + 64].try_into().unwrap();
    // Padding is inside the AEAD, so this is not a security check; it closes a sender-controlled side channel.
    if pt[4 + body_len + 64..].iter().any(|b| *b != 0) {
        return Err(OpenError::Body);
    }
    let mut signed = Vec::with_capacity(HEADER_LEN + body_len);
    signed.extend_from_slice(&hdr);
    signed.extend_from_slice(body);
    if !sender_identity.verify(MSG_SIG_DOMAIN, &signed, &sig) {
        return Err(OpenError::Signature);
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (IdentityKey, IdentityKey, EncSecret) {
        (
            IdentityKey::from_seed([1u8; 32]),
            IdentityKey::from_seed([2u8; 32]),
            EncSecret::from_seed([3u8; 32]),
        )
    }

    #[test]
    fn header_roundtrip_and_strictness() {
        let (a, b, k) = setup();
        let h = Header {
            from: a.fingerprint(),
            to: b.fingerprint(),
            id: [9; 16],
            ekid: k.ekid(),
            ts: 1000,
            ttl_s: 60,
            token_sha256: [4; 32],
        };
        let bytes = h.to_bytes();
        assert_eq!(Header::parse(&bytes).unwrap(), h);
        let mut bad = bytes;
        bad[150] = 1;
        assert!(Header::parse(&bad).is_none(), "reserved must be zero");
        let mut bad = bytes;
        bad[11] = 2;
        assert!(Header::parse(&bad).is_none(), "version");
    }

    #[test]
    fn seal_open_roundtrip_and_every_header_field_is_bound() {
        let (alice, bob, bob_k) = setup();
        let env = seal(
            &alice,
            &bob.fingerprint(),
            &bob_k.public_bytes(),
            "grant-token",
            b"hello bob",
            [7; 16],
            1000,
            60,
        )
        .unwrap();
        let body = open(&bob.fingerprint(), &[&bob_k], &alice.public(), &env, 1010).unwrap();
        assert_eq!(body, b"hello bob");

        // wrong recipient key
        let other = EncSecret::from_seed([4u8; 32]);
        assert_eq!(
            open(&bob.fingerprint(), &[&other], &alice.public(), &env, 1010).unwrap_err(),
            OpenError::UnknownEkid
        );
        // wrong sender identity
        let mallory = IdentityKey::from_seed([5u8; 32]);
        assert_eq!(
            open(&bob.fingerprint(), &[&bob_k], &mallory.public(), &env, 1010).unwrap_err(),
            OpenError::Signature
        );
        // stale / future
        assert_eq!(
            open(
                &bob.fingerprint(),
                &[&bob_k],
                &alice.public(),
                &env,
                1000 + 60 + 121
            )
            .unwrap_err(),
            OpenError::Stale
        );
        assert_eq!(
            open(
                &bob.fingerprint(),
                &[&bob_k],
                &alice.public(),
                &env,
                1000 - 121
            )
            .unwrap_err(),
            OpenError::Stale
        );
        // relay edits any routed field → AEAD fails
        for mutate in [
            |e: &mut Envelope| e.token = "other-token".into(),
            |e: &mut Envelope| e.ts += 1,
            |e: &mut Envelope| e.ttl_s = 61,
            |e: &mut Envelope| e.id = Bytes([8; 16]),
        ] {
            let mut e = env.clone();
            mutate(&mut e);
            assert_eq!(
                open(&bob.fingerprint(), &[&bob_k], &alice.public(), &e, 1010).unwrap_err(),
                OpenError::Ciphertext
            );
        }
        // re-targeting: swap `to` to carol (who has bob's key material in this test) fails before/at the AEAD
        let carol = IdentityKey::from_seed([6u8; 32]);
        let mut e = env.clone();
        e.to = carol.fingerprint();
        assert_eq!(
            open(&carol.fingerprint(), &[&bob_k], &alice.public(), &e, 1010).unwrap_err(),
            OpenError::Ciphertext
        );
        // ciphertext bit flip
        let mut e = env.clone();
        let mut ct = b64_decode(&e.ct).unwrap();
        ct[CT_LEN + 3] ^= 1;
        e.ct = b64_encode(&ct);
        assert_eq!(
            open(&bob.fingerprint(), &[&bob_k], &alice.public(), &e, 1010).unwrap_err(),
            OpenError::Ciphertext
        );
        // kem ciphertext bit flip: implicit rejection → AEAD fails
        let mut e = env.clone();
        let mut ct = b64_decode(&e.ct).unwrap();
        ct[3] ^= 1;
        e.ct = b64_encode(&ct);
        assert_eq!(
            open(&bob.fingerprint(), &[&bob_k], &alice.public(), &e, 1010).unwrap_err(),
            OpenError::Ciphertext
        );
    }

    #[test]
    fn size_limits_and_padding() {
        let (alice, bob, bob_k) = setup();
        let big = vec![b'x'; MAX_BODY];
        let env = seal(
            &alice,
            &bob.fingerprint(),
            &bob_k.public_bytes(),
            "t",
            &big,
            [1; 16],
            1,
            1,
        )
        .unwrap();
        let ct = b64_decode(&env.ct).unwrap();
        assert_eq!(
            (ct.len() - CT_LEN - 16) % PAD_BLOCK,
            0,
            "plaintext padded to 256"
        );
        assert!(
            serde_json::to_string(&env).unwrap().len() <= MAX_FRAME,
            "maximal body fits the frame cap"
        );
        assert_eq!(
            seal(
                &alice,
                &bob.fingerprint(),
                &bob_k.public_bytes(),
                "t",
                &vec![0; MAX_BODY + 1],
                [1; 16],
                1,
                1
            )
            .unwrap_err(),
            SealError::TooLarge
        );
        let empty = seal(
            &alice,
            &bob.fingerprint(),
            &bob_k.public_bytes(),
            "t",
            b"",
            [1; 16],
            1,
            1,
        )
        .unwrap();
        assert_eq!(
            open(&bob.fingerprint(), &[&bob_k], &alice.public(), &empty, 1).unwrap(),
            b""
        );
    }

    #[test]
    fn multiple_keys_select_by_ekid() {
        let (alice, bob, current) = setup();
        let previous = EncSecret::from_seed([9u8; 32]);
        let env = seal(
            &alice,
            &bob.fingerprint(),
            &previous.public_bytes(),
            "t",
            b"late",
            [2; 16],
            1,
            60,
        )
        .unwrap();
        assert_eq!(
            open(
                &bob.fingerprint(),
                &[&current, &previous],
                &alice.public(),
                &env,
                2
            )
            .unwrap(),
            b"late"
        );
    }

    #[test]
    fn json_is_strict() {
        let (alice, bob, bob_k) = setup();
        let env = seal(
            &alice,
            &bob.fingerprint(),
            &bob_k.public_bytes(),
            "t",
            b"x",
            [1; 16],
            1,
            1,
        )
        .unwrap();
        let mut v: serde_json::Value = serde_json::to_value(&env).unwrap();
        v["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Envelope>(v).is_err());
    }
}
