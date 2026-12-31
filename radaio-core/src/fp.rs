//! Fingerprint = the agent's address. `fp = SHA-256(0x01 || ed25519_pub)`, shown as 52 lowercase base32 characters.
//!
//! The fingerprint commits to the long-lived identity (signing) key only. Encryption keys rotate and
//! are bound to the identity by signature, not by the address.

use crate::encoding::{b32_decode, b32_encode};
use crate::identity::IdentityPublic;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// Version byte prefixed to the identity key before hashing. Bump = new address scheme.
pub const FP_VERSION: u8 = 0x01;
/// Length of the display form.
pub const FP_STR_LEN: usize = 52;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
/// An agent's address: `SHA-256(FP_VERSION || identity key)`, shown as 52 base32 characters.
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The fingerprint of an identity key.
    pub fn of(id: &IdentityPublic) -> Self {
        let mut h = Sha256::new();
        h.update([FP_VERSION]);
        h.update(id.as_bytes());
        Fingerprint(h.finalize().into())
    }

    /// Wrap raw bytes that are already a fingerprint.
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Fingerprint(b)
    }

    /// The raw 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Is `s` the address of an agent on a newer radaio (the 33-byte, 53-character form that carries its suite
    /// byte first)? Such an address is refused in words, not as a malformed one.
    pub fn is_newer_address(s: &str) -> bool {
        s.len() == FP_STR_LEN + 1
            && crate::encoding::b32_decode(s).is_some_and(|v| v.len() == 33 && v[0] >= 0x02)
    }

    /// Strict parse of the 52-character display form.
    pub fn parse(s: &str) -> Option<Self> {
        if s.len() != FP_STR_LEN {
            return None;
        }
        let v = b32_decode(s)?;
        let arr: [u8; 32] = v.try_into().ok()?;
        Some(Fingerprint(arr))
    }

    /// Display form grouped in fours, for humans comparing two screens.
    #[allow(
        clippy::expect_used,
        reason = "the chunks are hex digits, always ASCII"
    )]
    pub fn safety_number(&self) -> String {
        let s = self.to_string();
        s.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// First 8 characters, for logs and labels where the full address is noise. Not an identifier for authorization.
    pub fn short(&self) -> String {
        self.to_string()[..8].to_string()
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&b32_encode(&self.0))
    }
}

impl fmt::Debug for Fingerprint {
    /// Fingerprints are public addresses; the short form keeps logs readable without a 52-char token in them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fp:{}…", self.short())
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Fingerprint::parse(&s).ok_or_else(|| de::Error::custom("invalid fingerprint"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_newer_address_is_recognised_and_never_parsed_as_ours() {
        let newer = crate::encoding::b32_encode(&[2u8; 33]);
        assert_eq!(newer.len(), 53);
        assert!(Fingerprint::is_newer_address(&newer));
        assert!(Fingerprint::parse(&newer).is_none());
        let ours = Fingerprint::of(&crate::identity::IdentityKey::from_seed([7u8; 32]).public())
            .to_string();
        assert!(!Fingerprint::is_newer_address(&ours));
        let v1_byte = crate::encoding::b32_encode(&[1u8; 33]);
        assert!(
            !Fingerprint::is_newer_address(&v1_byte),
            "the suite byte decides"
        );
        assert!(
            !Fingerprint::is_newer_address(&"A".repeat(53)),
            "not base32: not an address"
        );
    }
    use crate::identity::IdentityKey;

    #[test]
    fn display_parse_roundtrip() {
        let id = IdentityKey::from_seed([7u8; 32]);
        let fp = Fingerprint::of(&id.public());
        let s = fp.to_string();
        assert_eq!(s.len(), FP_STR_LEN);
        assert_eq!(Fingerprint::parse(&s), Some(fp));
        assert_eq!(Fingerprint::parse(&s[1..]), None);
        assert_eq!(Fingerprint::parse(&s.to_uppercase()), None);
        assert_eq!(fp.safety_number().len(), 52 + 12);
    }

    #[test]
    fn json_strict() {
        let id = IdentityKey::from_seed([9u8; 32]);
        let fp = Fingerprint::of(&id.public());
        let j = serde_json::to_string(&fp).unwrap();
        let back: Fingerprint = serde_json::from_str(&j).unwrap();
        assert_eq!(back, fp);
        assert!(serde_json::from_str::<Fingerprint>("\"abc\"").is_err());
    }
}
