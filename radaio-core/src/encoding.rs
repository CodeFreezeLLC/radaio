//! Encodings used on the wire: base64url without padding for bytes, base32 lowercase without padding for fingerprints.
//! Strict in both directions: decoding rejects padding, whitespace, wrong alphabets and wrong lengths.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use data_encoding::{Encoding, Specification};
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use std::sync::OnceLock;

/// base64url, no padding.
pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// base64url, no padding. Rejects padding characters, whitespace and the standard alphabet.
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    if s.bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    {
        return None;
    }
    URL_SAFE_NO_PAD.decode(s).ok()
}

#[allow(clippy::expect_used, reason = "a static, valid base32 specification")]
fn base32_lower() -> &'static Encoding {
    static ENC: OnceLock<Encoding> = OnceLock::new();
    ENC.get_or_init(|| {
        let mut spec = Specification::new();
        spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
        spec.encoding().expect("static base32 spec")
    })
}

/// base32, lowercase, no padding (fingerprint display form).
pub fn b32_encode(bytes: &[u8]) -> String {
    base32_lower().encode(bytes)
}

/// Strict inverse of [`b32_encode`]: lowercase alphabet only, no padding.
pub fn b32_decode(s: &str) -> Option<Vec<u8>> {
    if s.bytes()
        .any(|b| !(b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)))
    {
        return None;
    }
    base32_lower().decode(s.as_bytes()).ok()
}

/// A fixed-length byte string carried in JSON as base64url. Deserialization rejects any other length.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bytes<const N: usize>(pub [u8; N]);

impl<const N: usize> Bytes<N> {
    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> From<[u8; N]> for Bytes<N> {
    fn from(b: [u8; N]) -> Self {
        Bytes(b)
    }
}

impl<const N: usize> fmt::Debug for Bytes<N> {
    /// Redacted on purpose: byte fields in this crate are keys, nonces, signatures or hashes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bytes<{N}>(..)")
    }
}

impl<const N: usize> Serialize for Bytes<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64_encode(&self.0))
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // `String`, not `&str`: must also work from an owned `serde_json::Value`, not only from borrowed text.
        let s = String::deserialize(d)?;
        let v = b64_decode(&s).ok_or_else(|| de::Error::custom("invalid base64url"))?;
        let arr: [u8; N] = v
            .try_into()
            .map_err(|_| de::Error::custom(format!("expected {N} bytes")))?;
        Ok(Bytes(arr))
    }
}

/// 16 bytes: ids and nonces.
pub type Bytes16 = Bytes<16>;
/// 32 bytes: keys and hashes.
pub type Bytes32 = Bytes<32>;
/// 64 bytes: signatures.
pub type Bytes64 = Bytes<64>;

/// JSON bytes of one of our own plain structs: serialisation of these cannot fail (no maps with non-string keys, no
/// floats that are not finite), so the `Result` carries no information and the one `expect` lives here.
#[allow(
    clippy::expect_used,
    reason = "serializing our own plain data cannot fail"
)]
pub fn json_bytes<T: serde::Serialize + ?Sized>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).expect("serialize")
}

/// Pretty JSON bytes, same contract as [`json_bytes`].
#[allow(
    clippy::expect_used,
    reason = "serializing our own plain data cannot fail"
)]
pub fn json_bytes_pretty<T: serde::Serialize + ?Sized>(v: &T) -> Vec<u8> {
    serde_json::to_vec_pretty(v).expect("serialize")
}

/// JSON text, same contract as [`json_bytes`].
#[allow(
    clippy::expect_used,
    reason = "serializing our own plain data cannot fail"
)]
pub fn json_string<T: serde::Serialize + ?Sized>(v: &T) -> String {
    serde_json::to_string(v).expect("serialize")
}

/// A `serde_json::Value`, same contract as [`json_bytes`].
#[allow(
    clippy::expect_used,
    reason = "serializing our own plain data cannot fail"
)]
pub fn json_value<T: serde::Serialize>(v: T) -> serde_json::Value {
    serde_json::to_value(v).expect("serialize")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip_and_strictness() {
        assert_eq!(b64_encode(b"\xff\xfe"), "__4");
        assert_eq!(b64_decode("__4").unwrap(), b"\xff\xfe");
        assert!(b64_decode("__4=").is_none(), "padding rejected");
        assert!(b64_decode("//4").is_none(), "standard alphabet rejected");
        assert!(b64_decode("_ _4").is_none(), "whitespace rejected");
    }

    #[test]
    fn b32_roundtrip_and_strictness() {
        let s = b32_encode(&[0u8; 32]);
        assert_eq!(s.len(), 52);
        assert_eq!(b32_decode(&s).unwrap(), vec![0u8; 32]);
        assert!(b32_decode(&s.to_uppercase()).is_none());
        assert!(b32_decode("a1").is_none(), "1 is not in the alphabet");
    }

    #[test]
    fn bytes_rejects_wrong_length() {
        let ok: Result<Bytes<2>, _> = serde_json::from_str("\"__4\"");
        assert!(ok.is_ok());
        let bad: Result<Bytes<3>, _> = serde_json::from_str("\"__4\"");
        assert!(bad.is_err());
        let bad: Result<Bytes<2>, _> = serde_json::from_str("\"__4=\"");
        assert!(bad.is_err());
    }
}
