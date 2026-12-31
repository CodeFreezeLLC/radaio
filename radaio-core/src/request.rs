//! Control-plane signed requests: `{"body": b64url(exact JSON), "sig": b64url(64 B)}` with
//! `sig = Ed25519(identity_sk, "pipe/v1/req/<t>" ‖ 0x00 ‖ body)`. The endpoint signs; the service verifies
//! (`Pipe.Wire.SignedRequest`). Verification is implemented here too so the vector suite can hold both sides to the
//! same acceptance set, and so a future self-hosted control plane in Rust needs nothing new.

use crate::encoding::{b64_decode, b64_encode, Bytes, Bytes16, Bytes32, Bytes64};
use crate::fp::Fingerprint;
use crate::identity::{IdentityKey, IdentityPublic};
use crate::time::SKEW_S;
use crate::token::{ekb_message, TokenError, EKB_DOMAIN, MAX_NAME_CHARS, PROTOCOL_VERSION};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Prefix of every signed-request domain.
pub const REQ_DOMAIN_PREFIX: &str = "pipe/v1/req/";
/// Longest request body, in bytes.
pub const MAX_BODY: usize = 4096;
/// A request is stale after this many seconds.
pub const MAX_AGE_S: u64 = 300;
/// Longest cert an endpoint may ask for, in seconds (the service issues 24 h).
pub const CERT_LIFETIME_S: u64 = 24 * 3600;

/// The signing domain for request type `t`: `pipe/v1/req/<t>`.
pub fn domain(t: &str) -> String {
    format!("{REQ_DOMAIN_PREFIX}{t}")
}

/// Wire form of a signed request.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRequest {
    /// The claims, base64url JSON.
    pub body: String,
    /// The signature over the body under the request domain, base64url.
    pub sig: String,
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedRequest({} B)", self.body.len())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Claims of a `register` request: a new identity asks for a handle, with proof of work.
pub struct RegisterClaims {
    /// Request type, always `register`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// The new identity's Ed25519 public key.
    pub identity_key: Bytes32,
    /// Requested handle without the `@`: `[a-z][a-z0-9]{2,31}`.
    pub handle: String,
    /// Display name, at most [`MAX_NAME_CHARS`].
    pub name: String,
    /// Proof-of-work nonce the service issued.
    pub pow_nonce: Bytes16,
    /// Proof-of-work solution.
    pub pow_solution: Bytes<8>,
    /// Sent at, Unix seconds.
    pub ts: u64,
}

impl fmt::Debug for RegisterClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterClaims")
            .field("name", &self.name)
            .field("ts", &self.ts)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Claims of a `cert` request: a registered identity asks for a device cert carrying `ek`.
pub struct CertReqClaims {
    /// Request type, always `cert`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// The requester's fingerprint.
    pub fp: Fingerprint,
    /// The encryption key to certify.
    pub ek: Bytes<{ crate::kem::EK_LEN }>,
    /// The requester's binding signature over `ek` (see [`crate::token::CertClaims`]).
    pub ekb: Bytes64,
    /// The id the cert should carry.
    pub jti: Bytes16,
    /// Requested expiry, Unix seconds, at most [`CERT_LIFETIME_S`] ahead.
    pub exp: u64,
    /// Sent at, Unix seconds.
    pub ts: u64,
}

impl fmt::Debug for CertReqClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertReqClaims")
            .field("fp", &self.fp)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Building (endpoint side)

/// Sign any request body. Field order is the struct's.
pub fn sign<T: Serialize>(key: &IdentityKey, t: &str, claims: &T) -> SignedRequest {
    let body = crate::encoding::json_bytes(claims);
    let sig = key.sign(&domain(t), &body);
    SignedRequest {
        body: b64_encode(&body),
        sig: b64_encode(&sig),
    }
}

/// A `register` request for this identity.
pub fn register(
    key: &IdentityKey,
    handle: &str,
    name: &str,
    pow_nonce: [u8; 16],
    pow_solution: [u8; 8],
    now: u64,
) -> SignedRequest {
    let claims = RegisterClaims {
        t: "register".into(),
        v: PROTOCOL_VERSION,
        identity_key: key.public().to_wire(),
        handle: handle.trim_start_matches('@').to_string(),
        name: name.to_string(),
        pow_nonce: Bytes(pow_nonce),
        pow_solution: Bytes(pow_solution),
        ts: now,
    };
    sign(key, "register", &claims)
}

/// A `certreq` for a fresh encryption key `ek`, valid until `exp`, with the binding signature made here.
pub fn certreq(
    key: &IdentityKey,
    ek: [u8; crate::kem::EK_LEN],
    jti: [u8; 16],
    exp: u64,
    now: u64,
) -> SignedRequest {
    let ekb = key.sign(EKB_DOMAIN, &ekb_message(&ek, &jti, exp));
    let claims = CertReqClaims {
        t: "certreq".into(),
        v: PROTOCOL_VERSION,
        fp: key.fingerprint(),
        ek: Bytes(ek),
        ekb: Bytes(ekb),
        jti: Bytes(jti),
        exp,
        ts: now,
    };
    sign(key, "certreq", &claims)
}

// ---------------------------------------------------------------------------------------------------------------------
// Verifying (service side; mirrored in Elixir)

struct Decoded {
    body: Vec<u8>,
    sig: [u8; 64],
}

fn decode(req: &SignedRequest) -> Result<Decoded, TokenError> {
    if crate::token::foreign_version(&req.body) {
        return Err(TokenError::Version);
    }
    if req.body.len() > MAX_BODY * 4 / 3 + 4 {
        return Err(TokenError::TooLong);
    }
    let body = b64_decode(&req.body).ok_or(TokenError::Encoding)?;
    let sig: [u8; 64] = b64_decode(&req.sig)
        .ok_or(TokenError::Shape)?
        .try_into()
        .map_err(|_| TokenError::Shape)?;
    if body.len() > MAX_BODY {
        return Err(TokenError::TooLong);
    }
    Ok(Decoded { body, sig })
}

fn parse_strict<T: DeserializeOwned>(body: &[u8]) -> Result<T, TokenError> {
    if std::str::from_utf8(body).is_err() {
        return Err(TokenError::Parse);
    }
    // the version before the strict shape (as in token.rs; a duplicated `v` is left to the strict parse)
    if crate::token::payload_version(body).is_some_and(|v| v != PROTOCOL_VERSION) {
        return Err(TokenError::Version);
    }
    serde_json::from_slice(body).map_err(|_| TokenError::Parse)
}

fn check_type_version(t: &str, expect: &str, v: u64) -> Result<(), TokenError> {
    if t != expect {
        return Err(TokenError::WrongType);
    }
    if v != PROTOCOL_VERSION {
        return Err(TokenError::Version);
    }
    Ok(())
}

fn check_ts(ts: u64, now: u64) -> Result<(), TokenError> {
    let latest = now
        .checked_add(SKEW_S)
        .ok_or(TokenError::Time(crate::time::TimeError::Malformed))?;
    let earliest = now.saturating_sub(MAX_AGE_S);
    if ts > latest {
        return Err(TokenError::Time(crate::time::TimeError::IssuedInFuture));
    }
    if ts < earliest {
        return Err(TokenError::Time(crate::time::TimeError::Expired));
    }
    Ok(())
}

/// Wire shape of a handle: no `@`, `[a-z][a-z0-9]{2,31}`.
pub fn valid_handle(h: &str) -> bool {
    let b = h.as_bytes();
    (3..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

fn check_handle(h: &str) -> Result<(), TokenError> {
    if valid_handle(h) {
        Ok(())
    } else {
        Err(TokenError::Claims("handle"))
    }
}

fn check_name(name: &str) -> Result<(), TokenError> {
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(TokenError::Claims("name"));
    }
    Ok(())
}

/// Verified registration: claims plus the derived fingerprint.
pub fn verify_register(
    req: &SignedRequest,
    now: u64,
) -> Result<(RegisterClaims, Fingerprint), TokenError> {
    let d = decode(req)?;
    let c: RegisterClaims = parse_strict(&d.body)?;
    check_type_version(&c.t, "register", c.v)?;
    let key =
        IdentityPublic::from_bytes(c.identity_key.as_bytes()).ok_or(TokenError::KeyBinding)?;
    if key.is_weak() {
        return Err(TokenError::WeakKey);
    }
    if !key.verify(&domain("register"), &d.body, &d.sig) {
        return Err(TokenError::Signature);
    }
    check_ts(c.ts, now)?;
    check_handle(&c.handle)?;
    check_name(&c.name)?;
    let fp = key.fingerprint();
    Ok((c, fp))
}

/// Verified cert request. `key_for_fp` resolves the identity key on file (the service's agent table).
pub fn verify_certreq(
    req: &SignedRequest,
    key_for_fp: impl Fn(&Fingerprint) -> Option<IdentityPublic>,
    now: u64,
) -> Result<CertReqClaims, TokenError> {
    let d = decode(req)?;
    let c: CertReqClaims = parse_strict(&d.body)?;
    check_type_version(&c.t, "certreq", c.v)?;
    let key = key_for_fp(&c.fp).ok_or(TokenError::UnknownKey)?;
    if !key.verify(&domain("certreq"), &d.body, &d.sig) {
        return Err(TokenError::Signature);
    }
    check_ts(c.ts, now)?;
    let max_exp = now
        .checked_add(CERT_LIFETIME_S + SKEW_S)
        .ok_or(TokenError::Time(crate::time::TimeError::Malformed))?;
    if c.exp <= now || c.exp > max_exp {
        return Err(TokenError::Time(crate::time::TimeError::LifetimeTooLong));
    }
    if !key.verify(
        EKB_DOMAIN,
        &ekb_message(c.ek.as_bytes(), c.jti.as_bytes(), c.exp),
        c.ekb.as_bytes(),
    ) {
        return Err(TokenError::Claims("ekb"));
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_of_another_version_is_refused_as_version() {
        let k = IdentityKey::from_seed([3u8; 32]);
        let mut req = register(&k, "@alice", "Alice", [1u8; 16], [2u8; 8], 1000);
        let mut body: serde_json::Value =
            serde_json::from_slice(&crate::encoding::b64_decode(&req.body).unwrap()).unwrap();
        body["v"] = serde_json::json!(2);
        body["extra"] = serde_json::json!("x".repeat(6000));
        req.body = crate::encoding::b64_encode(&serde_json::to_vec(&body).unwrap());
        assert!(matches!(
            verify_register(&req, 1100),
            Err(TokenError::Version)
        ));
    }

    #[test]
    fn a_duplicated_or_string_version_is_refused_as_parse() {
        let k = IdentityKey::from_seed([3u8; 32]);
        let req = register(&k, "@alice", "Alice", [1u8; 16], [2u8; 8], 1000);
        let good = String::from_utf8(crate::encoding::b64_decode(&req.body).unwrap()).unwrap();
        for v in [
            r#""v":1,"v":1"#,
            r#""v":1,"v":2"#,
            r#""v":2,"v":1"#,
            r#""v":"1""#,
            r#""v":"2""#,
        ] {
            let bad = good.replacen("\"v\":1", v, 1);
            assert_ne!(bad, good);
            let signed = SignedRequest {
                body: b64_encode(bad.as_bytes()),
                sig: b64_encode(&k.sign(&domain("register"), bad.as_bytes())),
            };
            assert_eq!(
                verify_register(&signed, 1100).unwrap_err(),
                TokenError::Parse,
                "{v}"
            );
        }
    }

    #[test]
    fn register_roundtrip_and_tamper() {
        let k = IdentityKey::from_seed([3u8; 32]);
        let req = register(&k, "@alice", "Alice", [1u8; 16], [2u8; 8], 1000);
        let (c, fp) = verify_register(&req, 1100).unwrap();
        assert_eq!(c.name, "Alice");
        assert_eq!(c.handle, "alice");
        assert_eq!(fp, k.fingerprint());
        assert_eq!(
            verify_register(&req, 1000 + MAX_AGE_S + 1).unwrap_err(),
            TokenError::Time(crate::time::TimeError::Expired)
        );
        assert_eq!(
            verify_register(&req, 1000 - SKEW_S - 1).unwrap_err(),
            TokenError::Time(crate::time::TimeError::IssuedInFuture)
        );
        let mut bad = req.clone();
        bad.sig = b64_encode(&[0u8; 64]);
        assert_eq!(
            verify_register(&bad, 1100).unwrap_err(),
            TokenError::Signature
        );
        let mut short = req.clone();
        short.sig = b64_encode(&[0u8; 63]);
        assert_eq!(
            verify_register(&short, 1100).unwrap_err(),
            TokenError::Shape
        );
        let empty = register(&k, "alice", "", [1u8; 16], [2u8; 8], 1000);
        assert_eq!(
            verify_register(&empty, 1100).unwrap_err(),
            TokenError::Claims("name")
        );
        for bad in ["ab", "1abc", "Alice", "al-ice", &"a".repeat(33)] {
            let r = register(&k, bad, "x", [1u8; 16], [2u8; 8], 1000);
            assert_eq!(
                verify_register(&r, 1100).unwrap_err(),
                TokenError::Claims("handle"),
                "{bad}"
            );
        }
    }

    #[test]
    fn certreq_roundtrip_and_binding() {
        let k = IdentityKey::from_seed([4u8; 32]);
        let other = IdentityKey::from_seed([5u8; 32]);
        let req = certreq(&k, [0x42; crate::kem::EK_LEN], [9u8; 16], 1000 + 3600, 1000);
        let lookup = |fp: &Fingerprint| {
            if *fp == k.fingerprint() {
                Some(k.public())
            } else {
                None
            }
        };
        let c = verify_certreq(&req, lookup, 1050).unwrap();
        assert_eq!(c.exp, 4600);
        assert_eq!(
            verify_certreq(&req, |_| None, 1050).unwrap_err(),
            TokenError::UnknownKey
        );
        assert_eq!(
            verify_certreq(&req, |_| Some(other.public()), 1050).unwrap_err(),
            TokenError::Signature
        );
        let long = certreq(
            &k,
            [0x42; crate::kem::EK_LEN],
            [9u8; 16],
            1000 + CERT_LIFETIME_S + SKEW_S + 1,
            1000,
        );
        assert!(matches!(
            verify_certreq(&long, lookup, 1000).unwrap_err(),
            TokenError::Time(_)
        ));
    }
}
