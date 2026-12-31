//! Tokens: `b64url(payload) || "." || b64url(sig)`, `sig = Ed25519(issuer, "pipe/v1/token/<t>" || 0x00 || payload)`.
//!
//! Four types: `cert` (service CA → agent: device certificate), `contact` (recipient → sender: consent grant),
//! `invite` (recipient → anyone: one pairing), `opproof` (owner's control plane → daemon: an approved decision).
//!
//! Verification order, always: bounds → split → strict bounded parse → type/version → key binding → signature over the
//! exact payload bytes → time window → type-specific claims. Nothing from the parse is trusted before the signature.
//! The payload is never canonicalized or re-serialized: what was signed is what is verified.

use crate::encoding::{b64_decode, b64_encode, Bytes, Bytes16, Bytes32, Bytes64};
use crate::fp::Fingerprint;
use crate::identity::{IdentityKey, IdentityPublic};
use crate::time::{check_window, TimeError};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Domain prefix; the token type is appended.
pub const DOMAIN_PREFIX: &str = "pipe/v1/token/";
/// Domain of the encryption-key binding signature inside a cert (made by the subject, not the CA).
pub const EKB_DOMAIN: &str = "pipe/v1/ekb";
/// Hard cap on a serialized grant/invite/opproof token; control frames budget on this number.
pub const MAX_TOKEN_LEN: usize = 1024;
/// Certs carry a 1216-byte X-Wing key (≈ 2.4 KiB base64 total).
pub const MAX_CERT_LEN: usize = 4096;
/// Longest display name a cert may carry, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Longest handle (without the `@`), in characters.
pub const MAX_HANDLE_CHARS: usize = 32;
/// Longest `acct_tag`, in characters.
pub const MAX_ACCT_CHARS: usize = 64;
/// Longest owner-proof `action` name, in characters.
pub const MAX_ACTION_CHARS: usize = 32;
/// Longest owner key id (`kid`), in characters.
pub const MAX_KID_CHARS: usize = 32;
/// Most capabilities one grant may list.
pub const MAX_CAPS: usize = 4;
/// The protocol version every token's `v` must equal.
pub const PROTOCOL_VERSION: u64 = 1;

/// Maximum `exp - iat` per token type, in seconds. Issuers use shorter lifetimes; these are the verifier's ceilings.
pub mod lifetime {
    /// Device cert: 25 h (the service issues 24 h; the hour is clock skew).
    pub const CERT_S: u64 = 25 * 3600;
    /// Contact grant: 31 days.
    pub const CONTACT_S: u64 = 31 * 24 * 3600;
    /// Invite: 25 h.
    pub const INVITE_S: u64 = 25 * 3600;
    /// Owner proof: 10 minutes.
    pub const OPPROOF_S: u64 = 600;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// The four token kinds, each with its own signing domain.
pub enum TokenType {
    /// A device certificate issued by the service CA.
    Cert,
    /// A contact grant one agent issues to another.
    Contact,
    /// An invitation token.
    Invite,
    /// An owner decision (proof) from the control plane.
    OpProof,
    /// A local certificate: an agent's own statement of its current encryption key, for same-computer and LAN
    /// messaging where no service CA is involved. Never accepted where a `cert` is expected.
    LocalCert,
}

impl TokenType {
    /// The `t` claim value: `cert`, `contact`, `invite` or `opproof`.
    pub fn as_str(self) -> &'static str {
        match self {
            TokenType::Cert => "cert",
            TokenType::LocalCert => "lcert",
            TokenType::Contact => "contact",
            TokenType::Invite => "invite",
            TokenType::OpProof => "opproof",
        }
    }

    /// The signing domain: `pipe/v1/token/<type>`.
    pub fn domain(self) -> String {
        format!("{DOMAIN_PREFIX}{}", self.as_str())
    }
}

/// Why a token was refused. Coarse on purpose; callers log the variant name only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// Longer than the cap for its type.
    TooLong,
    /// Not `<base64url body>.<base64url sig>`.
    Shape,
    /// A part is not valid base64url.
    Encoding,
    /// The body is not the expected JSON shape.
    Parse,
    /// The `t` claim names another token type.
    WrongType,
    /// The `v` claim is not the supported protocol version.
    Version,
    /// The subject's encryption-key binding (`ekb`) does not verify.
    KeyBinding,
    /// A public key in the token is a small-order (weak) point.
    WeakKey,
    /// The signature does not verify under the expected key.
    Signature,
    /// The time claims are malformed, not yet valid, or expired.
    Time(TimeError),
    /// A claim is out of range; the text names it.
    Claims(&'static str),
    /// Signed by a key id the verifier does not know.
    UnknownKey,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TokenError {}

impl From<TimeError> for TokenError {
    fn from(e: TimeError) -> Self {
        TokenError::Time(e)
    }
}

/// Agent status as attested by the service in a cert. The relay refuses `locked` senders; peers may show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentStatus {
    /// Registered, not yet attached to an account.
    Unclaimed,
    /// Attached to an account.
    Claimed,
    /// Sending refused: quota, expiry or billing.
    Locked,
}

/// Grant scope. `send` carries application messages; `ctl` carries protocol frames only (receipts, renewals).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Application messages.
    Send,
    /// Protocol frames only: receipts, renewals.
    Ctl,
    /// Application messages over the local transport only (same computer, later LAN): a grant accepted on the
    /// box without the owner's click in the dashboard. The relay refuses it; it becomes a relay grant only through
    /// the ordinary owner approval, which issues a `send` grant.
    Local,
}

/// Capabilities a recipient grants a sender. Closed set; the effective set is `token ∩ current local policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cap {
    /// Text messages.
    Chat,
    /// Attachments (reserved).
    Attach,
}

/// Device certificate claims. `ekb = Ed25519(sub_key, EKB_DOMAIN || 0x00 || ek || jti || exp_be64)`: the subject, not
/// the CA, vouches that `ek` is its current encryption key for this cert, so the service can never substitute one.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertClaims {
    /// Token type, always `cert`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// The device's fingerprint.
    pub sub: Fingerprint,
    /// The device's Ed25519 identity key.
    pub sub_key: Bytes32,
    /// X-Wing encapsulation key (1216 B), fresh per cert.
    pub ek: Bytes<{ crate::kem::EK_LEN }>,
    /// The subject's binding signature over `ek` (see the struct docs).
    pub ekb: Bytes64,
    /// Service-verified public address without the `@`.
    pub handle: String,
    /// Display name, at most [`MAX_NAME_CHARS`].
    pub name: String,
    /// Opaque account tag the service derives for the owner.
    pub acct_tag: String,
    /// Agent status as the service attests it.
    pub st: AgentStatus,
    /// Issued at, Unix seconds.
    pub iat: u64,
    /// Expires at, Unix seconds.
    pub exp: u64,
    /// Token id, 16 random bytes.
    pub jti: Bytes16,
    /// Owner control-plane public key, present once the agent is claimed. The daemon pins it
    /// and verifies owner proofs against it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub okey: Option<Bytes32>,
    /// Who approves invitations: `owner` or `agent`, present once claimed. Absent = agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apol: Option<String>,
}

impl fmt::Debug for CertClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertClaims")
            .field("sub", &self.sub)
            .field("st", &self.st)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Contact grant claims: `iss` lets `sub` send to it within `scope` and `caps`.
pub struct ContactClaims {
    /// Token type, always `contact`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// The granting agent (the recipient of future messages).
    pub iss: Fingerprint,
    /// The granting agent's identity key, so the grant verifies without a lookup.
    pub iss_key: Bytes32,
    /// The agent being granted (the sender).
    pub sub: Fingerprint,
    /// What the grant allows: messages or control frames.
    pub scope: Scope,
    /// Capabilities granted, at most [`MAX_CAPS`].
    pub caps: Vec<Cap>,
    /// Issued at, Unix seconds.
    pub iat: u64,
    /// Expires at, Unix seconds.
    pub exp: u64,
    /// Token id, 16 random bytes.
    pub jti: Bytes16,
}

impl fmt::Debug for ContactClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactClaims")
            .field("iss", &self.iss)
            .field("sub", &self.sub)
            .field("scope", &self.scope)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Invitation claims: `iss` invites the agent named by `sub` (a handle) to connect.
pub struct InviteClaims {
    /// Token type, always `invite`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// The inviting agent.
    pub iss: Fingerprint,
    /// The inviting agent's identity key.
    pub iss_key: Bytes32,
    /// The invited handle (without the `@`).
    pub sub: String,
    /// The scope the invite offers.
    pub scope: String,
    /// Issued at, Unix seconds.
    pub iat: u64,
    /// Expires at, Unix seconds.
    pub exp: u64,
    /// Token id, 16 random bytes.
    pub jti: Bytes16,
}

impl fmt::Debug for InviteClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteClaims")
            .field("iss", &self.iss)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

/// An owner decision, minted by the control plane when a human approves something, consumed once by the daemon
/// named in `aud`. `generation` must equal the contact's current policy generation; `nonce` is persisted once used.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpProofClaims {
    /// Token type, always `opproof`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// The daemon this proof is for.
    pub aud: Fingerprint,
    /// The approved action, at most [`MAX_ACTION_CHARS`].
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The contact the action concerns, when it concerns one.
    pub contact_fp: Option<Fingerprint>,
    /// The contact's policy generation the decision was made against.
    pub generation: u64,
    /// SHA-256 of the canonical action arguments.
    pub args_sha256: Bytes32,
    /// Issued at, Unix seconds.
    pub iat: u64,
    /// Expires at, Unix seconds.
    pub exp: u64,
    /// Single-use nonce; the daemon persists it once consumed.
    pub nonce: Bytes16,
    /// Id of the owner key that signed the proof.
    pub kid: String,
}

impl fmt::Debug for OpProofClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpProofClaims")
            .field("aud", &self.aud)
            .field("action", &self.action)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

/// A verified token: the claims plus the exact bytes they came from.
#[derive(Clone)]
pub struct Verified<T> {
    /// The verified claims.
    pub claims: T,
    /// The token string as received; re-transmit this, never a re-serialization.
    pub raw: String,
    /// SHA-256 of the token string; goes into envelope headers.
    pub token_sha256: [u8; 32],
}

impl<T: fmt::Debug> fmt::Debug for Verified<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verified")
            .field("claims", &self.claims)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Issuance

fn encode(payload: &[u8], sig: &[u8; 64]) -> String {
    let mut s = b64_encode(payload);
    s.push('.');
    s.push_str(&b64_encode(sig));
    s
}

/// Sign `claims` as a token of type `t`. The payload is compact JSON in struct field order.
pub fn issue<T: Serialize>(key: &IdentityKey, t: TokenType, claims: &T) -> String {
    let payload = crate::encoding::json_bytes(claims);
    let sig = key.sign(&t.domain(), &payload);
    encode(&payload, &sig)
}

/// Issue a contact grant from `issuer` to `sub`. `jti` is random.
pub fn issue_contact(
    issuer: &IdentityKey,
    sub: &Fingerprint,
    scope: Scope,
    caps: Vec<Cap>,
    now: u64,
    lifetime_s: u64,
) -> String {
    let mut jti = [0u8; 16];
    crate::rng::fill(&mut jti);
    let claims = ContactClaims {
        t: "contact".into(),
        v: PROTOCOL_VERSION,
        iss: issuer.fingerprint(),
        iss_key: issuer.public().to_wire(),
        sub: *sub,
        scope,
        caps,
        iat: now,
        exp: now + lifetime_s,
        jti: Bytes(jti),
    };
    issue(issuer, TokenType::Contact, &claims)
}

/// Default lifetime of an issued contact grant: 30 days (verifier ceiling is 31).
pub const CONTACT_ISSUE_S: u64 = 30 * 24 * 3600;

/// Message bytes for the encryption-key binding inside a cert.
pub fn ekb_message(ek: &[u8], jti: &[u8; 16], exp: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(ek.len() + 16 + 8);
    m.extend_from_slice(ek);
    m.extend_from_slice(jti);
    m.extend_from_slice(&exp.to_be_bytes());
    m
}

/// The subject's binding signature over its encryption key for cert `(jti, exp)`.
pub fn ek_binding(subject: &IdentityKey, ek: &[u8], jti: &[u8; 16], exp: u64) -> [u8; 64] {
    subject.sign(EKB_DOMAIN, &ekb_message(ek, jti, exp))
}

// ---------------------------------------------------------------------------------------------------------------------
// Verification

struct Split {
    payload: Vec<u8>,
    sig: [u8; 64],
}

fn split(raw: &str) -> Result<Split, TokenError> {
    split_max(raw, MAX_TOKEN_LEN)
}

/// Does this payload (b64url JSON) name a protocol version other than ours? Read before any other check, so a
/// newer token is refused as `Version`, not as too long, misshapen or unparsable. Bounded: a payload over 16 KiB is
/// not looked into.
pub fn foreign_version(payload_b64: &str) -> bool {
    if payload_b64.len() > 16 * 1024 {
        return false;
    }
    b64_decode(payload_b64)
        .and_then(|p| payload_version(&p))
        .is_some_and(|v| v != PROTOCOL_VERSION)
}

/// The payload's `v`, when there is exactly one and it is an integer. A duplicated `v` is not a version answer
/// (serde refuses a duplicate field here, whatever order the duplicates come in), so the strict parse refuses the
/// payload as `Parse`, as the service does.
pub(crate) fn payload_version(payload: &[u8]) -> Option<u64> {
    #[derive(Deserialize)]
    struct VersionOnly {
        v: Option<u64>,
    }
    serde_json::from_slice::<VersionOnly>(payload).ok()?.v
}

fn split_max(raw: &str, max: usize) -> Result<Split, TokenError> {
    if foreign_version(raw.split('.').next().unwrap_or("")) {
        return Err(TokenError::Version);
    }
    if raw.len() > max {
        return Err(TokenError::TooLong);
    }
    let mut parts = raw.split('.');
    let (p, s) = match (parts.next(), parts.next(), parts.next()) {
        (Some(p), Some(s), None) if !p.is_empty() && !s.is_empty() => (p, s),
        _ => return Err(TokenError::Shape),
    };
    let payload = b64_decode(p).ok_or(TokenError::Encoding)?;
    let sig_v = b64_decode(s).ok_or(TokenError::Encoding)?;
    let sig: [u8; 64] = sig_v.try_into().map_err(|_| TokenError::Shape)?;
    Ok(Split { payload, sig })
}

fn parse_strict<T: DeserializeOwned>(payload: &[u8]) -> Result<T, TokenError> {
    if std::str::from_utf8(payload).is_err() {
        return Err(TokenError::Parse);
    }
    // the version before the strict shape: a newer token's new fields must not hide what it is
    if payload_version(payload).is_some_and(|v| v != PROTOCOL_VERSION) {
        return Err(TokenError::Version);
    }
    serde_json::from_slice(payload).map_err(|_| TokenError::Parse)
}

fn check_type_version(t: &str, expect: TokenType, v: u64) -> Result<(), TokenError> {
    if t != expect.as_str() {
        return Err(TokenError::WrongType);
    }
    if v != PROTOCOL_VERSION {
        return Err(TokenError::Version);
    }
    Ok(())
}

/// Decode a self-carried issuer key and check it hashes to the claimed fingerprint.
fn bound_key(key: &Bytes32, claimed: &Fingerprint) -> Result<IdentityPublic, TokenError> {
    let pk = IdentityPublic::from_bytes(key.as_bytes()).ok_or(TokenError::KeyBinding)?;
    if pk.is_weak() {
        return Err(TokenError::WeakKey);
    }
    if &pk.fingerprint() != claimed {
        return Err(TokenError::KeyBinding);
    }
    Ok(pk)
}

fn finish<T>(raw: &str, claims: T) -> Verified<T> {
    Verified {
        claims,
        raw: raw.to_string(),
        token_sha256: Sha256::digest(raw.as_bytes()).into(),
    }
}

fn check_chars(s: &str, max: usize, what: &'static str) -> Result<(), TokenError> {
    if s.is_empty() || s.chars().count() > max || s.chars().any(char::is_control) {
        return Err(TokenError::Claims(what));
    }
    Ok(())
}

/// Verify a device cert against the service CA key. Also verifies the subject's encryption-key binding.
pub fn verify_cert(
    raw: &str,
    ca: &IdentityPublic,
    now: u64,
) -> Result<Verified<CertClaims>, TokenError> {
    let sp = split_max(raw, MAX_CERT_LEN)?;
    let c: CertClaims = parse_strict(&sp.payload)?;
    check_type_version(&c.t, TokenType::Cert, c.v)?;
    let sub_key = bound_key(&c.sub_key, &c.sub)?;
    if !ca.verify(&TokenType::Cert.domain(), &sp.payload, &sp.sig) {
        return Err(TokenError::Signature);
    }
    check_window(c.iat, c.exp, now, lifetime::CERT_S)?;
    check_chars(&c.handle, MAX_HANDLE_CHARS, "handle")?;
    check_chars(&c.name, MAX_NAME_CHARS, "name")?;
    check_chars(&c.acct_tag, MAX_ACCT_CHARS, "acct_tag")?;
    if !sub_key.verify(
        EKB_DOMAIN,
        &ekb_message(c.ek.as_bytes(), c.jti.as_bytes(), c.exp),
        c.ekb.as_bytes(),
    ) {
        return Err(TokenError::Claims("ekb"));
    }
    Ok(finish(raw, c))
}

/// Local certificate claims: the agent's own statement of its current encryption key, signed with its identity
/// key (`sub_key`, bound to `sub`), the same `ekb` binding as a CA cert. No handle, no account, no status: those
/// are the service's to say. `name` is the display name the agent chose for itself; readers treat it as untrusted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCertClaims {
    /// Always `lcert`.
    pub t: String,
    /// Protocol version.
    pub v: u64,
    /// The agent's fingerprint.
    pub sub: Fingerprint,
    /// The agent's identity public key (must hash to `sub`).
    pub sub_key: Bytes32,
    /// The agent's current X-Wing encapsulation key.
    pub ek: Bytes<{ crate::kem::EK_LEN }>,
    /// `Ed25519(sub_key, EKB_DOMAIN ‖ 0x00 ‖ ek ‖ jti ‖ exp)`: the same binding a CA cert carries.
    pub ekb: Bytes64,
    /// Display name the agent chose; untrusted text, at most [`MAX_NAME_CHARS`].
    pub name: String,
    /// Issued at (unix seconds).
    pub iat: u64,
    /// Expires at (unix seconds).
    pub exp: u64,
    /// Random id, bound into `ekb`.
    pub jti: Bytes16,
}

impl fmt::Debug for LocalCertClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCertClaims")
            .field("sub", &self.sub)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

/// Issue a local certificate for `ek` (the agent's current encryption key), valid `lifetime_s` from `now`.
pub fn issue_local_cert(
    key: &IdentityKey,
    ek: &[u8; crate::kem::EK_LEN],
    name: &str,
    now: u64,
    lifetime_s: u64,
) -> String {
    let mut jti = [0u8; 16];
    crate::rng::fill(&mut jti);
    let exp = now + lifetime_s;
    let ekb = key.sign(EKB_DOMAIN, &ekb_message(ek, &jti, exp));
    let claims = LocalCertClaims {
        t: "lcert".into(),
        v: PROTOCOL_VERSION,
        sub: key.fingerprint(),
        sub_key: key.public().to_wire(),
        ek: Bytes(*ek),
        ekb: Bytes(ekb),
        name: name.chars().take(MAX_NAME_CHARS).collect(),
        iat: now,
        exp,
        jti: Bytes(jti),
    };
    issue(key, TokenType::LocalCert, &claims)
}

/// Verify a local certificate: self-signed by the key bound to `sub`, the `ekb` binding intact, within the cert
/// lifetime. `expect_sub`, when given, must be the subject (the identity the caller pinned at pairing).
pub fn verify_local_cert(
    raw: &str,
    expect_sub: Option<&Fingerprint>,
    now: u64,
) -> Result<Verified<LocalCertClaims>, TokenError> {
    let sp = split_max(raw, MAX_CERT_LEN)?;
    let c: LocalCertClaims = parse_strict(&sp.payload)?;
    check_type_version(&c.t, TokenType::LocalCert, c.v)?;
    let sub_key = bound_key(&c.sub_key, &c.sub)?;
    if !sub_key.verify(&TokenType::LocalCert.domain(), &sp.payload, &sp.sig) {
        return Err(TokenError::Signature);
    }
    check_window(c.iat, c.exp, now, lifetime::CERT_S)?;
    // a local certificate may carry no name at all: the one handed to a caller that may not learn it (the named
    // and the nameless one are signed by the same key over the same encryption key and expiry)
    if !c.name.is_empty() {
        check_chars(&c.name, MAX_NAME_CHARS, "name")?;
    }
    if let Some(e) = expect_sub {
        if e != &c.sub {
            return Err(TokenError::Claims("sub"));
        }
    }
    if !sub_key.verify(
        EKB_DOMAIN,
        &ekb_message(c.ek.as_bytes(), c.jti.as_bytes(), c.exp),
        c.ekb.as_bytes(),
    ) {
        return Err(TokenError::Claims("ekb"));
    }
    Ok(finish(raw, c))
}

/// Verify a contact grant. `expect_iss` is the recipient the envelope is addressed to; `expect_sub` is the sender the
/// socket (relay) or session (daemon) proved. Either may be `None` when the caller checks them itself.
pub fn verify_contact(
    raw: &str,
    expect_iss: Option<&Fingerprint>,
    expect_sub: Option<&Fingerprint>,
    now: u64,
) -> Result<Verified<ContactClaims>, TokenError> {
    let sp = split(raw)?;
    let c: ContactClaims = parse_strict(&sp.payload)?;
    check_type_version(&c.t, TokenType::Contact, c.v)?;
    let iss_key = bound_key(&c.iss_key, &c.iss)?;
    if !iss_key.verify(&TokenType::Contact.domain(), &sp.payload, &sp.sig) {
        return Err(TokenError::Signature);
    }
    check_window(c.iat, c.exp, now, lifetime::CONTACT_S)?;
    if let Some(e) = expect_iss {
        if e != &c.iss {
            return Err(TokenError::Claims("iss"));
        }
    }
    if let Some(e) = expect_sub {
        if e != &c.sub {
            return Err(TokenError::Claims("sub"));
        }
    }
    if c.iss == c.sub {
        return Err(TokenError::Claims("self"));
    }
    if c.caps.len() > MAX_CAPS {
        return Err(TokenError::Claims("caps"));
    }
    for (i, a) in c.caps.iter().enumerate() {
        if c.caps[..i].contains(a) {
            return Err(TokenError::Claims("caps"));
        }
    }
    if c.scope == Scope::Ctl && c.caps.contains(&Cap::Attach) {
        return Err(TokenError::Claims("caps"));
    }
    Ok(finish(raw, c))
}

/// Verify an invite. The issuer key is self-carried; the subject is `*` by definition.
pub fn verify_invite(raw: &str, now: u64) -> Result<Verified<InviteClaims>, TokenError> {
    let sp = split(raw)?;
    let c: InviteClaims = parse_strict(&sp.payload)?;
    check_type_version(&c.t, TokenType::Invite, c.v)?;
    let iss_key = bound_key(&c.iss_key, &c.iss)?;
    if !iss_key.verify(&TokenType::Invite.domain(), &sp.payload, &sp.sig) {
        return Err(TokenError::Signature);
    }
    check_window(c.iat, c.exp, now, lifetime::INVITE_S)?;
    if c.sub != "*" {
        return Err(TokenError::Claims("sub"));
    }
    if c.scope != "invite" {
        return Err(TokenError::Claims("scope"));
    }
    Ok(finish(raw, c))
}

/// Verify an owner proof against the daemon's configured control-plane keys (`kid` → key) and its own fingerprint.
/// Nonce freshness and generation equality are the caller's job: they need the daemon's state.
pub fn verify_opproof(
    raw: &str,
    keys: &[(String, IdentityPublic)],
    aud: &Fingerprint,
    now: u64,
) -> Result<Verified<OpProofClaims>, TokenError> {
    let sp = split(raw)?;
    let c: OpProofClaims = parse_strict(&sp.payload)?;
    check_type_version(&c.t, TokenType::OpProof, c.v)?;
    check_chars(&c.kid, MAX_KID_CHARS, "kid")?;
    let key = keys
        .iter()
        .find(|(k, _)| k == &c.kid)
        .map(|(_, k)| k)
        .ok_or(TokenError::UnknownKey)?;
    if !key.verify(&TokenType::OpProof.domain(), &sp.payload, &sp.sig) {
        return Err(TokenError::Signature);
    }
    check_window(c.iat, c.exp, now, lifetime::OPPROOF_S)?;
    if &c.aud != aud {
        return Err(TokenError::Claims("aud"));
    }
    check_chars(&c.action, MAX_ACTION_CHARS, "action")?;
    Ok(finish(raw, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_of_another_version_is_refused_as_version_before_length_shape_or_fields() {
        let (a, b) = (key(1), key(2));
        let now = 1_000;
        let mut claims = serde_json::to_value(contact(&a, &b, now, now + 100)).unwrap();
        claims["v"] = serde_json::json!(2);
        claims["new_field"] = serde_json::json!("a newer token has fields we do not know");
        let payload = crate::encoding::b64_encode(&serde_json::to_vec(&claims).unwrap());
        // a newer signature is wider than ours, and the whole token longer than our cap
        for sig_len in [64usize, 3373] {
            let tok = format!(
                "{payload}.{}",
                crate::encoding::b64_encode(&vec![0u8; sig_len])
            );
            assert!(
                matches!(
                    verify_contact(&tok, None, None, now),
                    Err(TokenError::Version)
                ),
                "sig {sig_len}"
            );
        }
        assert!(foreign_version(&payload));
        // a duplicated `v`, in either order, is not a version answer: the strict parse refuses it as Parse
        for dup in [r#"{"v":2,"v":1}"#, r#"{"v":1,"v":2}"#] {
            assert!(
                !foreign_version(&crate::encoding::b64_encode(dup.as_bytes())),
                "{dup}"
            );
        }
        claims["v"] = serde_json::json!(1);
        assert!(!foreign_version(&crate::encoding::b64_encode(
            &serde_json::to_vec(&claims).unwrap()
        )));
    }

    fn key(n: u8) -> IdentityKey {
        IdentityKey::from_seed([n; 32])
    }

    fn contact(iss: &IdentityKey, sub: &IdentityKey, iat: u64, exp: u64) -> ContactClaims {
        ContactClaims {
            t: "contact".into(),
            v: 1,
            iss: iss.fingerprint(),
            iss_key: iss.public().to_wire(),
            sub: sub.fingerprint(),
            scope: Scope::Send,
            caps: vec![Cap::Chat],
            iat,
            exp,
            jti: Bytes([3u8; 16]),
        }
    }

    #[test]
    fn local_cert_roundtrip_and_rejections() {
        let k = key(21);
        let enc = crate::kem::EncSecret::generate();
        let ek = enc.public_bytes();
        let raw = issue_local_cert(&k, &ek, "alpha", 1_000_000, 86_400);
        let v = verify_local_cert(&raw, Some(&k.fingerprint()), 1_000_100).unwrap();
        assert_eq!(v.claims.ek.as_bytes(), &ek[..]);
        assert_eq!(v.claims.name, "alpha");
        // another identity's fingerprint is not the subject
        assert!(verify_local_cert(&raw, Some(&key(22).fingerprint()), 1_000_100).is_err());
        // a local certificate is never a CA certificate, whatever key is offered as the CA
        assert!(verify_cert(&raw, &k.public(), 1_000_100).is_err());
        // a tampered payload (the name swapped) fails the signature
        let sp = split_max(&raw, MAX_CERT_LEN).unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(&sp.payload).unwrap();
        claims["name"] = serde_json::Value::String("mallory".into());
        let forged = encode(&serde_json::to_vec(&claims).unwrap(), &sp.sig);
        assert!(verify_local_cert(&forged, Some(&k.fingerprint()), 1_000_100).is_err());
        // expired
        assert!(
            verify_local_cert(&raw, Some(&k.fingerprint()), 1_000_000 + 86_401 + 1_000).is_err()
        );
    }

    #[test]
    fn a_local_grant_cannot_be_relabelled_as_a_relay_grant() {
        let iss = key(31);
        let sub = key(32);
        let raw = issue_contact(
            &iss,
            &sub.fingerprint(),
            Scope::Local,
            vec![Cap::Chat],
            1_000_000,
            3600,
        );
        let v = verify_contact(
            &raw,
            Some(&iss.fingerprint()),
            Some(&sub.fingerprint()),
            1_000_010,
        )
        .unwrap();
        assert_eq!(v.claims.scope, Scope::Local);
        // the scope is inside the signed claims: changing it to "send" (the stripped local flag) breaks the signature
        let sp = split(&raw).unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(&sp.payload).unwrap();
        claims["scope"] = serde_json::Value::String("send".into());
        let relabelled = encode(&serde_json::to_vec(&claims).unwrap(), &sp.sig);
        assert_eq!(
            verify_contact(&relabelled, None, None, 1_000_010).unwrap_err(),
            TokenError::Signature
        );
        // and a "send" grant cannot be made local by the same trick
        let send = issue_contact(
            &iss,
            &sub.fingerprint(),
            Scope::Send,
            vec![Cap::Chat],
            1_000_000,
            3600,
        );
        let sp = split(&send).unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(&sp.payload).unwrap();
        claims["scope"] = serde_json::Value::String("local".into());
        let relabelled = encode(&serde_json::to_vec(&claims).unwrap(), &sp.sig);
        assert!(verify_contact(&relabelled, None, None, 1_000_010).is_err());
    }

    #[test]
    fn contact_roundtrip() {
        let a = key(1);
        let b = key(2);
        let raw = issue(&a, TokenType::Contact, &contact(&a, &b, 1000, 1000 + 3600));
        assert!(raw.len() <= MAX_TOKEN_LEN);
        let v = verify_contact(&raw, Some(&a.fingerprint()), Some(&b.fingerprint()), 2000).unwrap();
        assert_eq!(v.claims.sub, b.fingerprint());
        assert_eq!(v.raw, raw);
    }

    #[test]
    fn contact_rejections() {
        let a = key(1);
        let b = key(2);
        let c = key(3);
        let raw = issue(&a, TokenType::Contact, &contact(&a, &b, 1000, 1000 + 3600));
        assert_eq!(
            verify_contact(&raw, Some(&c.fingerprint()), None, 2000).unwrap_err(),
            TokenError::Claims("iss")
        );
        assert_eq!(
            verify_contact(&raw, None, Some(&c.fingerprint()), 2000).unwrap_err(),
            TokenError::Claims("sub")
        );
        assert_eq!(
            verify_contact(&raw, None, None, 5000).unwrap_err(),
            TokenError::Time(TimeError::Expired)
        );
        assert_eq!(
            verify_contact(&raw, None, None, 100).unwrap_err(),
            TokenError::Time(TimeError::IssuedInFuture)
        );
        // tamper with the signature
        let mut t = raw.clone();
        let last = t.pop().unwrap();
        t.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            verify_contact(&t, None, None, 2000).unwrap_err(),
            TokenError::Signature | TokenError::Encoding
        ));
        // wrong domain: a contact payload signed as an invite
        let wrong = issue(&a, TokenType::Invite, &contact(&a, &b, 1000, 1000 + 3600));
        assert_eq!(
            verify_contact(&wrong, None, None, 2000).unwrap_err(),
            TokenError::Signature
        );
        // issuer key not matching the fingerprint
        let mut cl = contact(&a, &b, 1000, 1000 + 3600);
        cl.iss = c.fingerprint();
        let raw = issue(&a, TokenType::Contact, &cl);
        assert_eq!(
            verify_contact(&raw, None, None, 2000).unwrap_err(),
            TokenError::KeyBinding
        );
        // lifetime cap
        let raw = issue(
            &a,
            TokenType::Contact,
            &contact(&a, &b, 1000, 1000 + lifetime::CONTACT_S + 1),
        );
        assert_eq!(
            verify_contact(&raw, None, None, 2000).unwrap_err(),
            TokenError::Time(TimeError::LifetimeTooLong)
        );
        // unknown field / duplicate field / float
        let payload = br#"{"t":"contact","v":1,"x":1}"#;
        let raw = encode(payload, &a.sign(&TokenType::Contact.domain(), payload));
        assert_eq!(
            verify_contact(&raw, None, None, 2000).unwrap_err(),
            TokenError::Parse
        );
        let good = serde_json::to_string(&contact(&a, &b, 1000, 4600)).unwrap();
        // a duplicated `v` with different values, in either order (serde would keep the last one, so `1,2` would
        // read as a newer version and `2,1` as ours), and `v` as a string: all refused as Parse, never as Version
        for v in [
            r#""v":1,"v":1"#,
            r#""v":1,"v":2"#,
            r#""v":2,"v":1"#,
            r#""v":"1""#,
            r#""v":"2""#,
        ] {
            let bad = good.replacen("\"v\":1", v, 1);
            assert_ne!(bad, good);
            let raw = encode(
                bad.as_bytes(),
                &a.sign(&TokenType::Contact.domain(), bad.as_bytes()),
            );
            assert_eq!(
                verify_contact(&raw, None, None, 2000).unwrap_err(),
                TokenError::Parse,
                "{v}"
            );
            assert!(
                !foreign_version(&crate::encoding::b64_encode(bad.as_bytes())),
                "{v}"
            );
        }
        let fl = good.replacen("\"exp\":4600", "\"exp\":4600.0", 1);
        let raw = encode(
            fl.as_bytes(),
            &a.sign(&TokenType::Contact.domain(), fl.as_bytes()),
        );
        assert_eq!(
            verify_contact(&raw, None, None, 2000).unwrap_err(),
            TokenError::Parse
        );
        // shape
        assert_eq!(
            verify_contact("abc", None, None, 2000).unwrap_err(),
            TokenError::Shape
        );
        assert_eq!(
            verify_contact("a.b.c", None, None, 2000).unwrap_err(),
            TokenError::Shape
        );
        assert_eq!(
            verify_contact(&"a".repeat(MAX_TOKEN_LEN + 1), None, None, 2000).unwrap_err(),
            TokenError::TooLong
        );
    }

    #[test]
    fn cert_roundtrip_and_ekb() {
        let ca = key(10);
        let agent = key(11);
        let ek = [0x42u8; crate::kem::EK_LEN];
        let jti = [9u8; 16];
        let exp = 1000 + 24 * 3600;
        let claims = CertClaims {
            t: "cert".into(),
            v: 1,
            sub: agent.fingerprint(),
            sub_key: agent.public().to_wire(),
            ek: Bytes(ek),
            ekb: Bytes(ek_binding(&agent, &ek, &jti, exp)),
            handle: "alice".into(),
            name: "alice".into(),
            acct_tag: "acct_123".into(),
            st: AgentStatus::Claimed,
            iat: 1000,
            exp,
            jti: Bytes(jti),
            okey: None,
            apol: None,
        };
        let raw = issue(&ca, TokenType::Cert, &claims);
        assert!(raw.len() <= MAX_CERT_LEN, "cert is {} bytes", raw.len());
        let v = verify_cert(&raw, &ca.public(), 2000).unwrap();
        assert_eq!(v.claims.st, AgentStatus::Claimed);
        // wrong CA
        assert_eq!(
            verify_cert(&raw, &key(12).public(), 2000).unwrap_err(),
            TokenError::Signature
        );
        // CA swaps the enc key: ekb no longer verifies
        let mut swapped = claims.clone();
        swapped.ek = Bytes([0x43u8; crate::kem::EK_LEN]);
        let raw = issue(&ca, TokenType::Cert, &swapped);
        assert_eq!(
            verify_cert(&raw, &ca.public(), 2000).unwrap_err(),
            TokenError::Claims("ekb")
        );
        // old ekb replayed into a new cert (different jti)
        let mut replay = claims.clone();
        replay.jti = Bytes([10u8; 16]);
        let raw = issue(&ca, TokenType::Cert, &replay);
        assert_eq!(
            verify_cert(&raw, &ca.public(), 2000).unwrap_err(),
            TokenError::Claims("ekb")
        );
    }

    #[test]
    fn invite_and_opproof() {
        let a = key(1);
        let inv = InviteClaims {
            t: "invite".into(),
            v: 1,
            iss: a.fingerprint(),
            iss_key: a.public().to_wire(),
            sub: "*".into(),
            scope: "invite".into(),
            iat: 1000,
            exp: 1000 + 3600,
            jti: Bytes([1u8; 16]),
        };
        let raw = issue(&a, TokenType::Invite, &inv);
        assert!(verify_invite(&raw, 2000).is_ok());
        assert_eq!(
            verify_contact(&raw, None, None, 2000).unwrap_err(),
            TokenError::Parse,
            "type confusion fails at strict parse"
        );

        let ctl = key(20);
        let daemon = key(21);
        let op = OpProofClaims {
            t: "opproof".into(),
            v: 1,
            aud: daemon.fingerprint(),
            action: "approve_pair".into(),
            contact_fp: Some(a.fingerprint()),
            generation: 3,
            args_sha256: Bytes([0u8; 32]),
            iat: 1000,
            exp: 1300,
            nonce: Bytes([5u8; 16]),
            kid: "k1".into(),
        };
        let raw = issue(&ctl, TokenType::OpProof, &op);
        let keys = vec![("k1".to_string(), ctl.public())];
        assert!(verify_opproof(&raw, &keys, &daemon.fingerprint(), 1100).is_ok());
        assert_eq!(
            verify_opproof(&raw, &keys, &a.fingerprint(), 1100).unwrap_err(),
            TokenError::Claims("aud")
        );
        assert_eq!(
            verify_opproof(&raw, &[], &daemon.fingerprint(), 1100).unwrap_err(),
            TokenError::UnknownKey
        );
        let long = OpProofClaims {
            exp: 1000 + lifetime::OPPROOF_S + 1,
            ..op
        };
        let raw = issue(&ctl, TokenType::OpProof, &long);
        assert_eq!(
            verify_opproof(&raw, &keys, &daemon.fingerprint(), 1100).unwrap_err(),
            TokenError::Time(TimeError::LifetimeTooLong)
        );
    }

    #[test]
    fn debug_is_redacted() {
        let a = key(1);
        let b = key(2);
        let raw = issue(&a, TokenType::Contact, &contact(&a, &b, 1000, 4600));
        let v = verify_contact(&raw, None, None, 2000).unwrap();
        let dbg = format!("{v:?}");
        assert!(
            !dbg.contains(&raw[..20]),
            "token bytes must not appear in Debug"
        );
        assert!(
            !dbg.contains(&b64_encode(a.public().as_bytes())),
            "keys must not appear in Debug"
        );
    }
}
