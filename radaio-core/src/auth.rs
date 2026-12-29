//! Connect authentication: the daemon proves possession of its identity key to the relay.
//!
//! `sig = Ed25519(id_sk, "pipe/v1/auth" || 0x00 || u16be(len(relay_id)) || relay_id || server_nonce || client_nonce || SHA-256(cert))`
//!
//! Both nonces are 32 random bytes; the relay's binds the proof to this connection, the client's prevents a relay from
//! choosing the whole signed message. The cert hash binds the proof to the cert presented alongside it.

use crate::identity::{IdentityKey, IdentityPublic};

/// Signing domain of the relay authentication proof.
pub const AUTH_DOMAIN: &str = "pipe/v1/auth";
/// Longest relay id, in bytes.
pub const MAX_RELAY_ID_LEN: usize = 64;

/// The exact message bytes (without the domain prefix, which [`IdentityKey::sign`] adds).
pub fn auth_message(
    relay_id: &str,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    cert_sha256: &[u8; 32],
) -> Option<Vec<u8>> {
    if relay_id.is_empty() || relay_id.len() > MAX_RELAY_ID_LEN {
        return None;
    }
    let mut m = Vec::with_capacity(2 + relay_id.len() + 96);
    m.extend_from_slice(&(relay_id.len() as u16).to_be_bytes());
    m.extend_from_slice(relay_id.as_bytes());
    m.extend_from_slice(server_nonce);
    m.extend_from_slice(client_nonce);
    m.extend_from_slice(cert_sha256);
    Some(m)
}

/// Sign the authentication message for this connection; `None` when the relay id is out of range.
pub fn sign_auth(
    id: &IdentityKey,
    relay_id: &str,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    cert_sha256: &[u8; 32],
) -> Option<[u8; 64]> {
    Some(id.sign(
        AUTH_DOMAIN,
        &auth_message(relay_id, server_nonce, client_nonce, cert_sha256)?,
    ))
}

/// Verify an authentication proof; `false` when the relay id is out of range or the signature fails.
pub fn verify_auth(
    id: &IdentityPublic,
    relay_id: &str,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    cert_sha256: &[u8; 32],
    sig: &[u8; 64],
) -> bool {
    match auth_message(relay_id, server_nonce, client_nonce, cert_sha256) {
        Some(m) => id.verify(AUTH_DOMAIN, &m, sig),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_binds_every_field() {
        let id = IdentityKey::from_seed([4u8; 32]);
        let (sn, cn, ch) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let sig = sign_auth(&id, "relay-a", &sn, &cn, &ch).unwrap();
        let pk = id.public();
        assert!(verify_auth(&pk, "relay-a", &sn, &cn, &ch, &sig));
        assert!(!verify_auth(&pk, "relay-b", &sn, &cn, &ch, &sig));
        assert!(!verify_auth(&pk, "relay-a", &[9u8; 32], &cn, &ch, &sig));
        assert!(!verify_auth(&pk, "relay-a", &sn, &[9u8; 32], &ch, &sig));
        assert!(!verify_auth(&pk, "relay-a", &sn, &cn, &[9u8; 32], &sig));
        assert!(sign_auth(&id, "", &sn, &cn, &ch).is_none());
        assert!(sign_auth(&id, &"x".repeat(65), &sn, &cn, &ch).is_none());
    }
}
