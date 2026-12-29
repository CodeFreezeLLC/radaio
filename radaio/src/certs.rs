//! Device cert lifecycle on the endpoint: fresh encryption key, binding, request, verify against the pinned CA, store.

use crate::api;
use crate::state::{self, AgentRecord, CertRecord};
use crate::store::{Outcome, StateDir};
use anyhow::{anyhow, bail, Context, Result};
use radaio_core::identity::IdentityKey;
use radaio_core::time::now_unix;
use radaio_core::token::verify_cert;
use tracing::{info, warn};

/// Renew when less than this many seconds remain (half of the 24 h lifetime).
pub(crate) const RENEW_BELOW_S: u64 = 12 * 3600;

pub(crate) fn request_cert(
    dir: &StateDir,
    key: &IdentityKey,
    agent: &AgentRecord,
) -> Result<CertRecord> {
    let client = api::Client::new(&agent.service_url);
    // Fresh X-Wing key per cert; the seed is what we keep.
    let enc = radaio_core::kem::EncSecret::generate();
    let ek_public = enc.public_bytes();
    let mut jti = [0u8; 16];
    radaio_core::rng::fill(&mut jti);
    let now = now_unix();
    let exp = now + 24 * 3600;
    let cert = client
        .cert(key, &ek_public, jti, exp)
        .context("requesting a cert")?;
    // Verify what we were given before storing it: the CA key is pinned, the cert must be ours.
    let ca = agent.ca_key()?;
    let v = verify_cert(&cert, &ca, now)
        .map_err(|e| anyhow!("service issued a cert we reject: {e}"))?;
    if v.claims.sub != key.fingerprint() {
        bail!("cert subject is not this identity");
    }
    // The cert may still carry the service-held owner key (`okey`): parsed by the token layer, used for nothing.
    // The daemon signs a contact permission only for an invite its own agent accepted or sent; no key the service
    // publishes can make it sign.
    let rec = CertRecord::new(
        cert,
        v.claims.exp,
        jti,
        enc.seed(),
        &ek_public,
        state::load_cert(dir).ok(),
    );
    match state::save_cert(dir, &rec)? {
        Outcome::Durable => {}
        Outcome::Unsure => warn!(event = "store", result = "unsure", file = state::CERT_FILE),
    }
    info!(event = "cert", result = "ok", status = ?v.claims.st, exp = v.claims.exp);
    Ok(rec)
}

/// The current cert, renewed if it is missing or inside the renewal window.
pub(crate) fn ensure_fresh(
    dir: &StateDir,
    key: &IdentityKey,
    agent: &AgentRecord,
) -> Result<CertRecord> {
    match state::load_cert(dir) {
        Ok(c) if c.exp > now_unix() + RENEW_BELOW_S => Ok(c),
        _ => request_cert(dir, key, agent),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The daemon's `rekey` reply names a service that gave no answer `connect_failed`; that reading rests on the
    /// transport error staying reachable through the context `request_cert` adds.
    #[test]
    fn a_service_that_does_not_answer_is_a_transport_error_through_the_context() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("state")).unwrap();
        let (key, _) = state::load_or_create_identity(&dir).unwrap();
        let agent = AgentRecord {
            service_url: "http://127.0.0.1:1".into(),
            handle: "me".into(),
            name: "me".into(),
            fp: key.fingerprint().to_string(),
            ca_public_key: String::new(),
            claim_code: None,
            claim_url: None,
            relay_id: None,
            hook_url: None,
            hook_headers: Vec::new(),
            hook_secret: None,
            push_delivery: state::PushDelivery::default(),
            queue_first_retry_s: None,
        };
        let e = request_cert(&dir, &key, &agent).unwrap_err();
        assert!(
            matches!(
                e.downcast_ref::<api::ApiError>(),
                Some(api::ApiError::Transport(_))
            ),
            "{e:#}"
        );
    }
}
