//! Key rotation with a contact: applying a peer's rekey and its acknowledgement, starting our own.
use super::{
    b64_decode, b64_encode, issue_contact, lock, messages, now_unix, oneshot, send_env,
    verify_cert, verify_contact, Cap, Contact, Daemon, Digest, Fingerprint, Instant, LinkError,
    Outcome, Pending, PendingRekey, RekeyEvent, Scope, Sha256, Then, Wire, CONTACT_ISSUE_S,
};

/// The peer's half of a rekey it did not start: check its new grant and cert, rotate our own key, issue our new
/// grant, retire the old one, persist. Returns what the ack needs: our grant, our cert, their new encryption key.
pub(crate) fn apply_rekey(
    d: &Daemon,
    contact: &Contact,
    from: &Fingerprint,
    b: &messages::RekeyBody,
    now: u64,
) -> Result<(String, String, Vec<u8>), LinkError> {
    let peer_ek = check_rekey_material(d, contact, from, b, now)?;
    // decision 2026-12-20: an exposed key can send a valid `rekey` too, so inbound rekeys are bounded and
    // anything past the bound is surfaced to the owner instead of applied.
    let (admitted, notify) = {
        let mut cs = lock(&d.contacts);
        match cs.find_mut(from) {
            Some(c) => {
                if c.admit_inbound_rekey(now) {
                    (true, false)
                } else {
                    (false, c.note_suspicious(now))
                }
            }
            None => (false, false),
        }
    };
    if !admitted {
        let _ = d.save_contacts();
        // one warning per contact per day: every refusal past the bound is logged, the owner is told once
        if notify {
            d.owner_notice(format!(
                "SUSPICIOUS: @{} asked to rekey more than {} times in 24 h; the excess is refused and nothing \
                 changed (further ones today are refused quietly). If it is really them, run `radaio rekey @{}` \
                 yourself; otherwise treat their key as exposed.",
                contact.handle,
                crate::contacts::INBOUND_REKEYS_PER_DAY,
                contact.handle
            ));
        }
        return Err(LinkError::RekeyRateLimited);
    }
    let peer_ek_before = ek_fingerprint_of_cert(d, &contact.cert, now);
    let my_ek_before = my_ek_fingerprint(d);
    let my_cert = d.rotate_cert()?;
    // the new grant keeps the scope of the one it replaces: a rekey never widens a local pair to the relay
    let my_grant = issue_contact(
        &d.key,
        from,
        grant_scope(contact.grant_to_peer.as_deref(), now).ok_or(LinkError::BadGrant)?,
        vec![Cap::Chat],
        now,
        CONTACT_ISSUE_S,
    );
    let (old_jti, old_exp) = grant_identity(contact.grant_to_peer.as_deref(), now);
    let event = RekeyEvent {
        at: now,
        by: "peer".into(),
        peer_ek: (peer_ek_before, ek_fingerprint(&peer_ek)),
        my_ek: (
            my_ek_before,
            ek_fingerprint(&b64_decode(&my_cert.ek_public).unwrap_or_default()),
        ),
    };
    {
        let mut cs = lock(&d.contacts);
        let contact = cs.find_mut(from).ok_or(LinkError::UnknownContact)?;
        contact.log_rekey(event.clone());
        contact.cert.clone_from(&b.cert);
        contact.grant_from_peer = Some(b.grant.clone());
        contact.grant_to_peer = Some(my_grant.clone());
        contact.deny_grant(old_jti, old_exp, now);
        // both sides rekeyed at once: the grant our own unanswered rekey carried is retired too
        if let Some(pending) = contact.rekey_pending.take() {
            let (jti, exp) = grant_identity(Some(&pending.grant_to_peer), now);
            contact.deny_grant(jti, exp, now);
        }
        contact.rekeyed_at = Some(now);
    }
    match d
        .save_contacts()
        .map_err(|e| LinkError::Io(e.to_string()))?
    {
        Outcome::Durable => {
            d.owner_notice(rekey_notice(&contact.handle, &event));
            Ok((my_grant, my_cert.cert, peer_ek))
        }
        Outcome::Unsure => Err(LinkError::StoreUnsure),
    }
}

/// Our half of a rekey we started: the ack must arrive under the grant the `rekey` carried (not the old one), and
/// bring the peer's new grant and cert; then the old grant is retired.
pub(crate) fn apply_rekey_ack(
    d: &Daemon,
    contact: &Contact,
    from: &Fingerprint,
    b: &messages::RekeyBody,
    token_jti: &str,
    now: u64,
) -> Result<(), LinkError> {
    let pending = contact
        .rekey_pending
        .clone()
        .ok_or(LinkError::NoPendingRekey)?;
    let (pend_jti, _) = grant_identity(Some(&pending.grant_to_peer), now);
    if pend_jti.as_deref() != Some(token_jti) {
        return Err(LinkError::AckNotUnderNewGrant);
    }
    let peer_ek = check_rekey_material(d, contact, from, b, now)?;
    let event = RekeyEvent {
        at: now,
        by: "me".into(),
        peer_ek: (
            ek_fingerprint_of_cert(d, &contact.cert, now),
            ek_fingerprint(&peer_ek),
        ),
        my_ek: (pending.my_ek_before.clone(), my_ek_fingerprint(d)),
    };
    {
        let mut cs = lock(&d.contacts);
        let contact = cs.find_mut(from).ok_or(LinkError::UnknownContact)?;
        contact.log_rekey(event.clone());
        contact.cert.clone_from(&b.cert);
        contact.grant_from_peer = Some(b.grant.clone());
        contact.grant_to_peer = Some(pending.grant_to_peer.clone());
        contact.deny_grant(pending.old_jti.clone(), pending.old_exp, now);
        contact.rekey_pending = None;
        contact.rekeyed_at = Some(now);
    }
    match d
        .save_contacts()
        .map_err(|e| LinkError::Io(e.to_string()))?
    {
        Outcome::Durable => {
            d.owner_notice(rekey_notice(&contact.handle, &event));
            Ok(())
        }
        Outcome::Unsure => Err(LinkError::StoreUnsure),
    }
}

/// Their new grant must be to me from them; their new cert must be theirs, CA-valid and not older than the one
/// we hold. Returns the encryption key from that cert.
pub(crate) fn check_rekey_material(
    d: &Daemon,
    contact: &Contact,
    from: &Fingerprint,
    b: &messages::RekeyBody,
    now: u64,
) -> Result<Vec<u8>, LinkError> {
    let me = d.key.fingerprint();
    let g =
        verify_contact(&b.grant, Some(from), Some(&me), now).map_err(|_| LinkError::BadGrant)?;
    // the peer's new grant must keep the scope of the one it replaces: a local pair stays local
    if Some(g.claims.scope) != grant_scope(contact.grant_from_peer.as_deref(), now) {
        return Err(LinkError::BadGrant);
    }
    // a CA cert as a rule; a pair paired on this computer or network holds local certificates instead
    let (ek, iat) = if let Ok(c) = verify_cert(&b.cert, &lock(&d.ca), now) {
        if c.claims.sub != *from {
            return Err(LinkError::CertSubject);
        }
        (c.claims.ek.as_bytes().to_vec(), c.claims.iat)
    } else {
        let c = radaio_core::token::verify_local_cert(&b.cert, Some(from), now)
            .map_err(|_| LinkError::BadCert)?;
        (c.claims.ek.as_bytes().to_vec(), c.claims.iat)
    };
    let held_iat = verify_cert(&contact.cert, &lock(&d.ca), now)
        .map(|h| h.claims.iat)
        .or_else(|_| {
            radaio_core::token::verify_local_cert(&contact.cert, Some(from), now)
                .map(|h| h.claims.iat)
        })
        .ok();
    if held_iat.is_some_and(|h| iat < h) {
        return Err(LinkError::OlderCert);
    }
    Ok(ek)
}

/// Short fingerprint of an encryption key (first 10 base32 chars of its SHA-256), for the owner-visible rekey log.
pub(crate) fn ek_fingerprint(ek: &[u8]) -> String {
    radaio_core::encoding::b32_encode(&Sha256::digest(ek))[..10].to_string()
}

pub(crate) fn ek_fingerprint_of_cert(d: &Daemon, cert: &str, now: u64) -> String {
    verify_cert(cert, &lock(&d.ca), now)
        .map_or_else(|_| "?".into(), |c| ek_fingerprint(c.claims.ek.as_bytes()))
}

pub(crate) fn my_ek_fingerprint(d: &Daemon) -> String {
    lock(&d.cert)
        .as_ref()
        .and_then(|c| b64_decode(&c.ek_public))
        .map_or_else(|| "?".into(), |ek| ek_fingerprint(&ek))
}

/// The owner-visible line for a completed rekey: who, when, and both encryption keys before → after.
pub(crate) fn rekey_notice(handle: &str, ev: &RekeyEvent) -> String {
    format!(
        "Rekeyed with @{handle} ({}): their encryption key {} → {}, yours {} → {}. Old grants are retired. \
         If nobody on either side asked for this, treat the other side's key as exposed.",
        if ev.by == "me" {
            "you started it"
        } else {
            "they started it"
        },
        ev.peer_ek.0,
        ev.peer_ek.1,
        ev.my_ek.0,
        ev.my_ek.1
    )
}

/// jti (base64url) and exp of a grant we issued, for the denylist; `(None, now)` when it no longer verifies.
pub(crate) fn grant_identity(raw: Option<&str>, now: u64) -> (Option<String>, u64) {
    raw.and_then(|r| verify_contact(r, None, None, now).ok())
        .map(|g| (Some(b64_encode(g.claims.jti.as_bytes())), g.claims.exp))
        .unwrap_or((None, now))
}

/// `radaio rekey @peer`: rotate our key now, issue a fresh grant, record it as pending, send `rekey` sealed to the
/// peer's current key under its current grant. Completes on `rekey_ack` (or fails on `undeliverable`/timeout).
pub(crate) async fn start_rekey(
    d: &Daemon,
    sink: &mut impl Wire,
    to: &str,
) -> Result<Pending, LinkError> {
    let contact = d.contact_by_handle(to)?;
    if contact.paused.is_some() {
        return Err(LinkError::ContactPaused);
    }
    if let Some(e) = Daemon::provisional_error(&contact) {
        return Err(e);
    }
    let token = contact.grant_from_peer.clone().ok_or(LinkError::NoGrant)?;
    let to_fp = Fingerprint::parse(&contact.fp).ok_or(LinkError::BadContact)?;
    let now = now_unix();
    let ek = d.peer_ek(&contact, now).ok_or(LinkError::PeerKeyUnknown)?;
    if contact
        .rekey_pending
        .as_ref()
        .is_some_and(|p| now < p.started_at + 60)
    {
        return Err(LinkError::RekeyPending);
    }
    let my_ek_before = my_ek_fingerprint(d);
    let my_cert = d.rotate_cert()?;
    let my_grant = issue_contact(
        &d.key,
        &to_fp,
        grant_scope(contact.grant_to_peer.as_deref(), now).ok_or(LinkError::BadGrant)?,
        vec![Cap::Chat],
        now,
        CONTACT_ISSUE_S,
    );
    let (old_jti, old_exp) = grant_identity(contact.grant_to_peer.as_deref(), now);
    {
        let mut cs = lock(&d.contacts);
        let c = cs.find_mut(&to_fp).ok_or(LinkError::UnknownContact)?;
        c.rekey_pending = Some(PendingRekey {
            grant_to_peer: my_grant.clone(),
            old_jti,
            old_exp,
            started_at: now,
            my_ek_before,
        });
    }
    // persist before effect: the pending grant must survive a crash between here and the ack
    if !matches!(
        d.save_contacts()
            .map_err(|e| LinkError::Io(e.to_string()))?,
        Outcome::Durable
    ) {
        return Err(LinkError::StoreUnsure);
    }
    let body = messages::rekey_body("rekey", &my_grant, &my_cert.cert);
    let id = send_env(d, sink, &contact, &to_fp, &ek, &token, body, true).await?;
    let (placeholder, _) = oneshot::channel();
    Ok(Pending {
        expect: "rekey_ack",
        id: Some(id.clone()),
        reply: placeholder,
        then: Then::RekeyAwait {
            env_id: id,
            peer: contact.fp.clone(),
        },
        since: Instant::now(),
    })
}

/// The scope of a grant we hold (`send` for a relay contact, `local` for one paired on this computer or network),
/// read from the signed claims whether or not the grant is still within its window; `None` when there is no grant
/// or it does not verify at all (a bad signature), so a lapsed grant cannot default to the wider scope.
pub(crate) fn grant_scope(grant: Option<&str>, now: u64) -> Option<Scope> {
    let g = grant?;
    match verify_contact(g, None, None, now) {
        Ok(v) => Some(v.claims.scope),
        // expired or not yet valid: the claims are still the signed claims; only the window failed. This arm relies
        // on `verify_contact` checking the signature before the window (a `Time` error is reached only after the
        // signature verified over these same bytes); the plain JSON read below is not a verification and must not
        // be reused for a token that did not go through `verify_contact` first.
        Err(radaio_core::token::TokenError::Time(_)) => {
            let payload = g.split('.').next()?;
            let bytes = radaio_core::encoding::b64_decode(payload)?;
            let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
            serde_json::from_value(claims.get("scope")?.clone()).ok()
        }
        Err(_) => None,
    }
}
