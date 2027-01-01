//! The message path: sealing and sending, receiving and opening, receipts, re-sends after a key lookup.
use super::{
    apply_rekey, apply_rekey_ack, b64_decode, b64_encode, envelope, info, json, lock, messages,
    normalize, now_unix, oneshot, verify_cert, verify_contact, warn, Body, Contact, Daemon, Digest,
    EncSecret, Envelope, Fingerprint, HashMap, Instant, LinkError, OpenError, Ordering, Outcome,
    Pending, Queued, Received, Seen, Sent, SentState, Sha256, Then, Value, Wire, QUEUE_TTL_S,
};

/// What `start_send` did: a frame is on the wire and a relay answer is pending, or the message went straight into
/// the queue (behind others for the same contact) and the answer is final.
pub(crate) enum SendStart {
    Pending(Pending),
    Answered(Value),
}

/// Begin a send: contact by handle → their grant to me (must be live) → their current ek (from the cert we hold,
/// else a `lookup` first) → seal → `env`. Returns the pending op (its `reply` is a placeholder the caller swaps
/// in). When the queue already holds messages for that contact the new one lines up behind them instead
/// (review 0.2.0 #3) and the answer is `queued` at once.
pub(crate) async fn start_send(
    d: &Daemon,
    sink: &mut impl Wire,
    to: &str,
    text: &str,
    thread: Option<&str>,
) -> Result<SendStart, LinkError> {
    let contact = d.contact_by_handle(to)?;
    if contact.paused.is_some() {
        return Err(LinkError::ContactPaused);
    }
    if let Some(e) = Daemon::provisional_error(&contact) {
        return Err(e);
    }
    let token = contact.grant_from_peer.clone().ok_or(LinkError::NoGrant)?;
    let to_fp = Fingerprint::parse(&contact.fp).ok_or(LinkError::BadContact)?;
    if text.chars().count() > normalize::MAX_TEXT_CHARS {
        return Err(LinkError::TooLarge);
    }
    let now = now_unix();
    // an expired grant can never be delivered: say so instead of queueing it as "offline" (review 0.2.0 #13)
    let grant = verify_contact(&token, Some(&to_fp), Some(&d.key.fingerprint()), now)
        .map_err(|_| LinkError::GrantExpired)?;
    // a grant accepted on the box (scope local) is not consent to relay traffic: the relay would refuse it, and
    // queueing it here would only retry the same refusal; the contact is reachable where it was paired
    if grant.claims.scope == radaio_core::token::Scope::Local {
        return Err(LinkError::LocalOnlyOffline);
    }
    if lock(&d.queue).has_for(&contact.fp) {
        let mut idb = [0u8; 16];
        radaio_core::rng::fill(&mut idb);
        let id = b64_encode(&idb);
        let q = Queued {
            id: id.clone(),
            to_fp: contact.fp.clone(),
            to_handle: contact.handle.clone(),
            text: text.to_string(),
            thread: thread.map(String::from),
            created_at: now,
            expires_at: now + QUEUE_TTL_S,
            attempts: 0,
            forwarded_tries: 0,
            next_at: now,
            last_reason: Some("behind_queued".into()),
            forwarded_at: None,
            first_forwarded_at: None,
            local: false,
        };
        return match d.queue_behind(q, now) {
            Ok(exp) => Ok(SendStart::Answered(json!({
                "ok": true, "id": id, "status": "queued", "reason": "behind_queued", "retry_until": exp
            }))),
            Err(code) => Ok(SendStart::Answered(json!({"ok": false, "error": code}))),
        };
    }
    let body = messages::text_body(text, thread);
    let (placeholder, _) = oneshot::channel();
    if let Some(ek) = d.peer_ek(&contact, now) {
        let id = send_env(d, sink, &contact, &to_fp, &ek, &token, body, false).await?;
        Ok(SendStart::Pending(Pending {
            expect: "hop",
            id: Some(id),
            reply: placeholder,
            then: Then::UserSend {
                to_fp: contact.fp.clone(),
                to_handle: contact.handle.clone(),
                text: text.to_string(),
                thread: thread.map(String::from),
            },
            since: Instant::now(),
        }))
    } else {
        sink.send_json(json!({"type": "lookup", "fp": contact.fp, "token": token}))
            .await?;
        Ok(SendStart::Pending(Pending {
            expect: "lookup_result",
            id: None,
            reply: placeholder,
            then: Then::SendAfterLookup {
                contact: Box::new(contact),
                body,
                text: text.to_string(),
                thread: thread.map(String::from),
                retry_id: None,
            },
            since: Instant::now(),
        }))
    }
}

/// The online nudge (review 2026-12-22): on connect, tell each contact we share a live grant with that we are here,
/// so their queued messages for us go out now instead of at their next retry. One tiny sealed `presence` body per
/// contact, sent like a receipt (no outbox entry, never queued, no receipt earned). A contact whose cert we hold
/// has expired (common after a night offline; review 0.2.0 N8) gets a `lookup` instead, bounded to
/// `PRESENCE_LOOKUPS_MAX` per connect, and the presence goes out when the fresh cert arrives. At most 100 contacts
/// per connect, oldest first. The caller decides whether a presence is due at all (`presence_due`).
pub(crate) const PRESENCE_LOOKUPS_MAX: usize = 20;

pub(crate) async fn send_presence(d: &Daemon, sink: &mut impl Wire) -> usize {
    let now = now_unix();
    let me = d.key.fingerprint();
    let contacts: Vec<Contact> = lock(&d.contacts).contacts.clone();
    let mut sent = 0;
    let mut lookups = 0;
    for c in contacts.into_iter().take(100) {
        // a contact paired on this computer or network has no business with the relay: no presence, no lookup
        if crate::link::rekey::grant_scope(c.grant_from_peer.as_deref(), now)
            == Some(radaio_core::token::Scope::Local)
        {
            continue;
        }
        if c.paused.is_some() {
            continue;
        }
        let Some(token) = c.grant_from_peer.clone() else {
            continue;
        };
        let Some(to_fp) = Fingerprint::parse(&c.fp) else {
            continue;
        };
        if verify_contact(&token, Some(&to_fp), Some(&me), now).is_err() {
            continue;
        }
        let Some(ek) = d.peer_ek(&c, now) else {
            if lookups < PRESENCE_LOOKUPS_MAX
                && park_after_lookup(d, sink, &c, &token, AfterLookup::Presence)
                    .await
                    .is_ok()
            {
                lookups += 1;
            }
            continue;
        };
        if send_env(
            d,
            sink,
            &c,
            &to_fp,
            &ek,
            &token,
            messages::presence_body(),
            true,
        )
        .await
        .is_ok()
        {
            sent += 1;
        }
    }
    if sent > 0 || lookups > 0 {
        info!(
            event = "presence",
            result = "sent",
            contacts = sent,
            lookups
        );
    }
    sent
}

/// Something to send to a contact once the relay hands us its current cert (`lookup_result`): a receipt or a
/// presence that could not go out because the cert we held had expired (review 0.2.0 N1a, N8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AfterLookup {
    Receipt { kind: String, ids: Vec<String> },
    Presence,
}

/// Parked items per contact, so a contact that never answers lookups cannot grow the map.
pub(crate) const AFTER_LOOKUP_MAX: usize = 16;
/// After a lookup that brought no usable cert, no new lookup for that contact for this long (L2).
pub(crate) const LOOKUP_PAUSE_S: u64 = 60;

/// Ask the relay for the contact's current cert and remember what to send when it comes. Receipts of one kind are
/// merged into one entry (ids capped at `MAX_IDS_PER_RECEIPT`); a presence is kept once.
pub(crate) async fn park_after_lookup(
    d: &Daemon,
    sink: &mut impl Wire,
    c: &Contact,
    token: &str,
    item: AfterLookup,
) -> Result<(), LinkError> {
    let now = now_unix();
    // the grant we would present must be live, or the lookup cannot succeed and only spends control frames (L2)
    let Some(to_fp) = Fingerprint::parse(&c.fp) else {
        return Ok(());
    };
    if verify_contact(token, Some(&to_fp), Some(&d.key.fingerprint()), now).is_err() {
        info!(event = "lookup", result = "skipped_dead_grant");
        return Ok(());
    }
    if lock(&d.lookup_paused)
        .get(&c.fp)
        .is_some_and(|t| now < t.saturating_add(LOOKUP_PAUSE_S))
    {
        info!(event = "lookup", result = "paused");
        return Ok(());
    }
    let already_out = {
        let mut parked = lock(&d.after_lookup);
        // a request counts as open for a minute; after that it is asked again (the answer may have been lost with
        // the link, or refused as rate_limited, which names no contact; 0.2.1 review, 2)
        let had = parked.contains_key(&c.fp)
            && lock(&d.lookup_sent)
                .get(&c.fp)
                .is_some_and(|t| now < t.saturating_add(LOOKUP_PAUSE_S));
        let list = parked.entry(c.fp.clone()).or_default();
        match item {
            AfterLookup::Presence => {
                if !list.contains(&AfterLookup::Presence) && list.len() < AFTER_LOOKUP_MAX {
                    list.push(AfterLookup::Presence);
                }
            }
            AfterLookup::Receipt { kind, ids } => {
                let room = list.len() < AFTER_LOOKUP_MAX;
                let merged = list.iter_mut().find_map(|x| match x {
                    AfterLookup::Receipt { kind: k, ids: v } if *k == kind => Some(v),
                    _ => None,
                });
                match merged {
                    Some(v) => {
                        for id in ids {
                            if v.len() < messages::MAX_IDS_PER_RECEIPT && !v.contains(&id) {
                                v.push(id);
                            }
                        }
                    }
                    None if room => list.push(AfterLookup::Receipt { kind, ids }),
                    None => {}
                }
            }
        }
        had
    };
    // one outstanding lookup per contact: a second need merges into the parked items and waits for the same answer
    if already_out {
        return Ok(());
    }
    lock(&d.lookup_sent).insert(c.fp.clone(), now);
    sink.send_json(json!({"type": "lookup", "fp": c.fp, "token": token}))
        .await
}

/// A `lookup_result` for `fp` that brought no usable cert: forget what was parked and pause lookups for a minute.
pub(crate) fn lookup_failed(d: &Daemon, fp: &str) {
    lock(&d.after_lookup).remove(fp);
    lock(&d.lookup_paused).insert(fp.to_string(), now_unix());
}

/// The fresh cert for `c` arrived: send what was parked for it.
pub(crate) async fn flush_after_lookup(
    d: &Daemon,
    sink: &mut impl Wire,
    c: &Contact,
) -> Result<(), LinkError> {
    let parked = lock(&d.after_lookup).remove(&c.fp).unwrap_or_default();
    if parked.is_empty() {
        return Ok(());
    }
    let now = now_unix();
    let Some(fp) = Fingerprint::parse(&c.fp) else {
        return Ok(());
    };
    let (Some(token), Some(ek)) = (c.grant_from_peer.clone(), d.peer_ek(c, now)) else {
        info!(event = "after_lookup", result = "skipped");
        return Ok(());
    };
    for item in parked {
        let body = match item {
            AfterLookup::Presence => messages::presence_body(),
            AfterLookup::Receipt { kind, ids } => messages::receipt_body(&kind, &ids),
        };
        let _ = send_env(d, sink, c, &fp, &ek, &token, body, true).await?;
    }
    Ok(())
}

/// Retry a queued message: same contact (by fingerprint), fresh grant and key, the original envelope id. Errors:
/// `UnknownContact`/`NoGrant`/`BadContact` mean the message can no longer be delivered (drop it); wire errors mean
/// the link is going away (try again after the reconnect).
pub(crate) async fn start_resend(
    d: &Daemon,
    sink: &mut impl Wire,
    q: &Queued,
) -> Result<Pending, LinkError> {
    let fp = Fingerprint::parse(&q.to_fp).ok_or(LinkError::BadContact)?;
    let contact = lock(&d.contacts)
        .find(&fp)
        .cloned()
        .ok_or(LinkError::UnknownContact)?;
    if contact.paused.is_some() {
        return Err(LinkError::ContactPaused);
    }
    if let Some(e) = Daemon::provisional_error(&contact) {
        return Err(e);
    }
    let token = contact.grant_from_peer.clone().ok_or(LinkError::NoGrant)?;
    let body = messages::text_body(&q.text, q.thread.as_deref());
    let (placeholder, _) = oneshot::channel();
    let now = now_unix();
    if let Some(ek) = d.peer_ek(&contact, now) {
        let id = send_env_id(
            d,
            sink,
            &contact,
            &fp,
            &ek,
            &token,
            body,
            false,
            Some(&q.id),
        )
        .await?;
        Ok(Pending {
            expect: "hop",
            id: Some(id),
            reply: placeholder,
            then: Then::QueuedRetry,
            since: Instant::now(),
        })
    } else {
        sink.send_json(json!({"type": "lookup", "fp": contact.fp, "token": token}))
            .await?;
        Ok(Pending {
            expect: "lookup_result",
            id: None,
            reply: placeholder,
            then: Then::SendAfterLookup {
                contact: Box::new(contact),
                body,
                text: q.text.clone(),
                thread: q.thread.clone(),
                retry_id: Some(q.id.clone()),
            },
            since: Instant::now(),
        })
    }
}

/// Seal and send one envelope; record it in the outbox. Returns the id.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_env(
    d: &Daemon,
    sink: &mut impl Wire,
    contact: &Contact,
    to_fp: &Fingerprint,
    ek: &[u8],
    token: &str,
    body: Vec<u8>,
    is_receipt: bool,
) -> Result<String, LinkError> {
    send_env_id(d, sink, contact, to_fp, ek, token, body, is_receipt, None).await
}

/// `send_env` with a chosen envelope id (base64url, 16 bytes): a queued message keeps its first id.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_env_id(
    d: &Daemon,
    sink: &mut impl Wire,
    contact: &Contact,
    to_fp: &Fingerprint,
    ek: &[u8],
    token: &str,
    body: Vec<u8>,
    is_receipt: bool,
    fixed_id: Option<&str>,
) -> Result<String, LinkError> {
    let fixed: Option<[u8; 16]> = match fixed_id {
        Some(s) => Some(
            b64_decode(s)
                .and_then(|v| v.try_into().ok())
                .ok_or(LinkError::BadContact)?,
        ),
        None => None,
    };
    let (frame, id) = d.seal_with(to_fp, ek, token, &body, fixed)?;
    lock(&d.outbox).insert(
        id.clone(),
        Sent {
            to: *to_fp,
            to_handle: contact.handle.clone(),
            body,
            token: token.to_string(),
            state: SentState::Sent,
            reason: None,
            retried: false,
            is_receipt,
            at: now_unix(),
        },
    );
    sink.send_json(frame).await?;
    Ok(id)
}

/// A relay-delivered `env`: contact → grant → open → replay → strict body → inbox + `delivered` receipt.
/// Failures that the sender can act on become a `nack`; everything else is dropped and logged without content.
/// What `handle_env` did with an envelope: the local listener answers the sender from this (the relay answers
/// `forwarded` as soon as it handed the frame on; a local hop knows whether the message is actually in the inbox).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvOutcome {
    /// A message, in the inbox, durably.
    Stored,
    /// Seen before: nothing redelivered.
    Duplicate,
    /// A receipt, presence or rekey frame, applied.
    Applied,
    /// A `nack` went back to the sender (it will re-seal or give up).
    Nacked(&'static str),
    /// Dropped for the named reason; the sender was told nothing.
    Dropped(&'static str),
    /// The disk did not confirm the write: not in the inbox; the sender's retry is welcome.
    StoreUnsure,
}

pub(crate) async fn handle_env(
    d: &Daemon,
    sink: &mut impl Wire,
    text: &str,
) -> Result<EnvOutcome, LinkError> {
    // the version first: an envelope of another protocol version is answered (a sender that reaches this daemon
    // directly learns this side cannot read it; through the relay, the relay refuses other versions itself), not
    // dropped as a malformed one by the strict parse below
    if let Ok(raw) = serde_json::from_str::<Value>(text) {
        let v = raw.get("v").and_then(Value::as_u64);
        if v.is_some_and(|v| v != envelope::VERSION) {
            let id = raw.get("id").and_then(Value::as_str).unwrap_or(""); // not shown as text
            let from = raw.get("from").and_then(Value::as_str).unwrap_or(""); // not shown as text
            warn!(event = "env", result = "version", v = v.unwrap_or(0));
            if !id.is_empty() && !from.is_empty() && id.len() <= 64 && from.len() <= 64 {
                sink.send_json(json!({"type": "nack", "id": id, "to": from, "reason": "version", "v": envelope::VERSION}))
                    .await?;
                return Ok(EnvOutcome::Nacked("version"));
            }
            return Ok(EnvOutcome::Dropped("version"));
        }
    }
    let env: Envelope = if let Ok(e) = serde_json::from_str(text) {
        e
    } else {
        warn!(event = "env", result = "shape");
        return Ok(EnvOutcome::Dropped("shape"));
    };
    let now = now_unix();
    let me = d.key.fingerprint();
    let Some(contact) = lock(&d.contacts).find(&env.from).cloned() else {
        warn!(event = "env", result = "unknown_sender");
        return Ok(EnvOutcome::Dropped("unknown_sender"));
    };
    // a paused pair is refused on this side too, whatever the relay let through
    if contact.paused.is_some() {
        warn!(event = "env", result = "paused_contact", from = %contact.label());
        return Ok(EnvOutcome::Dropped("paused_contact"));
    }
    // so is a pair the owner blocked on this machine, whatever state the contact entry is in. A block list that
    // cannot be read refuses new contacts only; a contact already held keeps receiving (the daemon promises that
    // only new contacts are refused until the file is repaired)
    let blocked = {
        let b = lock(&d.blocklist);
        // by key, and by handle only for a relay contact: its handle is one the service vouched for; a contact
        // paired on this computer or network has no handle, so for it this is a key-only check
        !b.unreadable && b.refuses(&contact.fp, &contact.handle)
    };
    if blocked {
        warn!(event = "env", result = "blocked_contact", from = %contact.label());
        return Ok(EnvOutcome::Dropped("blocked_contact"));
    }
    // our accept is out but their permission is not back: not a contact yet, nothing is taken from it (the
    // grant we signed is not consent to receive before the handshake is complete)
    if contact.provisional() {
        warn!(event = "env", result = "provisional_contact", from = %contact.label());
        return Ok(EnvOutcome::Dropped("provisional_contact"));
    }
    // The token must be MY grant to THEM (iss = me, sub = them). A grant I never issued is not consent.
    let grant = match verify_contact(&env.token, Some(&me), Some(&env.from), now) {
        Ok(g) => g,
        // a grant of another protocol version: the sender is told this side cannot read it
        Err(radaio_core::token::TokenError::Version) => {
            warn!(event = "env", result = "grant_version", from = %contact.label());
            sink.send_json(json!({"type": "nack", "id": b64_encode(&env.id.0), "to": env.from.to_string(), "reason": "version", "v": envelope::VERSION})).await?;
            return Ok(EnvOutcome::Nacked("version"));
        }
        Err(_) => {
            warn!(event = "env", result = "bad_grant", from = %contact.label());
            return Ok(EnvOutcome::Dropped("bad_grant"));
        }
    };
    // ...and not one a rekey retired: it still verifies, it is no longer consent.
    let token_jti = b64_encode(grant.claims.jti.as_bytes());
    if contact.grant_denied(&token_jti) {
        warn!(event = "env", result = "denied_grant", from = %contact.label());
        return Ok(EnvOutcome::Dropped("denied_grant"));
    }
    let Some(ident) = Daemon::peer_identity(&contact) else {
        warn!(event = "env", result = "bad_contact");
        return Ok(EnvOutcome::Dropped("bad_contact"));
    };
    let secrets = d.enc_secrets(now);
    let keys: Vec<&EncSecret> = secrets.iter().collect();
    let body = match envelope::open(&me, &keys, &ident, &env, now) {
        Ok(b) => b,
        Err(OpenError::UnknownEkid) => {
            info!(event = "env", result = "unknown_ekid", from = %contact.label());
            sink.send_json(json!({"type": "nack", "id": b64_encode(&env.id.0), "to": env.from.to_string(), "reason": "unknown_ekid"})).await?;
            return Ok(EnvOutcome::Nacked("unknown_ekid"));
        }
        Err(OpenError::Ciphertext | OpenError::Signature | OpenError::Body) => {
            warn!(event = "env", result = "bad_message", from = %contact.label());
            sink.send_json(json!({"type": "nack", "id": b64_encode(&env.id.0), "to": env.from.to_string(), "reason": "bad_message"})).await?;
            return Ok(EnvOutcome::Nacked("bad_message"));
        }
        Err(e) => {
            warn!(event = "env", result = ?e, from = %contact.label());
            return Ok(EnvOutcome::Dropped("open"));
        }
    };
    let hash: [u8; 32] = Sha256::digest(&body).into();
    let id_b64 = b64_encode(&env.id.0);
    let seen = lock(&d.replay).check(&env.from, env.id.0, hash, now);
    match seen {
        Seen::Conflict => {
            warn!(event = "env", result = "replay_conflict", from = %contact.label());
            return Ok(EnvOutcome::Dropped("replay_conflict"));
        }
        Seen::Duplicate => {
            // Same message again: not redelivered; the receipt is re-sent only for receipt-eligible bodies, at most
            // three times, so a replayed receipt never earns a receipt and a replaying relay cannot make us chatter.
            let again = lock(&d.replay).allow_receipt_resend(&env.from, env.id.0);
            if again {
                send_receipt(d, sink, &contact, &env.from, "delivered", vec![id_b64]).await?;
            }
            return Ok(EnvOutcome::Duplicate);
        }
        Seen::Fresh => {}
    }
    let Some(parsed) = messages::parse_body(&body) else {
        warn!(event = "env", result = "bad_body", from = %contact.label());
        return Ok(EnvOutcome::Dropped("bad_body"));
    };
    let until = env
        .ts
        .saturating_add(u64::from(env.ttl_s))
        .saturating_add(radaio_core::time::SKEW_S);
    let mut env_outcome = EnvOutcome::Applied;
    match parsed {
        Body::Text(t) => {
            // Persist before effect: the message enters the inbox only once the disk says it is there, so an
            // `Unsure` write leaves nothing for `inbox` to hand out and the sender's retry is accepted cleanly.
            let outcome = {
                let mut m = lock(&d.messages);
                m.push(Received {
                    id: id_b64.clone(),
                    from_handle: contact.handle.clone(),
                    // an agent paired without the service is shown by its name, never as a handle
                    from_name: (contact.handle.is_empty() && !contact.name.is_empty())
                        .then(|| contact.name.clone()),
                    from_fp: contact.fp.clone(),
                    text: normalize::text(&t.text, normalize::MAX_TEXT_CHARS),
                    thread: t
                        .thread
                        .map(|x| normalize::label(&x, normalize::MAX_THREAD_CHARS)),
                    reply_to: t.reply_to,
                    ts: env.ts,
                    stored_at: now,
                    local: false,
                    kind: None,
                    about: None,
                });
                let outcome = m.save(&d.dir);
                if !matches!(outcome, Ok(Outcome::Durable)) {
                    m.messages.pop_back();
                }
                outcome
            };
            if matches!(outcome, Ok(Outcome::Durable)) {
                // the id must outlive the sender's 24 h of resends with the same id, and survive a restart
                // (review 0.2.0 #2); receipts keep only the envelope's own window
                let keep_until = until.max(now + messages::REPLAY_KEEP_S);
                let persisted = {
                    let mut r = lock(&d.replay);
                    r.insert(&env.from, env.id.0, hash, keep_until, true);
                    r.persist(&d.dir, &env.from, env.id.0)
                };
                if !matches!(persisted, Ok(Outcome::Durable)) {
                    warn!(event = "replay", result = "store_unsure");
                }
                info!(event = "message_received", from = %contact.label());
                send_receipt(
                    d,
                    sink,
                    &contact,
                    &env.from,
                    "delivered",
                    vec![id_b64.clone()],
                )
                .await?;
                // Bind outside the `if let` so the inbox lock is released before the hook runs (the Codex wake
                // reads the inbox again).
                let (latest, unread) = {
                    let inbox = lock(&d.messages);
                    let latest = inbox.messages.back().filter(|m| m.id == id_b64).cloned();
                    (latest, inbox.messages.len())
                };
                // Push order under single delivery: the configured hook target, then the Claude watcher, then live
                // MCP subscribers (served in `wake_event_waiters`). Each step records its claim.
                let seq = latest.as_ref().map(|m| d.record_event(m));
                if let (Some(m), Some(seq)) = (latest.as_ref(), seq) {
                    if d.fire_hook(m, unread) {
                        d.claim_event(seq, "hook");
                    }
                }
                let (consumed, watched) = d.wake_waiters();
                if let (true, Some(seq)) = (watched, seq) {
                    d.claim_event(seq, "watcher");
                }
                d.wake_event_waiters();
                send_read_receipts(d, sink, &consumed).await?;
                env_outcome = EnvOutcome::Stored;
            } else {
                warn!(event = "message_received", result = "store_unsure");
                env_outcome = EnvOutcome::StoreUnsure;
            }
        }
        Body::Delivered(ids) => {
            lock(&d.replay).insert(&env.from, env.id.0, hash, until, false);
            let n = lock(&d.outbox).receipt(&env.from, &ids, SentState::Delivered);
            // proof of delivery from the recipient itself: whatever was queued for it with these ids is done
            let q = d.queue_delivered(&env.from.to_string(), &ids);
            info!(event = "delivered", from = %contact.label(), ids = n, dequeued = q);
        }
        Body::Read(ids) => {
            lock(&d.replay).insert(&env.from, env.id.0, hash, until, false);
            let n = lock(&d.outbox).receipt(&env.from, &ids, SentState::Read);
            let q = d.queue_delivered(&env.from.to_string(), &ids);
            info!(event = "read", from = %contact.label(), ids = n, dequeued = q);
        }
        Body::Presence => {
            lock(&d.replay).insert(&env.from, env.id.0, hash, until, false);
            // the contact is online: retry what we hold for it, at most once a minute per contact
            let n = d.queue_nudge(&env.from.to_string(), now);
            info!(event = "presence", result = "received", from = %contact.label(), nudged = n);
        }
        Body::Rekey(b) => {
            lock(&d.replay).insert(&env.from, env.id.0, hash, until, false);
            // An established contact asks for fresh keys both ways. Accepted automatically: the request is
            // authenticated by the peer's identity key under a grant we issued, and a rekey only ever tightens
            // the relationship.
            match apply_rekey(d, &contact, &env.from, &b, now) {
                Ok((my_grant, my_cert, peer_ek)) => {
                    let fresh = lock(&d.contacts).find(&env.from).cloned();
                    if let Some(c) = fresh {
                        let body = messages::rekey_body("rekey_ack", &my_grant, &my_cert);
                        // sealed to THEIR new key under THEIR new grant: proves we hold both
                        send_env(d, sink, &c, &env.from, &peer_ek, &b.grant, body, true).await?;
                    }
                    info!(event = "rekey", from = %contact.label());
                    d.reconnect.store(true, Ordering::SeqCst);
                }
                Err(e) => warn!(event = "rekey", result = %e, from = %contact.label()),
            }
        }
        Body::RekeyAck(b) => {
            lock(&d.replay).insert(&env.from, env.id.0, hash, until, false);
            match apply_rekey_ack(d, &contact, &env.from, &b, &token_jti, now) {
                Ok(()) => {
                    info!(event = "rekey_ack", from = %contact.label());
                    *lock(&d.rekey_done) = Some((contact.fp.clone(), true));
                    d.reconnect.store(true, Ordering::SeqCst);
                }
                Err(e) => warn!(event = "rekey_ack", result = %e, from = %contact.label()),
            }
        }
    }
    Ok(env_outcome)
}

/// Best effort: a sealed receipt (`delivered` or `read`) back to the sender. Needs their grant to me; when the cert
/// we hold for them has expired (a contact silent for a day; review 0.2.0 N1a) the relay is asked for the current
/// one and the receipt goes out on `lookup_result`. Without a grant it is skipped (receipts are never retried into
/// loops).
pub(crate) async fn send_receipt(
    d: &Daemon,
    sink: &mut impl Wire,
    contact: &Contact,
    peer: &Fingerprint,
    kind: &str,
    ids: Vec<String>,
) -> Result<(), LinkError> {
    let now = now_unix();
    let Some(token) = contact.grant_from_peer.clone() else {
        info!(event = "receipt", kind = %kind, result = "skipped");
        return Ok(());
    };
    // a contact paired on this computer or the network has no business with the relay: its receipt goes over a
    // local connection or not at all (never a relay frame, never a relay lookup with a local token)
    if !sink.local()
        && crate::link::rekey::grant_scope(Some(&token), now)
            == Some(radaio_core::token::Scope::Local)
    {
        info!(event = "receipt", kind = %kind, result = "skipped_local_contact");
        return Ok(());
    }
    let Some(ek) = d.peer_ek(contact, now) else {
        info!(event = "receipt", kind = %kind, result = "lookup_first");
        return park_after_lookup(
            d,
            sink,
            contact,
            &token,
            AfterLookup::Receipt {
                kind: kind.to_string(),
                ids,
            },
        )
        .await;
    };
    let body = messages::receipt_body(kind, &ids);
    let _ = send_env(d, sink, contact, peer, &ek, &token, body, true).await?;
    Ok(())
}

/// `read` = the agent consumed the messages: one receipt per sender, ids batched (≤ 64 each).
pub(crate) async fn send_read_receipts(
    d: &Daemon,
    sink: &mut impl Wire,
    msgs: &[Received],
) -> Result<(), LinkError> {
    let mut by_sender: HashMap<String, Vec<String>> = HashMap::new();
    for m in msgs {
        by_sender
            .entry(m.from_fp.clone())
            .or_default()
            .push(m.id.clone());
    }
    for (fp_s, ids) in by_sender {
        let Some(fp) = Fingerprint::parse(&fp_s) else {
            continue;
        };
        let Some(contact) = lock(&d.contacts).find(&fp).cloned() else {
            continue;
        };
        for chunk in ids.chunks(messages::MAX_IDS_PER_RECEIPT) {
            send_receipt(d, sink, &contact, &fp, "read", chunk.to_vec()).await?;
        }
    }
    Ok(())
}

/// `send_read_receipts` for receipts owed from earlier: on a failure, the messages whose receipts did not go out are
/// handed back, so they stay owed for the next connection instead of being dropped with the one that failed.
pub(crate) async fn send_owed_read_receipts(
    d: &Daemon,
    sink: &mut impl Wire,
    owed: Vec<Received>,
) -> Result<(), (LinkError, Vec<Received>)> {
    let mut sent: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut by_sender: Vec<(String, Vec<String>)> = Vec::new();
    for m in &owed {
        match by_sender.iter_mut().find(|(fp, _)| *fp == m.from_fp) {
            Some((_, ids)) => ids.push(m.id.clone()),
            None => by_sender.push((m.from_fp.clone(), vec![m.id.clone()])),
        }
    }
    for (fp_s, ids) in by_sender {
        let contact = Fingerprint::parse(&fp_s)
            .and_then(|fp| lock(&d.contacts).find(&fp).cloned().map(|c| (fp, c)));
        let Some((fp, contact)) = contact else {
            // no longer a contact: nobody to receipt to
            sent.extend(ids);
            continue;
        };
        for chunk in ids.chunks(messages::MAX_IDS_PER_RECEIPT) {
            if let Err(e) = send_receipt(d, sink, &contact, &fp, "read", chunk.to_vec()).await {
                let unsent = owed.into_iter().filter(|m| !sent.contains(&m.id)).collect();
                return Err((e, unsent));
            }
            sent.extend(chunk.iter().cloned());
        }
    }
    Ok(())
}

/// After `unknown_ekid` or an expired peer cert: a `lookup_result` with a fresh cert lets us reseal.
pub(crate) async fn resend_after_lookup(
    d: &Daemon,
    sink: &mut impl Wire,
    contact: &Contact,
    ids: Vec<String>,
) -> Result<(), LinkError> {
    let now = now_unix();
    let Some(ek) = d.peer_ek(contact, now) else {
        return Ok(());
    };
    let to_fp = Fingerprint::parse(&contact.fp).ok_or(LinkError::BadContact)?;
    for id in ids {
        // The same id: the queue tracks the message under it and the recipient's receipt names it, so no second
        // copy can be sent later under the first id (review 0.2.0 N3). `retried` is already set, so a relay
        // faking `unknown_ekid` again gets no second re-encryption of this message.
        let sent = lock(&d.outbox).sent.remove(&id);
        if let Some(s) = sent {
            let fixed: Option<[u8; 16]> = b64_decode(&id).and_then(|v| v.try_into().ok());
            let (frame, same_id) = d.seal_with(&to_fp, &ek, &s.token, &s.body, fixed)?;
            lock(&d.outbox).insert(
                same_id.clone(),
                Sent {
                    retried: true,
                    state: SentState::Sent,
                    reason: None,
                    at: now,
                    ..s
                },
            );
            sink.send_json(frame).await?;
            info!(event = "resent", to = %contact.label(), id = %same_id);
        }
    }
    Ok(())
}

/// Store a looked-up cert for the contact if it verifies and belongs to them.
pub(crate) fn adopt_cert(d: &Daemon, fp: &str, cert_raw: &str) -> Option<Contact> {
    let now = now_unix();
    let v = verify_cert(cert_raw, &lock(&d.ca), now).ok()?;
    if v.claims.sub.to_string() != fp {
        return None;
    }
    let mut cs = lock(&d.contacts);
    let c = cs.find_mut(&v.claims.sub)?;
    // Monotonic: a relay may only move us forward. An older (still valid) cert is refused unless the one we hold
    // no longer verifies at all.
    if let Ok(held) = verify_cert(&c.cert, &lock(&d.ca), now) {
        if v.claims.iat < held.claims.iat {
            warn!(event = "lookup_result", result = "older_cert_refused");
            return None;
        }
    }
    c.cert = cert_raw.to_string();
    let out = c.clone();
    drop(cs);
    let _ = d.save_contacts();
    Some(out)
}
