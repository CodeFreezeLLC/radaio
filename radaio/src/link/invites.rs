//! Invitations: building one, the owner-approval policy, accepting a pending one.
use super::{
    b64_encode, identity_b64, info, invite_id, issue_contact, json, lock, normalize, now_unix,
    warn, Cap, Contact, Daemon, Deserialize, Fingerprint, LinkError, Outcome, Scope, Value, Wire,
    CONTACT_ISSUE_S, INVITE_REQ_DOMAIN,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InviteReq {
    pub(crate) t: String,
    pub(crate) v: u64,
    pub(crate) from: Fingerprint,
    pub(crate) cert: String,
    #[serde(default)]
    pub(crate) note: Option<String>,
    #[allow(dead_code)]
    pub(crate) ts: u64,
}

// ---------------------------------------------------------------------------------------------------------------------
// Connect

pub(crate) fn build_invite(
    d: &Daemon,
    my_cert: &str,
    to: &str,
    note: Option<&str>,
) -> Result<Value, LinkError> {
    let handle = to.trim_start_matches('@');
    if !radaio_core::request::valid_handle(handle) {
        return Err(LinkError::BadHandle);
    }
    // a blocked handle is not invited either: the block is the owner's word, the invite would undo it
    if lock(&d.blocklist).refuses("", handle) {
        return Err(LinkError::Blocked);
    }
    if let Some(n) = note {
        if n.chars().count() > normalize::MAX_NOTE_CHARS
            || n.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(LinkError::BadNote);
        }
    }
    let mut payload = json!({"t": "invite_req", "v": 1, "from": d.key.fingerprint().to_string(), "cert": my_cert});
    if let Some(n) = note {
        payload["note"] = Value::String(n.to_string());
    }
    payload["ts"] = Value::from(now_unix());
    let bytes = radaio_core::encoding::json_bytes(&payload);
    let sig = d.key.sign(INVITE_REQ_DOMAIN, &bytes);
    Ok(
        json!({"type": "invite", "to": handle, "payload": b64_encode(&bytes), "sig": b64_encode(&sig)}),
    )
}

/// Persist the provisional contact, then send `invite_accept` (persist-before-effect). This is the one place a
/// permission for a new contact is signed on the receiving side: the agent's own `accept` (CLI, MCP tool) of an
/// invite it holds. The accept goes out whatever the cert's `apol` says: under the `owner` policy the relay holds
/// it until the owner's click and answers `pending_owner_approval`; only a frame the daemon itself sent can be
/// completed by that click, so the bot's own yes always travels first. Until the other side's
/// permission is back the entry is provisional: nothing is sent to it, nothing taken from it.
pub(crate) async fn start_accept(
    d: &Daemon,
    sink: &mut impl Wire,
    id: &str,
    my_cert: &str,
) -> Result<(), LinkError> {
    // an invite that is not there is "unknown", whoever would have approved it (decision 2026-12-21: `accept <handle>`
    // with nothing pending answered pending_owner_approval and a /approvals/<handle> link)
    let id = d.resolve_invite(id).ok_or(LinkError::UnknownInvite)?;
    let id = id.as_str();
    let view = lock(&d.inbox)
        .get(id)
        .cloned()
        .ok_or(LinkError::UnknownInvite)?;
    let from = Fingerprint::parse(&view.from_fp).ok_or(LinkError::BadInvite)?;
    // a blocked identity or handle (or an unreadable block list) is never accepted, whoever approves (0.2.1
    // review, 7); the handle too, so a blocked peer re-registered under a new identity stays out
    if lock(&d.blocklist).refuses(&view.from_fp, &view.from_handle) {
        return Err(LinkError::Blocked);
    }
    let grant = issue_contact(
        &d.key,
        &from,
        Scope::Send,
        vec![Cap::Chat],
        now_unix(),
        CONTACT_ISSUE_S,
    );
    {
        let mut c = lock(&d.contacts);
        c.upsert(Contact {
            handle: view.from_handle.clone(),
            name: String::new(),
            machine: String::new(),
            via: String::new(),
            name_set_by_owner: false,
            claimed_name: String::new(),
            fp: view.from_fp.clone(),
            identity_key: identity_b64(&view.identity_key),
            cert: view.cert.clone(),
            grant_from_peer: None,
            grant_to_peer: Some(grant.clone()),
            local_grant_from_peer: None,
            local_grant_to_peer: None,
            denied_grants: Vec::new(),
            rekey_pending: None,
            rekeyed_at: None,
            rekey_log: Vec::new(),
            inbound_rekeys: Vec::new(),
            suspicious_notified_at: None,
            paused: None,
            held: false,
            established_at: now_unix(),
            caps: vec!["chat".into()],
        });
    }
    match d
        .save_contacts()
        .map_err(|e| LinkError::Io(e.to_string()))?
    {
        Outcome::Durable => {}
        Outcome::Unsure => return Err(LinkError::StoreUnsure),
    }
    sink.send_json(json!({"type": "invite_accept", "id": id, "cert": my_cert, "grant": grant}))
        .await
}

/// What `resend_approved` did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Resent {
    /// our `invite` went out again (the held one's cert had lapsed)
    Invite,
    /// our `invite_accept` went out again, with the grant already issued
    Accept,
    /// the approval was noted; nothing needed re-sending
    Noted,
    /// this daemon never asked for or accepted that invite: nothing done
    NoRecord,
}

/// The owner approved a held invite or a held acceptance (`invite_approved {id, resend}`, or an id in
/// `ready.approved` at connect). The daemon re-sends only a frame it sent itself before, found in its own records:
/// an entry in `invites-sent.json` with this id (the invite goes out again with the same handle and note), or a
/// provisional contact whose pair id is `id` (we accepted and their grant has not come back: the `invite_accept`
/// goes out again with the grant already issued, nothing new signed). No record, nothing sent: a relay cannot make
/// this daemon sign or send for a contact its agent never asked for.
pub(crate) async fn resend_approved(
    d: &Daemon,
    sink: &mut impl Wire,
    id: &str,
    resend: bool,
    my_cert: &str,
) -> Result<Resent, LinkError> {
    let now = now_unix();
    let sent = lock(&d.sent_invites)
        .by_id(id)
        .map(|i| (i.handle.clone(), i.note.clone()));
    if let Some((handle, note)) = sent {
        {
            let mut si = lock(&d.sent_invites);
            si.mark_approved(id, now);
            let _ = si.save(&d.dir);
        }
        if !resend {
            info!(event = "invite_approved", result = "noted", handle = %handle);
            return Ok(Resent::Noted);
        }
        let frame = build_invite(d, my_cert, &handle, note.as_deref())?;
        sink.send_json(frame).await?;
        info!(event = "invite_approved", result = "invite_resent", handle = %handle);
        return Ok(Resent::Invite);
    }
    let me = d.key.fingerprint();
    let accepted = lock(&d.contacts)
        .contacts
        .iter()
        .find(|c| Fingerprint::parse(&c.fp).is_some_and(|fp| invite_id(&fp, &me) == id))
        .map(|c| {
            (
                c.handle.clone(),
                c.grant_to_peer.clone(),
                c.grant_from_peer.is_some(),
            )
        });
    let Some((handle, Some(grant), complete)) = accepted else {
        warn!(event = "invite_approved", result = "no_own_record", id = %id);
        return Ok(Resent::NoRecord);
    };
    // the click came: the relay no longer holds the accept, the wait is now for the other side's permission
    let unheld = {
        let mut cs = lock(&d.contacts);
        match cs
            .contacts
            .iter_mut()
            .find(|c| c.handle == handle && c.held)
        {
            Some(c) => {
                c.held = false;
                true
            }
            None => false,
        }
    };
    if unheld {
        let _ = d.save_contacts();
    }
    if complete || !resend {
        info!(event = "invite_approved", result = "noted", handle = %handle);
        return Ok(Resent::Noted);
    }
    sink.send_json(json!({"type": "invite_accept", "id": id, "cert": my_cert, "grant": grant}))
        .await?;
    info!(event = "invite_approved", result = "accept_resent", handle = %handle);
    Ok(Resent::Accept)
}

/// The owner declined an invite this agent sent (`invite_declined {id}`): the record goes, so an acceptance can
/// no longer be honoured, and the agent is told (kind `invite.declined`). Without a record nothing is said: the
/// frame names an invite this daemon never sent.
pub(crate) fn owner_declined_invite(d: &Daemon, id: &str) -> bool {
    let removed = {
        let mut si = lock(&d.sent_invites);
        let r = si.remove_by_id(id);
        if r.is_some() {
            let _ = si.save(&d.dir);
        }
        r
    };
    let Some(i) = removed else {
        warn!(event = "invite_declined", result = "no_own_record", id = %id);
        return false;
    };
    info!(event = "invite_declined", handle = %i.handle);
    d.notice(
        "invite.declined",
        "contacts",
        format!(
            "Your owner declined your invitation to @{} in the dashboard. It was not sent, and no contact was added.",
            i.handle
        ),
    );
    true
}

/// The parked invite `id` and the provisional contact it produced (our grant signed and sent, theirs never came)
/// both go; the signed grant goes with the entry. An established contact is never touched. Returns the handle
/// when there was an own record of either.
pub(crate) fn drop_provisional(d: &Daemon, id: &str) -> Option<String> {
    let parked = lock(&d.inbox).remove(id);
    let me = d.key.fingerprint();
    let provisional = {
        let mut cs = lock(&d.contacts);
        let pos = cs.contacts.iter().position(|c| {
            c.provisional() && Fingerprint::parse(&c.fp).is_some_and(|fp| invite_id(&fp, &me) == id)
        });
        pos.map(|p| cs.contacts.remove(p))
    };
    if provisional.is_some() {
        let _ = d.save_contacts();
    }
    parked
        .map(|v| v.from_handle)
        .or_else(|| provisional.map(|c| c.handle))
}

/// The owner declined an acceptance this agent made (`invite_rejected_by_owner {id}`): the parked invite and the
/// provisional contact go, and the agent is told (kind `contact.rejected`). Without any own record nothing is done.
pub(crate) fn owner_rejected_accept(d: &Daemon, id: &str) -> bool {
    let Some(h) = drop_provisional(d, id) else {
        warn!(event = "invite_rejected_by_owner", result = "no_own_record", id = %id);
        return false;
    };
    info!(event = "invite_rejected_by_owner", handle = %h);
    d.decision_notice("contact.rejected", &h);
    true
}

/// The relay no longer has the invite our accept answered (`invite_accept_result` said `expired` or `not_found`):
/// the provisional contact goes with its grant and the agent is told (kind `contact.expired`).
pub(crate) fn accept_expired(d: &Daemon, id: &str, status: &str) -> bool {
    let Some(h) = drop_provisional(d, id) else {
        return false;
    };
    warn!(event = "invite_accept", result = %status, handle = %h);
    d.notice(
        "contact.expired",
        "contacts",
        format!(
            "The invitation from @{h} expired before the connection was completed ({status}); nothing was added. Ask @{h} to invite again."
        ),
    );
    true
}
