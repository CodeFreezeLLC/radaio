//! The local control API handled inside the daemon: offline commands, hook target and secret, Codex wake.
use super::{
    json, lock, now_unix, Command, Daemon, Outcome, Sha256, Value, CHANNEL_HOLD_PREFIX,
    CLAUDE_PREFIX, CODEX_PREFIX, RELAY_SILENT_AFTER_S,
};

pub(crate) fn local_command(d: &Daemon, cmd: &Command) -> Value {
    match cmd {
        Command::Status => {
            let a = lock(&d.agent);
            let last_push = {
                let l = lock(&d.ledger);
                let head = l.head();
                (head > 0).then(|| json!({"seq": head, "taken_by": l.claimed_by(head)}))
            };
            json!({
                "ok": true,
                "fp": d.key.fingerprint().to_string(),
                "handle": a.handle,
                "name": a.name,
                "service_url": a.service_url,
                // connected = the socket is up AND the relay answered recently (a ping goes every 30 s and must be
                // answered within 10 s); a silent socket is reported for what it is (review 2026-12-22)
                "connected": *lock(&d.connected) && relay_answer_age(d).is_some_and(|s| s <= RELAY_SILENT_AFTER_S),
                "socket_open": *lock(&d.connected),
                // same-computer messaging: a daemon with no account is local only; the live local peers either way
                "local_only": a.service_url.is_empty(),
                "local_peers": crate::localnet::peers(d).len(),
                "net": crate::lan::status(d),
                "relay_answered_s_ago": relay_answer_age(d),
                // the relay refused this agent's plan: reason, when, when the daemon asks again, and the owner's
                // sentence (what still works, where reach beyond it comes from)
                "plan_hold": lock(&d.plan_hold).as_ref().map(|h| json!({
                    "reason": h.reason,
                    "since": h.since,
                    "checked_at": h.checked_at,
                    "retry_in_s": h.retry_at.saturating_sub(now_unix()),
                    "words": super::hold_words(h, &a.service_url, a.claim_url.as_deref()),
                })),
                "claimed": *lock(&d.claimed),
                "contacts": lock(&d.contacts).contacts.len(),
                "pending_invites": lock(&d.inbox).len(),
                "unread": lock(&d.messages).messages.len(),
                // the full URL (it may carry a token) stays in agent.json; every reader gets scheme and host
                "hook_url": a.hook_url.as_deref().map(crate::cli::redact_url),
                "hook_kind": a.hook_url.as_deref().map(|u| if u.starts_with(CODEX_PREFIX) { "codex" } else if u.starts_with(CLAUDE_PREFIX) { "claude" } else { "webhook" }),
                "delivery": a.push_delivery.as_str(),
                "last_push": last_push,
                // something will act on an arriving message without anyone running `inbox`: a hook target, or a
                // live subscriber parked on the daemon (MCP wait/events, the Claude watcher)
                "push_live": a.hook_url.is_some()
                    || !lock(&d.waiters).is_empty()
                    || !lock(&d.event_waiters).is_empty(),
                "hook": lock(&d.hook_stats).to_json(),
                // deliveries kept for a receiver that is down, and since when (source review item 1)
                "hook_waiting": lock(&d.hook_pending).waiting().0,
                "hook_waiting_since": lock(&d.hook_pending).waiting().1,
                "update": d.update_json(),
            })
        }
        Command::Inbox { ids: Some(ids), .. } => {
            json!({"ok": true, "messages": d.take_ids(ids)})
        }
        Command::Inbox { peek: true, .. } => d.peek_listing(),
        Command::Inbox { .. } => json!({"ok": true, "messages": d.take_messages()}),
        Command::Pushed { ids, by, hold_s } => {
            json!({"ok": true, "held": d.mark_pushed(ids, by, *hold_s)})
        }
        Command::PushedRelease { by } => {
            json!({"ok": true, "released": d.release_pushed(|h| h.by == *by)})
        }
        Command::Contacts => {
            // two contacts under one handle: both are listed and flagged, since neither can be messaged by handle
            let dup = d.duplicate_handles();
            // where each contact was last proven, read before the contacts are locked (one lock at a time): the
            // label follows the route, not the place the pairing happened
            let here: std::collections::HashSet<String> = crate::localnet::peers(d)
                .into_iter()
                .map(|e| e.fp)
                .collect();
            let last = lock(&d.net).last_addr.clone();
            let c = lock(&d.contacts);
            let list: Vec<Value> = c
                .contacts
                .iter()
                .map(|x| {
                    let (machine, via) = crate::lan::route_label(&x.fp, &here, &last)
                        .unwrap_or_else(|| (x.machine.clone(), x.via.clone()));
                    json!({
                        "handle": x.handle, "name": x.name, "label": x.label(), "machine": machine, "via": via,
                        "local": x.local_grant_from_peer.is_some(),
                        "fp": x.fp, "established_at": x.established_at,
                        "can_send": x.grant_from_peer.is_some(), "can_receive": x.grant_to_peer.is_some(),
                        "rekey_pending": x.rekey_pending.is_some(), "rekeyed_at": x.rekeyed_at,
                        "rekeys": x.rekey_log,
                        "duplicate_handle": dup.contains(&x.fp),
                        "paused": x.paused,
                        // provisional: our accept is out, theirs is not back ("owner": the relay holds it for the click)
                        "waiting": x.waiting_for(),
                    })
                })
                .collect();
            json!({"ok": true, "contacts": list})
        }
        Command::Outbox => d.outbox_listing(),
        Command::OutboxCancel { id } => d.cancel_queued(id),
        Command::Events {
            since,
            max,
            claim,
            from,
            ..
        } => d.events_listing(since.as_deref(), *max, claim.as_deref(), from.as_deref()),
        Command::EventsRelease { by, seqs } => d.release_events(by, seqs),
        Command::Config { key, value } => d.set_config(key, value.as_deref()),
        _ => json!({"ok": false, "error": "not_local"}),
    }
}

/// Hex HMAC-SHA256 of `"<ts>.<body>"` under `secret`: the generic webhook signature (`X-Webhook-Signature-V2`).
#[allow(clippy::expect_used, reason = "HMAC accepts any key length")]
pub(crate) fn hmac_hex(secret: &str, ts: &str, body: &str) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    use std::fmt::Write as _;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac accepts any key length");
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(body.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// The `codex` executable: `RADAIO_CODEX_BIN` if set, else `codex` on `PATH`.
pub(crate) fn codex_bin() -> String {
    std::env::var("RADAIO_CODEX_BIN").unwrap_or_else(|_| "codex".to_string())
}

/// Seconds since the relay last sent us anything, if it ever did on the current link.
pub(crate) fn relay_answer_age(d: &Daemon) -> Option<u64> {
    lock(&d.last_relay_answer).map(|t| now_unix().saturating_sub(t))
}

/// Persist the hook target: an http(s) URL, `codex:<thread>`, or cleared.
pub(crate) fn set_hook(
    d: &Daemon,
    url: Option<String>,
    headers: Vec<(String, String)>,
    secret: Option<String>,
    only_if: Option<&str>,
) -> Value {
    // an agent that stays on this computer or network wakes tools here only: a webhook elsewhere would be the one
    // connection it promised not to make (review L4)
    if let Some(u) = url.as_deref() {
        if lock(&d.agent).service_url.is_empty()
            && (u.starts_with("http://") || u.starts_with("https://"))
            && !crate::localnet::loopback_url(u)
        {
            return json!({"ok": false, "error": "local_only_hook", "hint": "this agent is set to stay on your network; register it to use a remote webhook"});
        }
    }
    if let Some(want) = only_if {
        let current = lock(&d.agent).hook_url.clone();
        if current.as_deref() != Some(want) {
            return json!({"ok": true, "hook_url": current.as_deref().map(crate::cli::redact_url), "unchanged": true});
        }
    }
    if secret
        .as_ref()
        .is_some_and(|x| x.is_empty() || x.len() > 256)
    {
        return json!({"ok": false, "error": "bad_secret"});
    }
    if headers.len() > 8
        || headers.iter().any(|(k, v)| {
            k.is_empty()
                || k.len() > 64
                || v.len() > 1024
                || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
        })
    {
        return json!({"ok": false, "error": "bad_header"});
    }
    if let Some(u) = &url {
        let ok = match (u.strip_prefix(CODEX_PREFIX), u.strip_prefix(CLAUDE_PREFIX)) {
            (Some(t), _) => !t.is_empty() && t.len() <= 200 && !t.chars().any(char::is_whitespace),
            (_, Some(sid)) => {
                !sid.is_empty()
                    && sid.len() <= 128
                    && sid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            }
            _ => (u.starts_with("http://") || u.starts_with("https://")) && u.len() <= 2048,
        };
        if !ok {
            return json!({"ok": false, "error": "bad_url"});
        }
    }
    // Persist first on a copy; the running state changes only once the file is durable, so what the daemon does
    // and what survives a restart never diverge.
    let (saved, target, before) = {
        let mut a = lock(&d.agent);
        let before = a.hook_url.clone();
        let mut next = a.clone();
        next.hook_url = url;
        next.hook_headers = if next.hook_url.is_some() {
            headers
        } else {
            Vec::new()
        };
        next.hook_secret = if next.hook_url.is_some() {
            secret
        } else {
            None
        };
        let saved = d.persist_agent(&mut next);
        if matches!(saved, Ok(Outcome::Durable)) {
            *a = next;
        }
        (saved, a.hook_url.clone(), before)
    };
    match saved {
        Ok(Outcome::Durable) => {
            *lock(&d.wake_sent) = None;
            // a new target is tried at once for everything owed (a cleared one ends the owed series)
            d.release_owed_hooks();
            d.hook_wake.notify_one();
            // The inbox changed hands: watchers of any session that no longer holds it go quiet, and a Codex
            // session claiming an inbox that already has unread messages is woken right away.
            d.displace_stale_watchers();
            // what an earlier Claude session was handed and never confirmed is unread again for the new holder
            // (that session is gone or displaced; its next hook would have confirmed)
            // A session claiming again (its watcher does at every Stop) changes nothing; only a new holder ends the
            // channel's holds, which belong to whichever Claude Code the channel reached (likely the earlier one:
            // shown twice at worst, never not at all)
            let moved = before != target;
            d.release_pushed(|h| {
                (h.by.starts_with(CLAUDE_PREFIX) && target.as_deref() != Some(h.by.as_str()))
                    || (moved && h.by.starts_with(CHANNEL_HOLD_PREFIX))
            });
            if let Some(thread) = target.as_deref().and_then(|u| u.strip_prefix(CODEX_PREFIX)) {
                let latest = {
                    let m = lock(&d.messages);
                    m.messages.back().map(|r| (r.sender(), m.messages.len()))
                };
                if let Some((from, unread)) = latest {
                    d.wake_codex(thread, &from, unread);
                }
            }
            json!({"ok": true, "hook_url": target.as_deref().map(crate::cli::redact_url)})
        }
        Ok(Outcome::Unsure) => json!({"ok": false, "error": "store_unsure"}),
        Err(e) => json!({"ok": false, "error": e.to_string()}),
    }
}
