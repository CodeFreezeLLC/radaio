//! The relay link: WebSocket connect + authentication, the steady-state loop, every inbound frame, reconnect and backoff.
use super::{
    accept_expired, adopt_cert, b64_decode, b64_encode, build_invite, certs, debug,
    flush_after_lookup, grant_identity, handle_env, handle_owner_op, identity_b64, info, invite_id,
    issue_contact, json, local_command, lock, lookup_failed, mpsc, normalize, now_unix,
    owner_declined_invite, owner_rejected_accept, resend_after_lookup, resend_approved,
    send_env_id, send_presence, send_read_receipts, set_hook, sign_auth, start_accept, start_rekey,
    start_resend, start_send, state, timeout, verify_cert, verify_contact, warn, Answer, Cap,
    Clock, Command, CommandReply, Contact, Daemon, Deserialize, Digest, Duration, Fingerprint,
    Future, IdentityKey, IdentityPublic, Instant, InviteView, LinkError, Message, Ordering,
    Outcome, Pending, Queued, Scope, SendStart, SentState, Serialize, Sha256, Sink, SinkExt,
    Stream, StreamExt, Then, Value, Waiter, AUTH_TIMEOUT, CLAUDE_PREFIX, CONTACT_ISSUE_S,
    INBOX_WAIT, PING_EVERY, PONG_WITHIN, QUEUE_AWAIT_DELIVERED_S, QUEUE_DROP_REASONS, QUEUE_TTL_S,
    RELAY_REPLY_TIMEOUT,
};

#[derive(Debug, Deserialize)]
pub(crate) struct Challenge {
    #[serde(rename = "type")]
    pub(crate) t: String,
    pub(crate) relay_id: String,
    pub(crate) nonce: String,
}

#[derive(Serialize)]
pub(crate) struct AuthFrame<'a> {
    #[serde(rename = "type")]
    pub(crate) t: &'static str,
    pub(crate) cert: &'a str,
    pub(crate) client_nonce: String,
    pub(crate) sig: String,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Ready {
    #[serde(rename = "type")]
    pub t: String,
    pub fp: String,
    pub cert_exp: u64,
    pub status: String,
    pub proto: Vec<String>,
    /// Invite ids the owner approved while this daemon was away: each is re-sent as `invite_approved` would have
    /// it, if the own record says this daemon asked or accepted.
    #[serde(default)]
    pub approved: Vec<String>,
    /// Peers marked removed or blocked against this agent: paused before the link counts as connected.
    #[serde(default)]
    pub removals: Vec<String>,
}

pub(crate) fn ws_url(service_url: &str) -> String {
    let base = service_url.trim_end_matches('/');
    let ws = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base.to_string()
    };
    format!("{ws}/v1/ws")
}

/// Connect and authenticate. Returns the split socket, the ready frame, the relay id, and any frames the relay
/// pushed right after `ready` (pending invites, acceptances, acks).
pub(crate) async fn connect(
    url: &str,
    key: &IdentityKey,
    cert: &str,
    pinned_relay_id: Option<&str>,
) -> Result<(Sink, Stream, Ready, String), LinkError> {
    // the shared TLS configuration (crate::tls): one root store for the socket and the REST client
    let (ws, _resp) = tokio_tungstenite::connect_async_tls_with_config(
        url,
        None,
        false,
        Some(tokio_tungstenite::Connector::Rustls(
            crate::tls::client_config(),
        )),
    )
    .await
    .map_err(|e| LinkError::Connect(e.to_string()))?;
    let (mut sink, mut stream) = ws.split();

    let challenge: Challenge = match timeout(AUTH_TIMEOUT, stream.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => {
            serde_json::from_str(&t).map_err(|_| LinkError::Protocol("bad challenge"))?
        }
        Ok(Some(Ok(Message::Close(f)))) => return Err(closed(f)),
        Ok(_) => return Err(LinkError::Protocol("expected challenge")),
        Err(_) => return Err(LinkError::Timeout),
    };
    if challenge.t != "challenge" {
        return Err(LinkError::Protocol("expected challenge"));
    }
    if let Some(p) = pinned_relay_id {
        if p != challenge.relay_id {
            return Err(LinkError::RelayIdMismatch {
                pinned: p.to_string(),
                offered: challenge.relay_id,
            });
        }
    }
    let server_nonce: [u8; 32] = b64_decode(&challenge.nonce)
        .and_then(|v| v.try_into().ok())
        .ok_or(LinkError::Protocol("bad nonce"))?;

    let mut client_nonce = [0u8; 32];
    radaio_core::rng::fill(&mut client_nonce);
    let cert_hash: [u8; 32] = Sha256::digest(cert.as_bytes()).into();
    let sig = sign_auth(
        key,
        &challenge.relay_id,
        &server_nonce,
        &client_nonce,
        &cert_hash,
    )
    .ok_or(LinkError::Protocol("relay id too long"))?;
    let auth = AuthFrame {
        t: "auth",
        cert,
        client_nonce: b64_encode(&client_nonce),
        sig: b64_encode(&sig),
    };
    sink.send(Message::Text(
        radaio_core::encoding::json_string(&auth).into(),
    ))
    .await
    .map_err(|e| LinkError::Connect(e.to_string()))?;

    let ready: Ready = match timeout(AUTH_TIMEOUT, stream.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => {
            serde_json::from_str(&t).map_err(|_| LinkError::Protocol("bad ready"))?
        }
        Ok(Some(Ok(Message::Close(f)))) => return Err(closed(f)),
        Ok(_) => return Err(LinkError::Protocol("expected ready")),
        Err(_) => return Err(LinkError::Timeout),
    };
    if ready.t != "ready" {
        return Err(LinkError::Protocol("expected ready"));
    }
    info!(event = "relay_connected", status = %ready.status, cert_exp = ready.cert_exp);
    Ok((sink, stream, ready, challenge.relay_id))
}

// ---------------------------------------------------------------------------------------------------------------------
// The long-running link

/// What a connection ended with; the outer loop decides what to do.
#[derive(Debug)]
pub(crate) enum Ended {
    Displaced,
    CertExpired,
    Revoked,
    /// Free window over or quota used (unclaimed), or billing lapsed (claimed): claim or pay, then reconnect.
    Locked,
    /// Unclaimed for 7 days: the agent is gone; register again.
    Expired,
    /// The owner's plan does not include the relay (`plan_free`, `plan_lapsed`) or the unclaimed agent's first
    /// day is over (`claim_needed`): the agent keeps working on this computer and the network and asks again
    /// later.
    Plan(String),
    Other(String),
}

/// How long a plan hold waits before the daemon asks the relay again on its own (plus up to `PLAN_RETRY_JITTER`).
pub(crate) const PLAN_RETRY: Duration = Duration::from_secs(3600);
/// Spread over the hourly retries, so the Free daemons of a deploy do not all knock in the same minute.
pub(crate) const PLAN_RETRY_JITTER: Duration = Duration::from_secs(600);

/// The hour plus a random share of the jitter.
pub(crate) fn plan_retry_wait() -> Duration {
    let mut r = [0u8; 2];
    radaio_core::rng::fill(&mut r);
    let extra =
        (u64::from(u16::from_le_bytes(r)) * PLAN_RETRY_JITTER.as_secs()) / u64::from(u16::MAX);
    PLAN_RETRY + Duration::from_secs(extra)
}

/// Close 4010: this daemon is too old for the relay. The daemon holds like a plan hold and says what to run, in
/// its own compiled-in words: nothing in the close (its reason text included) chooses a word, a version or a
/// command shown to a human or an agent. Which version is current comes from the daily update check only.
pub(crate) const CLOSE_UPGRADE_REQUIRED: u16 = 4010;

/// The reason a hold starts with: a 4007's as the relay said it (kept to a code by `plan_reason`); a 4010's always
/// `upgrade_required`, whatever its reason text says.
pub(crate) fn hold_reason(code: u16, reason: &str) -> String {
    if code == CLOSE_UPGRADE_REQUIRED {
        "upgrade_required".to_string()
    } else {
        reason.to_string()
    }
}

/// The relay's reason on a hold close: a word the protocol defines, else the reason as a code (`^[a-z0-9_]{1,32}$`,
/// anything else `relay_error`), which is shown only as "the relay refused this agent (code …)", never with the
/// words of a plan state it does not name.
pub(crate) fn plan_reason(reason: &str) -> String {
    match reason.trim() {
        r @ ("plan_free" | "plan_lapsed" | "claim_needed" | "gone" | "upgrade_required") => {
            r.to_string()
        }
        r => crate::untrusted::shown(crate::untrusted::Kind::RelayCode, r),
    }
}

/// Messages kept locally (while the relay was out of reach) for contacts the relay also carries: the relay takes
/// them, all of a contact's at once so their order holds, and due now (the relay is here). A contact with a message
/// the local worker is sending right now is left alone: one id is never on two paths at once; the worker hands it
/// over when its attempt ends.
pub(crate) fn hand_local_to_relay(d: &Daemon) {
    let (contacts, busy) = {
        let q = lock(&d.queue);
        let busy: std::collections::HashSet<String> = q
            .items
            .iter()
            .filter(|i| q.sending_local.contains(&i.id))
            .map(|i| i.to_fp.clone())
            .collect();
        (q.local_contacts(), busy)
    };
    let carried: Vec<String> = contacts
        .into_iter()
        .filter(|fp| !busy.contains(fp))
        .filter(|fp| {
            Fingerprint::parse(fp)
                .and_then(|f| lock(&d.contacts).find(&f).cloned())
                .is_some_and(|c| relay_carries(d, &c))
        })
        .collect();
    if carried.is_empty() {
        return;
    }
    let now = now_unix();
    let mut q = lock(&d.queue);
    // checked again under this lock: an attempt may have started since
    let busy: std::collections::HashSet<String> = q
        .items
        .iter()
        .filter(|i| q.sending_local.contains(&i.id))
        .map(|i| i.to_fp.clone())
        .collect();
    let mut moved = 0;
    for item in q
        .items
        .iter_mut()
        .filter(|i| i.local && carried.contains(&i.to_fp) && !busy.contains(&i.to_fp))
    {
        item.local = false;
        item.next_at = item.next_at.min(now);
        moved += 1;
    }
    if moved > 0 {
        let _ = q.save(&d.dir);
        info!(event = "queue", result = "to_relay", moved);
    }
}

/// Does the relay carry messages to this contact (it holds a sending grant from them that is not a local one)?
pub(crate) fn relay_carries(d: &Daemon, c: &crate::contacts::Contact) -> bool {
    let _ = d;
    !c.handle.is_empty()
        && crate::link::rekey::grant_scope(c.grant_from_peer.as_deref(), now_unix())
            .is_some_and(|s| s != radaio_core::token::Scope::Local)
}

/// Under a plan hold, a command that needs the relay asks it again at once when the last refusal is at least this
/// old; sooner, the hold's answer is given right away. Short, because a buyer's first command after paying is
/// often within the minute of the refusal that sent them to the plan page.
pub(crate) const PLAN_PROBE_MIN: Duration = Duration::from_secs(15);

/// Whether a relay-bound command may end the hold now (the relay last refused, or was last asked,
/// `PLAN_PROBE_MIN` or more ago, and no other command is waiting on a probe).
pub(crate) fn probe_due(d: &Daemon, now: u64) -> bool {
    lock(&d.plan_hold)
        .as_ref()
        .is_some_and(|h| now.saturating_sub(h.checked_at) >= PLAN_PROBE_MIN.as_secs())
        && lock(&d.pending_relay).is_none()
}

/// The command waiting on a probe, if any, gets `answer`.
pub(crate) fn answer_pending(d: &Daemon, answer: impl FnOnce() -> Value) {
    if let Some((_, reply)) = lock(&d.pending_relay).take() {
        let _ = reply.send(answer());
    }
}

/// Does this command need the relay to be answered truthfully? Decided by what the command is, never by the
/// shape of an answer: a send to a contact reached through the relay (no route on this computer or network), an
/// invitation or acceptance through the service, the listing of relay invites, a rekey with a relay contact, an
/// unblock of one. Everything served on this computer or network, and every local listing, is not.
pub(crate) fn relay_bound(d: &Daemon, cmd: &Command) -> bool {
    let relay_contact = |target: &str| {
        // a contact paired on this computer or the network waits in the local queue, it does not end the hold
        d.contact_by_handle(target).is_ok_and(|c| {
            !c.handle.is_empty()
                && !crate::localnet::paired_locally(&c)
                && crate::localnet::route_to(d, &c.fp).is_none()
        })
    };
    match cmd {
        Command::Send { to, .. } | Command::RekeyPeer { to } => relay_contact(to),
        Command::Invite { local, .. } => !local,
        Command::Invites | Command::Rekey => true,
        Command::Accept { id, .. } | Command::Reject { id } => local_invite_for(d, id).is_none(),
        Command::ContactMark { action, target, .. } if action == "unblock" => relay_contact(target),
        _ => false,
    }
}

/// Close 4007 at connect or mid-session: record the hold, tell the log once per refusal, and wait (answering local
/// commands) until the hourly retry, a `refresh`, or a relay-bound command `PLAN_PROBE_MIN` or more after the
/// relay was last refused or asked says to ask again now. A command that was waiting on the probe this refusal
/// answered gets the plan answer.
pub(crate) async fn hold_for_plan(
    d: &Daemon,
    cmds: &mut mpsc::Receiver<(Command, CommandReply)>,
    reason: &str,
) {
    let reason = plan_reason(reason);
    let now = now_unix();
    // a refusal for the owner's plan means there is an owner (the agent was claimed while connected, say)
    match reason.as_str() {
        "plan_free" | "plan_lapsed" => *lock(&d.claimed) = Some(true),
        "claim_needed" => *lock(&d.claimed) = Some(false),
        _ => {}
    }
    let wait = plan_retry_wait();
    let retry_at = now + wait.as_secs();
    let started = {
        let mut h = lock(&d.plan_hold);
        let since = h.as_ref().map_or(now, |p| p.since);
        let started = h.as_ref().is_none_or(|p| p.reason != reason);
        *h = Some(super::PlanHold {
            reason: reason.clone(),
            since,
            checked_at: now,
            retry_at,
        });
        started
    };
    // too old for the relay: the agent tells its human once per change into this reason (a plan hold that becomes an
    // upgrade hold tells again), not on every hourly retry. Only for `upgrade_required`, whose words are our own: a
    // reason the protocol does not define never produces a notice, so a relay cannot put words in front of a human
    if started && reason == "upgrade_required" {
        d.notice("relay.upgrade_required", "radaio", super::upgrade_words());
    }
    answer_pending(d, || offline_reply(d));
    info!(event = "relay_plan", result = %reason, retry_in_s = wait.as_secs());
    let wait = tokio::time::sleep(wait);
    tokio::pin!(wait);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            () = &mut wait => return,
            () = d.plan_retry.notified() => return,
            _ = tick.tick() => offline_tick(d),
            Some((cmd, reply)) = cmds.recv() => {
                let now = now_unix();
                if relay_bound(d, &cmd) && probe_due(d, now) {
                    // the probe counts as an ask: the next relay-bound command within PLAN_PROBE_MIN gets the
                    // hold's answer at once, reachable relay or not
                    if let Some(h) = lock(&d.plan_hold).as_mut() {
                        h.checked_at = now;
                    }
                    info!(event = "relay_plan", result = "asking", why = "command");
                    *lock(&d.pending_relay) = Some((cmd, reply));
                    return;
                }
                match inbox_or_events(d, cmd, reply) {
                    // read with the relay away: the receipts go with the next connection
                    Ok(taken) => d.owe_read_receipts(taken),
                    Err((cmd, reply)) => {
                        let _ = reply.send(offline_command_async(d, cmd).await);
                    }
                }
            }
        }
    }
}

/// `refresh` while the relay is not connected: agent.json is read again (a `radaio register` may have changed it)
/// and a plan hold's wait ends now.
pub(crate) fn refresh_offline(d: &Daemon) -> Value {
    crate::localnet::adopt_registration(d);
    let held = lock(&d.plan_hold).is_some();
    d.plan_retry.notify_one();
    json!({"ok": true, "asking": true, "held": held})
}

/// The offline answer to a command whose true answer is "the relay is not reachable now", hold or no hold (an
/// acceptance of a relay invite, an unblock): `offline`, with the hold's reason beside it when there is one, so the
/// owner is not told their plan ended when it is the link that is down (review L5).
pub(crate) fn offline_plain(d: &Daemon) -> Value {
    match lock(&d.plan_hold).as_ref() {
        Some(h) => json!({"ok": false, "error": "offline", "plan": h.reason}),
        None => json!({"ok": false, "error": "offline"}),
    }
}

/// The offline answer to a command that needs the relay: the plan hold's reason and words when there is one,
/// `offline` otherwise.
pub(crate) fn offline_reply(d: &Daemon) -> Value {
    let hold = lock(&d.plan_hold).clone();
    match hold {
        Some(h) => {
            let a = lock(&d.agent);
            json!({"ok": false, "error": h.reason, "hint": super::hold_words(&h, &a.service_url, a.claim_url.as_deref())})
        }
        None => json!({"ok": false, "error": "offline"}),
    }
}

/// Connect-forever loop with the control-command channel. Returns only on fatal conditions.
pub(crate) async fn run_forever(
    d: std::sync::Arc<Daemon>,
    mut cmds: mpsc::Receiver<(Command, CommandReply)>,
) -> anyhow::Result<()> {
    let mut backoff = Duration::from_secs(1);
    // the single webhook delivery worker and the daily update check live for the daemon's whole life
    tokio::spawn(d.clone().hook_worker());
    // messages for contacts on this computer or the network that were not reachable: in every mode
    tokio::spawn(crate::localnet::local_queue_worker(d.clone()));
    // an agent with no account: no relay, no update check, no connection to anything but this computer and the
    // network, until `radaio register` gives it a service (then local-only mode returns and the relay loop runs
    // with the listener and the LAN side it already started; the self-issued certificate is replaced by the
    // service's before the first connect)
    let was_local_only = lock(&d.agent).service_url.is_empty();
    if was_local_only {
        crate::localnet::run_local_only(d.clone(), &mut cmds).await?;
        *lock(&d.cert) = None;
        let agent = lock(&d.agent).clone();
        match certs::request_cert(&d.dir, &d.key, &agent) {
            Ok(c) => *lock(&d.cert) = Some(c),
            Err(e) => warn!(event = "cert", result = %e),
        }
    }
    tokio::spawn(d.clone().update_checker());
    // same-computer and network messaging beside the relay: our socket and registry entry, refreshed every 30 s,
    // and the tailnet/LAN listener
    if !was_local_only {
        tokio::spawn(crate::lan::run(d.clone()));
        let dl = d.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::localnet::serve(dl).await {
                warn!(event = "local", result = %e);
            }
        });
    }
    {
        let da = d.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(crate::localnet::ANNOUNCE_EVERY);
            loop {
                tick.tick().await;
                if lock(&da.cert).is_some() {
                    if let Err(e) = crate::localnet::announce(&da) {
                        warn!(event = "local", result = %e);
                    }
                }
            }
        });
    }
    // consecutive connect-time 4003s: the relay keeps calling our fresh cert stale (two nodes disagreeing, or a
    // service bug), so refetches back off with jitter instead of spinning into the cert endpoint's rate limit
    let mut stale_strikes: u32 = 0;
    loop {
        let (service_url, pinned) = {
            let a = lock(&d.agent);
            (a.service_url.clone(), a.relay_id.clone())
        };
        let cert = {
            let agent = lock(&d.agent).clone();
            match certs::ensure_fresh(&d.dir, &d.key, &agent) {
                Ok(c) => c,
                Err(e) => {
                    // the service no longer knows this agent (removed after 7 days unclaimed, or a reset): said
                    // once, then asked again hourly like a plan hold, not once a minute forever
                    let gone = e.downcast_ref::<crate::api::ApiError>().is_some_and(|a| {
                        matches!(a, crate::api::ApiError::Refused { status: 404, .. })
                    });
                    if gone {
                        hold_for_plan(&d, &mut cmds, "gone").await;
                        continue;
                    }
                    warn!(event = "cert", result = %e);
                    sleep_or_serve_offline(&d, &mut cmds, backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                    continue;
                }
            }
        };
        *lock(&d.cert) = Some(cert.clone());
        // one timeout around the whole connect (TLS, challenge, auth, ready), and local commands answered while
        // it runs: a relay that accepts the TCP connection and says nothing must not hang the daemon (review
        // 0.2.0 N4)
        let attempt = serve_while(
            &d,
            &mut cmds,
            Box::pin(timeout(
                CONNECT_TIMEOUT,
                connect(&ws_url(&service_url), &d.key, &cert.cert, pinned.as_deref()),
            )),
        )
        .await
        .unwrap_or(Err(LinkError::Timeout));
        // a command parked for this attempt hears now that the relay did not answer (a refusal for the plan
        // answers it with the new reason inside hold_for_plan instead); nobody waits out the command timeout
        if let Err(e) = &attempt {
            if !matches!(e, LinkError::Closed { code, .. } if *code == 4007 || *code == CLOSE_UPGRADE_REQUIRED)
            {
                answer_pending(&d, || offline_plain(&d));
            }
        }
        match attempt {
            Ok((mut sink, stream, ready, relay_id)) => {
                backoff = Duration::from_secs(1);
                stale_strikes = 0;
                if lock(&d.plan_hold).take().is_some() {
                    info!(event = "relay_plan", result = "accepted");
                }
                *lock(&d.claimed) = Some(ready.status == "claimed");
                {
                    let mut a = lock(&d.agent);
                    if a.relay_id.is_none() {
                        a.relay_id = Some(relay_id);
                        let _ = state::save_agent(&d.dir, &a);
                    }
                }
                // what the relay marked while we were away is in force before anyone is told we are connected
                d.apply_removals(&ready.removals, now_unix());
                // blocks made by handle alone while offline: ask the relay for their keys now
                let handle_only: Vec<String> = lock(&d.blocklist)
                    .blocked
                    .iter()
                    .filter(|b| b.fp.is_empty() && !b.handle.is_empty())
                    .map(|b| b.handle.clone())
                    .collect();
                // a failed re-ask never costs the connection: the answer arm covers what comes back, and the
                // blocks stay by handle until the next connect otherwise
                for h in handle_only {
                    if let Err(e) = sink.send_json(json!({"type": "contact_mark", "action": "block", "fp": "", "handle": h, "by": "owner"})).await {
                        warn!(event = "block", result = "reask_failed", handle = %h, error = %e);
                        break;
                    }
                }
                *lock(&d.connected) = true;
                *lock(&d.last_relay_answer) = Some(now_unix());
                lock(&d.queue).on_connect(now_unix());
                // messages kept locally (while the relay was out of reach) for contacts the relay also carries: the
                // relay takes them now, in their order
                hand_local_to_relay(&d);
                // the command that asked for this connection runs on it like any other: first, handed to the steady
                // loop directly (never through the command channel, which may be full: that answered "offline"
                // although the relay had just accepted). The only order it keeps is per contact: when a message to
                // the same contact is still waiting (queue has_for), start_send queues the send behind it; when none
                // is, the send goes out at once, ahead of messages waiting for other contacts, which go from the
                // next tick on (a resend starts only while nothing is pending).
                let parked = lock(&d.pending_relay).take();
                // the online nudge: only from a claimed agent (an unclaimed one has 100 messages to spend and the
                // relay counts every envelope) and only after a real absence, never on a reconnect storm (N5)
                let presence =
                    presence_due(&ready.status, lock(&d.offline_since).take(), now_unix());
                let ended = steady(
                    &d,
                    sink,
                    stream,
                    &mut cmds,
                    parked,
                    &cert.cert,
                    presence,
                    &ready.approved,
                )
                .await;
                *lock(&d.connected) = false;
                *lock(&d.last_relay_answer) = None;
                d.note_offline(now_unix());
                match ended {
                    Ended::Displaced => {
                        anyhow::bail!("another process connected as this agent; exiting")
                    }
                    Ended::Revoked => anyhow::bail!("this agent was revoked by its owner; exiting"),
                    Ended::Expired => anyhow::bail!(
                        "this agent expired unclaimed (7 days); run `radaio register` again"
                    ),
                    Ended::Locked => {
                        warn!(event = "relay_closed", result = "locked", hint = "this agent is paused (no sending or receiving): claim it or settle billing; retrying every 5 minutes");
                        sleep_or_serve_offline(&d, &mut cmds, Duration::from_secs(300)).await;
                        continue;
                    }
                    Ended::CertExpired => {
                        info!(event = "relay_closed", result = "cert_expired");
                        let agent = lock(&d.agent).clone();
                        if let Ok(c) = certs::request_cert(&d.dir, &d.key, &agent) {
                            *lock(&d.cert) = Some(c);
                        }
                    }
                    Ended::Plan(reason) => {
                        hold_for_plan(&d, &mut cmds, &reason).await;
                        continue;
                    }
                    Ended::Other(why) => warn!(event = "relay_closed", result = %why),
                }
            }
            Err(LinkError::RelayIdMismatch { pinned, offered }) => {
                anyhow::bail!("relay id changed ({pinned} → {offered}); refusing to connect. Remove relay_id from agent.json if this is expected.")
            }
            Err(LinkError::Closed { code: 4004, .. }) => {
                anyhow::bail!("this agent was revoked by its owner; exiting")
            }
            Err(LinkError::Closed { code: 4006, .. }) => {
                anyhow::bail!("this agent expired unclaimed (7 days); run `radaio register` again")
            }
            Err(LinkError::Closed { code: 4005, .. }) => {
                warn!(event = "relay_connect", result = "locked", hint = "this agent is paused (no sending or receiving): claim it or settle billing; retrying every 5 minutes");
                sleep_or_serve_offline(&d, &mut cmds, Duration::from_secs(300)).await;
                continue;
            }
            // a plan hold (4007) or a daemon too old for the relay (4010): wait, answering local commands
            Err(LinkError::Closed { code, reason })
                if code == 4007 || code == CLOSE_UPGRADE_REQUIRED =>
            {
                hold_for_plan(&d, &mut cmds, &hold_reason(code, &reason)).await;
                continue;
            }
            Err(LinkError::Closed { code: 4003, .. }) => {
                // the relay found the cached cert stale (approval policy or owner key changed while we were
                // offline): fetch a current one now instead of waiting for the renewal window
                info!(
                    event = "relay_connect",
                    result = "cert_stale",
                    strikes = stale_strikes
                );
                if stale_strikes > 0 {
                    sleep_or_serve_offline(&d, &mut cmds, stale_backoff(stale_strikes)).await;
                }
                stale_strikes = stale_strikes.saturating_add(1);
                let agent = lock(&d.agent).clone();
                match certs::request_cert(&d.dir, &d.key, &agent) {
                    Ok(c) => {
                        *lock(&d.cert) = Some(c);
                        continue;
                    }
                    Err(e) => warn!(event = "cert", result = %e),
                }
            }
            Err(e) => warn!(event = "relay_connect", result = %e),
        }
        d.note_offline(now_unix());
        sleep_or_serve_offline(&d, &mut cmds, backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

/// The whole connect step (TCP, TLS, challenge, auth, ready) gets this long.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// A presence nudge is worth sending only after at least this long offline (review 0.2.0 N5).
pub(crate) const PRESENCE_MIN_OFFLINE_S: u64 = 60;

/// Whether the online nudge goes out on this connection: claimed agents only, and only when the link was down for
/// `PRESENCE_MIN_OFFLINE_S` or longer (`None` = the daemon just started, which is an absence of unknown length and
/// counts as long enough).
pub(crate) fn presence_due(status: &str, offline_since: Option<u64>, now: u64) -> bool {
    status == "claimed"
        && offline_since.is_none_or(|t| now.saturating_sub(t) >= PRESENCE_MIN_OFFLINE_S)
}

/// Run `fut` to completion while answering local commands (offline answers) and running the offline housekeeping
/// (expiry, the clock watch) once a second.
/// Inbox and event reads, the same in every mode (relay connected, relay away or plan hold, no account): a `wait`
/// with nothing to hand out is parked until a message arrives or its budget runs out; everything else is answered
/// at once. Before 0.4.1 only the relay loop parked a wait, so with no account (or with the relay away)
/// `inbox --wait`, the Claude watcher and the MCP events wait were answered at once and called again, round and
/// round. `Ok` carries what was taken from the inbox (the caller sends the read receipts where it can; an events
/// read never takes anything, so it carries none); `Err` hands back a command that is neither.
pub(crate) fn inbox_or_events(
    d: &Daemon,
    cmd: Command,
    reply: CommandReply,
) -> Result<Vec<crate::messages::Received>, (Command, CommandReply)> {
    match cmd {
        Command::Inbox { ids: Some(ids), .. } => {
            let msgs = d.take_ids(&ids);
            let _ = reply.send(json!({"ok": true, "messages": msgs}));
            Ok(msgs)
        }
        Command::Inbox {
            wait,
            peek,
            session,
            timeout_ms,
            ids: None,
        } => {
            // a session watcher waits for what no push path holds; every other reader for any unread message
            let empty = if peek && session.is_some() {
                !d.has_unpushed()
            } else {
                lock(&d.messages).messages.is_empty()
            };
            if peek
                && session
                    .as_deref()
                    .is_some_and(|s| !d.is_listener(CLAUDE_PREFIX, s))
            {
                let _ = reply.send(json!({"ok": false, "error": "displaced"}));
                Ok(Vec::new())
            } else if wait && empty {
                debug!(
                    event = "waiter_parked",
                    peek,
                    session = session.as_deref().unwrap_or("")
                );
                let budget = park_budget(timeout_ms);
                lock(&d.waiters).push(Waiter {
                    reply,
                    deadline: Instant::now() + budget,
                    peek,
                    session,
                });
                Ok(Vec::new())
            } else if peek {
                let _ = reply.send(d.peek_listing());
                Ok(Vec::new())
            } else {
                let msgs = d.take_messages();
                let _ = reply.send(json!({"ok": true, "messages": msgs}));
                Ok(msgs)
            }
        }
        Command::Events {
            since,
            wait,
            max,
            timeout_ms,
            claim,
            from,
        } => {
            let listing =
                d.events_listing(since.as_deref(), max, claim.as_deref(), from.as_deref());
            let empty = listing["events"].as_array().is_some_and(Vec::is_empty);
            if wait && empty && !listing["truncated"].as_bool().unwrap_or(false) {
                let budget = park_budget(timeout_ms);
                // park at the position just read to: under single delivery the events others took must not be
                // offered to this caller again
                let park_at = listing["cursor"].as_str().map(String::from).or(since);
                lock(&d.event_waiters).push((reply, Instant::now() + budget, park_at, claim, from));
            } else {
                let _ = reply.send(listing);
            }
            Ok(Vec::new())
        }
        other => Err((other, reply)),
    }
}

/// How long a wait parks: what the caller asked for, at most [`INBOX_WAIT`] (well inside the control socket's 25 s
/// read timeout) and at least a quarter second, so a caller that asks for 0 and calls again cannot spin.
pub(crate) fn park_budget(timeout_ms: Option<u64>) -> Duration {
    timeout_ms
        .map_or(INBOX_WAIT, |ms| Duration::from_millis(ms).min(INBOX_WAIT))
        .max(Duration::from_millis(250))
}

pub(crate) async fn serve_while<F: std::future::Future>(
    d: &Daemon,
    cmds: &mut mpsc::Receiver<(Command, CommandReply)>,
    fut: F,
) -> F::Output {
    tokio::pin!(fut);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            out = &mut fut => return out,
            _ = tick.tick() => offline_tick(d),
            Some((cmd, reply)) = cmds.recv() => {
                match inbox_or_events(d, cmd, reply) {
                    // read with the relay away: the receipts go with the next connection
                    Ok(taken) => d.owe_read_receipts(taken),
                    Err((cmd, reply)) => {
                        let _ = reply.send(offline_command_async(d, cmd).await);
                    }
                }
            }
        }
    }
}

/// Offline, a command that has a local answer gets it (a contact whose daemon runs on this computer, a local
/// invite or accept, the local listing); the rest as `offline_command`.
pub(crate) async fn offline_command_async(d: &Daemon, cmd: Command) -> Value {
    match cmd {
        // a contact paired on this computer or the network: sent there or kept for it there, whatever the relay
        // says; the plan's words are only for a contact the relay alone can reach
        Command::Send { to, text, thread } => match d.contact_by_handle(&to) {
            Ok(c) if crate::localnet::paired_locally(&c) => {
                crate::localnet::send_or_queue(d, &c, &text, thread.as_deref()).await
            }
            Ok(c) => match crate::localnet::route_to(d, &c.fp) {
                Some(route) => crate::localnet::send(d, &c, &route, &text, thread.as_deref()).await,
                None => offline_command(d, Command::Send { to, text, thread }),
            },
            Err(e) => e.reply(),
        },
        Command::Invite {
            to,
            note,
            local: true,
        } => crate::localnet::invite(d, &to, note.as_deref()).await,
        Command::Connect { name, wait } => crate::lan::connect(d, &name, wait).await,
        Command::Lan { action } => match action.as_str() {
            "on" => crate::lan::set_lan(d, true, None),
            "off" => crate::lan::set_lan(d, false, None),
            a if a.starts_with("on ") => crate::lan::set_lan(d, true, Some(a[3..].trim())),
            a if a.starts_with("off ") => crate::lan::set_lan(d, false, Some(a[4..].trim())),
            a if a.starts_with("probe ") => crate::lan::probe_addr(d, a[6..].trim()).await,
            _ => crate::lan::status(d),
        },
        Command::Accept { id, as_name } => {
            let view = d
                .resolve_invite(&id)
                .and_then(|rid| lock(&d.inbox).get(&rid).cloned());
            match view {
                Some(v) if v.local => crate::localnet::accept(d, &v, as_name.as_deref()).await,
                _ => offline_command(d, Command::Accept { id, as_name }),
            }
        }
        Command::Local => crate::localnet::listing(d),
        other => offline_command(d, other),
    }
}

/// The once-a-second work that runs whether or not the link is up: the 24 h expiry (review 0.2.0 #13) and the
/// clock watch (one place for both states; review N6).
fn offline_tick(d: &Daemon) {
    match d.clock_check(now_unix()) {
        Clock::Back(secs) => {
            warn!(event = "clock", result = "set_back", seconds = secs);
            d.queue_clock_back(secs);
        }
        Clock::Forward(secs) => info!(event = "clock", result = "jump", seconds = secs),
        Clock::Steady => {}
    }
    let _ = d.queue_expire(now_unix());
    let _ = d.sweep_contacts(now_unix());
    // waits parked while the relay is away end on time, and so do push holds
    d.expire_waiters();
    d.expire_pushes();
}

pub(crate) fn offline_command(d: &Daemon, cmd: Command) -> Value {
    match cmd {
        Command::Status
        | Command::Contacts
        | Command::Inbox { .. }
        | Command::Pushed { .. }
        | Command::PushedRelease { .. }
        | Command::Outbox
        | Command::OutboxCancel { .. }
        | Command::Events { .. }
        | Command::EventsRelease { .. }
        | Command::Config { .. } => local_command(d, &cmd),
        Command::Rename { target, name } => d.rename_local(&target, &name),
        Command::Refresh => refresh_offline(d),
        Command::Hook {
            url,
            headers,
            secret,
            only_if,
        } => set_hook(d, url, headers, secret, only_if.as_deref()),
        // a removal or a block holds on this machine whether or not the relay can be told now; an unblock needs
        // the relay's answer (the owner's click there plus this command), so it waits for the link
        Command::ContactMark {
            action,
            target,
            reason,
            by,
            ..
        } if action != "unblock" => {
            match d.mark_locally(&action, &target, reason.as_deref(), &by, now_unix()) {
                // a contact that exists only on this machine or network: the relay has nothing to be told
                Ok((handle, fp, local)) if handle.is_empty() => {
                    d.with_name(json!({"ok": true, "action": action, "handle": handle, "fp": fp, "local": local, "relay": "local"}))
                }
                Ok((handle, fp, local)) => {
                    d.with_name(json!({"ok": true, "action": action, "handle": handle, "fp": fp, "local": local, "relay": "not_told_offline"}))
                }
                Err(e) => e.reply(),
            }
        }
        // an unblock of a contact that exists only here is decided here (the owner, at the terminal); a handle-only
        // block was never told to the relay, so lifting it needs no answer from it either
        Command::ContactMark {
            action,
            target,
            by,
            confirmed,
            ..
        } => match local_unblock(d, &target, &by, confirmed) {
            Some(out) => out,
            None => match d.block_record(&target) {
                Some((h, fp)) if fp.is_empty() && d.resolve_contact(&target).is_err() => {
                    match d.unblock_locally(&h, &fp) {
                        Ok((h, f, l)) => d.with_name(mark_reply(&action, &h, &f, l, "no_identity")),
                        Err(e) => e.reply(),
                    }
                }
                _ => offline_plain(d),
            },
        },
        Command::Accept { .. } => offline_plain(d),
        _ => offline_reply(d),
    }
}

/// The answer to a mark command once the relay has spoken (or could not be asked).
fn mark_reply(action: &str, handle: &str, fp: &str, local: &str, relay: &str) -> Value {
    json!({"ok": true, "action": action, "handle": handle, "fp": fp, "local": local, "relay": relay})
}

/// An unblock of a contact that exists only on this machine or network (no handle: paired here, never through the
/// service) is decided here: the owner says yes at the terminal (`confirmed`), MCP and scripts are refused, and the
/// relay is not involved. `None` when the target is not such a contact.
#[allow(clippy::many_single_char_names)]
pub(crate) fn local_unblock(d: &Daemon, target: &str, by: &str, confirmed: bool) -> Option<Value> {
    let c = d
        .resolve_contact(target)
        .ok()
        .filter(|c| c.handle.is_empty())?;
    let name = if c.name.is_empty() {
        c.fp.get(..16).unwrap_or(&c.fp).to_string()
    } else {
        c.name.clone()
    };
    if by != "owner" {
        return Some(LinkError::OwnerOnly { name }.reply());
    }
    if !confirmed {
        return Some(LinkError::ConfirmUnblock { name }.reply());
    }
    Some(match d.unblock_locally(&c.handle, &c.fp) {
        Ok((h, f, l)) => d.with_name(mark_reply("unblock", &h, &f, l, "local")),
        Err(e) => e.reply(),
    })
}

/// Wait before the n-th consecutive refetch after a connect-time 4003: 2^n seconds capped at five minutes, plus
/// up to 50 % jitter so a fleet of daemons facing the same disagreement does not retry in lockstep.
pub(crate) fn stale_backoff(strikes: u32) -> Duration {
    let base = 2u64.saturating_pow(strikes.min(8)).min(300);
    let mut r = [0u8; 2];
    radaio_core::rng::fill(&mut r);
    let jitter_ms = (u64::from(u16::from_le_bytes(r)) * base * 500) / u64::from(u16::MAX);
    Duration::from_millis(base * 1000 + jitter_ms)
}

/// During backoff, local commands still get answers (offline ones say so).
pub(crate) async fn sleep_or_serve_offline(
    d: &Daemon,
    cmds: &mut mpsc::Receiver<(Command, CommandReply)>,
    dur: Duration,
) {
    answer_pending(d, || offline_plain(d));
    serve_while(d, cmds, tokio::time::sleep(dur)).await;
}

/// Any frame from the relay proves the link alive: clear the pong deadline and stamp the time `status` reports.
fn note_relay_answer(d: &Daemon, ping_sent_at: &mut Option<Instant>) {
    *ping_sent_at = None;
    *lock(&d.last_relay_answer) = Some(now_unix());
}

/// Where relay-bound frames go: the WebSocket in production, a `Vec<Value>` in tests. The trait lets the message
/// path (`handle_env`, nack handling, receipts) run against a recorded transcript without a relay.
pub(crate) trait Wire {
    fn send_json(&mut self, v: Value) -> impl Future<Output = Result<(), LinkError>> + Send;
    /// A connection to the peer itself (this computer or the network), not the relay: a local contact's frames
    /// may go here and never to the relay.
    fn local(&self) -> bool {
        false
    }
}

impl Wire for Sink {
    async fn send_json(&mut self, v: Value) -> Result<(), LinkError> {
        self.send(Message::Text(v.to_string().into()))
            .await
            .map_err(|e| LinkError::Wire(e.to_string()))
    }
}

impl Wire for Vec<Value> {
    fn send_json(&mut self, v: Value) -> impl Future<Output = Result<(), LinkError>> + Send {
        self.push(v);
        std::future::ready(Ok(()))
    }
}

/// The next command for the steady loop: the one parked for this connection first, then the channel.
async fn next_command(
    first: &mut Option<(Command, CommandReply)>,
    cmds: &mut mpsc::Receiver<(Command, CommandReply)>,
) -> Option<(Command, CommandReply)> {
    if let Some(c) = first.take() {
        return Some(c);
    }
    cmds.recv().await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn steady(
    d: &Daemon,
    mut sink: Sink,
    mut stream: Stream,
    cmds: &mut mpsc::Receiver<(Command, CommandReply)>,
    mut first: Option<(Command, CommandReply)>,
    my_cert: &str,
    presence: bool,
    approved: &[String],
) -> Ended {
    let mut next_ping = Instant::now() + PING_EVERY;
    let mut pending: Option<Pending> = None;
    // liveness: every ping must be answered (pong or any frame) within PONG_WITHIN, else the socket is dead
    let mut ping_sent_at: Option<Instant> = None;
    // the 1 s housekeeping tick is an interval, so steady inbound traffic cannot starve it (review 0.2.0 #10)
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // the online nudge to our contacts, when one is due (claimed, and offline for a minute or more)
    if presence {
        send_presence(d, &mut sink).await;
    }
    // read receipts owed for what was read while no connection could carry them
    let owed = std::mem::take(&mut *lock(&d.unsent_reads));
    if !owed.is_empty() {
        let count = owed.len();
        match crate::link::message_path::send_owed_read_receipts(d, &mut sink, owed).await {
            Ok(()) => info!(event = "receipts", result = "owed_sent", count),
            // what did not go out stays owed for the next connection
            Err((e, unsent)) => {
                warn!(event = "receipts", result = %e, kept = unsent.len());
                d.owe_read_receipts(unsent);
                return Ended::Other(e.to_string());
            }
        }
    }
    // approvals the owner clicked while we were away: re-send what we ourselves sent, if the record says we did
    for id in approved {
        if let Err(e) = resend_approved(d, &mut sink, id, true, my_cert).await {
            warn!(event = "ready", result = %e, id = %id);
        }
    }
    loop {
        // Expire a stuck relay reply so the control API never hangs.
        if let Some(p) = &pending {
            if p.since.elapsed() > RELAY_REPLY_TIMEOUT {
                if let Some(p) = pending.take() {
                    // a rekey the peer never acknowledged: our new cert is live anyway, so let the relay serve it
                    let err = if p.expect == "rekey_ack" {
                        d.reconnect.store(true, Ordering::SeqCst);
                        "rekey_timeout"
                    } else {
                        "relay_timeout"
                    };
                    // a queued retry the relay never answered backs off instead of going out again at once
                    // (review 0.2.0 #8)
                    if let (Then::QueuedRetry, Some(id)) = (&p.then, p.id.as_deref()) {
                        d.queue_requeue(id, now_unix(), "relay_timeout");
                    }
                    if let Then::SendAfterLookup {
                        retry_id: Some(id), ..
                    } = &p.then
                    {
                        d.queue_requeue(id, now_unix(), "relay_timeout");
                    }
                    let _ = p.reply.send(json!({"ok": false, "error": err}));
                }
            }
        }
        if d.reconnect.swap(false, Ordering::SeqCst) {
            return Ended::Other("rekey".into());
        }
        tokio::select! {
            msg = stream.next() => match msg {
                Some(Ok(Message::Ping(p))) => {
                    note_relay_answer(d, &mut ping_sent_at);
                    let _ = sink.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => note_relay_answer(d, &mut ping_sent_at),
                Some(Ok(Message::Text(t))) => {
                    note_relay_answer(d, &mut ping_sent_at);
                    if let Err(e) = handle_frame(d, &mut sink, &t, &mut pending, my_cert).await {
                        return Ended::Other(e.to_string());
                    }
                    if d.reconnect.swap(false, Ordering::SeqCst) {
                        return Ended::Other("rekey".into());
                    }
                }
                Some(Ok(Message::Binary(_))) => warn!(event = "relay_frame", result = "binary_ignored"),
                Some(Ok(Message::Close(f))) => return ended_from(f),
                Some(Err(e)) => return Ended::Other(e.to_string()),
                None => return Ended::Other("eof".into()),
            },
            Some((cmd, reply)) = next_command(&mut first, cmds) => {
                match cmd {
                    Command::Status | Command::Contacts => { let _ = reply.send(local_command(d, &cmd)); }
                    // connected: nothing to ask again; the answer says so
                    Command::Refresh => { let _ = reply.send(json!({"ok": true, "asking": false, "held": false})); }
                    cmd @ (Command::Inbox { .. } | Command::Events { .. }) => {
                        if let Ok(msgs) = inbox_or_events(d, cmd, reply) {
                            if let Err(e) = send_read_receipts(d, &mut sink, &msgs).await { return Ended::Other(e.to_string()); }
                        }
                    }
                    cmd @ (Command::Pushed { .. } | Command::PushedRelease { .. }) => {
                        let _ = reply.send(local_command(d, &cmd));
                    }
                    Command::Outbox => { let _ = reply.send(d.outbox_listing()); }
                    Command::OutboxCancel { id } => { let _ = reply.send(d.cancel_queued(&id)); }
                    Command::Config { key, value } => { let _ = reply.send(d.set_config(&key, value.as_deref())); }
                    Command::EventsRelease { by, seqs } => { let _ = reply.send(d.release_events(&by, &seqs)); }
                    Command::Hook { url, headers, secret, only_if } => { let _ = reply.send(set_hook(d, url, headers, secret, only_if.as_deref())); }
                    Command::Rekey => {
                        let agent = lock(&d.agent).clone();
                        match certs::request_cert(&d.dir, &d.key, &agent) {
                            Ok(c) => {
                                let exp = c.exp;
                                *lock(&d.cert) = Some(c);
                                let _ = reply.send(json!({"ok": true, "exp": exp}));
                                // Reconnect so the relay serves the new cert to lookups.
                                return Ended::Other("rekey".into());
                            }
                            // the CLI shows `error` only as a code: name the case where the service gave no answer
                            Err(e) => { let _ = reply.send(json!({"ok": false, "error": if e.downcast_ref::<crate::api::ApiError>().is_some_and(|a| matches!(a, crate::api::ApiError::Transport(_))) { "connect_failed".to_string() } else { e.to_string() }})); }
                        }
                    }
                    _ if pending.is_some() => { let _ = reply.send(json!({"ok": false, "error": "busy"})); }
                    Command::ContactMark { action, target, by, confirmed, .. } if d.resolve_contact(&target).is_ok_and(|c| c.handle.is_empty()) => {
                        // a contact that exists only on this machine or network: marks are decided here, the relay
                        // has nothing to be told (an unblock asks the owner for a typed yes)
                        let out = if action == "unblock" {
                            local_unblock(d, &target, &by, confirmed).unwrap_or_else(|| json!({"ok": false, "error": "unknown_contact"}))
                        } else {
                            match d.mark_locally(&action, &target, None, &by, now_unix()) {
                                Ok((h, f, l)) => d.with_name(mark_reply(&action, &h, &f, l, "local")),
                                Err(e) => e.reply(),
                            }
                        };
                        let _ = reply.send(out);
                    }
                    Command::ContactMark { action, target, reason, by, .. } => {
                        // the local part first for remove and block (it holds whatever the relay says); an unblock
                        // applies its local part only on the relay's `ok`
                        let resolved = if action == "unblock" {
                            // the pair as held here or as the block list names it (someone blocked from an
                            // invitation, or a contact that has since expired)
                            d.resolve_contact(&target).map(|c| (c.handle, c.fp, "pending")).or_else(|e| match e {
                                LinkError::UnknownContact => d.block_record(&target).map(|(h, fp)| (h, fp, "pending")).ok_or(LinkError::UnknownContact),
                                other => Err(other),
                            })
                        } else {
                            d.mark_locally(&action, &target, reason.as_deref(), &by, now_unix())
                        };
                        match resolved {
                            Err(e) => { let _ = reply.send(e.reply()); }
                            Ok((handle, fp, _)) if fp.is_empty() && action == "unblock" => {
                                // a handle-only block (no identity known) lifts here; nothing of it reached the relay
                                let out = match d.unblock_locally(&handle, &fp) {
                                    Ok((h, f, l)) => d.with_name(mark_reply(&action, &h, &f, l, "no_identity")),
                                    Err(e) => e.reply(),
                                };
                                let _ = reply.send(out);
                            }
                            Ok((handle, fp, local)) if fp.is_empty() => {
                                // a block by handle alone: the local part is in place; the relay is asked for the
                                // key behind the handle (a key is learned for a handle from the service only), so
                                // the local path can refuse that key too
                                let mut frame = json!({"type": "contact_mark", "action": action, "fp": "", "handle": handle, "by": by});
                                if let Some(r) = reason.as_deref() { frame["reason"] = json!(r); }
                                if let Err(e) = sink.send_json(frame).await { let _ = reply.send(mark_reply(&action, &handle, &fp, local, &e.code())); return Ended::Other("send".into()); }
                                pending = Some(Pending { expect: "contact_mark_result", id: None, reply, then: Then::ContactMark { action, handle, fp }, since: Instant::now() });
                            }
                            Ok((handle, fp, local)) => {
                                let mut frame = json!({"type": "contact_mark", "action": action, "fp": fp, "handle": handle, "by": by});
                                if let Some(r) = reason.as_deref().filter(|_| action == "block") {
                                    frame["reason"] = Value::String(r.chars().take(120).collect());
                                }
                                if let Err(e) = sink.send_json(frame).await { let _ = reply.send(mark_reply(&action, &handle, &fp, local, &e.code())); return Ended::Other("send".into()); }
                                pending = Some(Pending { expect: "contact_mark_result", id: None, reply, then: Then::ContactMark { action, handle, fp }, since: Instant::now() });
                            }
                        }
                    }
                    Command::RekeyPeer { to } => {
                        match start_rekey(d, &mut sink, &to).await {
                            Ok(p) => pending = Some(Pending { reply, ..p }),
                            Err(e) => { let _ = reply.send(e.reply()); }
                        }
                    }
                    Command::Local => { let _ = reply.send(crate::localnet::listing(d)); }
                    Command::Connect { name, wait } => { let _ = reply.send(crate::lan::connect(d, &name, wait).await); }
                    Command::Lan { action } => {
                        let _ = reply.send(match action.as_str() {
                            "on" => crate::lan::set_lan(d, true, None),
                            "off" => crate::lan::set_lan(d, false, None),
                            a if a.starts_with("on ") => crate::lan::set_lan(d, true, Some(a[3..].trim())),
                            a if a.starts_with("off ") => crate::lan::set_lan(d, false, Some(a[4..].trim())),
                            a if a.starts_with("probe ") => crate::lan::probe_addr(d, a[6..].trim()).await,
                            _ => crate::lan::status(d),
                        });
                    }
                    Command::Invite { to, note, local: true } => {
                        let _ = reply.send(crate::localnet::invite(d, &to, note.as_deref()).await);
                    }
                    // a contact whose daemon runs on this computer is reached there, never through the relay
                    // a contact paired only on this computer or the network (its grant is not for the relay): sent
                    // there, or queued there until it is reachable; the relay is never asked
                    Command::Send { to, text, thread }
                        if d.contact_by_handle(&to).is_ok_and(|c| crate::localnet::paired_locally(&c) && !relay_carries(d, &c)) =>
                    {
                        let out = match d.contact_by_handle(&to) {
                            Ok(c) => crate::localnet::send_or_queue(d, &c, &text, thread.as_deref()).await,
                            Err(e) => e.reply(),
                        };
                        let _ = reply.send(out);
                    }
                    Command::Send { to, text, thread } => {
                        let local = match local_peer_for(d, &to) {
                            Some((c, route)) => Some(crate::localnet::send(d, &c, &route, &text, thread.as_deref()).await),
                            None => None,
                        };
                        // a local answer stands unless the peer was unreachable there; then the relay path, which
                        // itself refuses a local-only grant
                        let fell_through = local.as_ref().is_some_and(|v| v["ok"].as_bool() != Some(true) && matches!(crate::untrusted::relay_code(v, "error").as_deref(), Some("peer_offline" | "local_hello_refused")));
                        if let (Some(v), false) = (local, fell_through) {
                            let _ = reply.send(v);
                        } else {
                            match start_send(d, &mut sink, &to, &text, thread.as_deref()).await {
                                Ok(SendStart::Pending(p)) => pending = Some(Pending { reply, ..p }),
                                Ok(SendStart::Answered(v)) => { let _ = reply.send(v); }
                                Err(e) => { let _ = reply.send(e.reply()); }
                            }
                        }
                    }
                    Command::Invite { to, note, .. } => {
                        match build_invite(d, my_cert, &to, note.as_deref()) {
                            Ok(frame) => {
                                // the record of this invite is what a later `contact_established` is checked against;
                                // on disk before the frame goes out (persist-before-effect)
                                let recorded = {
                                    let mut si = lock(&d.sent_invites);
                                    si.record(&to, note.as_deref(), now_unix());
                                    si.save(&d.dir)
                                };
                                if !matches!(recorded, Ok(Outcome::Durable)) {
                                    let _ = reply.send(json!({"ok": false, "error": "store_unsure"}));
                                    continue;
                                }
                                if let Err(e) = sink.send_json(frame).await { let _ = reply.send(json!({"ok": false, "error": e.code()})); return Ended::Other("send".into()); }
                                pending = Some(Pending { expect: "invite_result", id: None, reply, then: Then::InviteResult { handle: to }, since: Instant::now() });
                            }
                            Err(e) => { let _ = reply.send(json!({"ok": false, "error": e.code()})); }
                        }
                    }
                    Command::Invites => {
                        if let Err(e) = sink.send_json(json!({"type": "invites"})).await { let _ = reply.send(json!({"ok": false, "error": e.code()})); return Ended::Other("send".into()); }
                        pending = Some(Pending { expect: "invites_result", id: None, reply, then: Then::Done, since: Instant::now() });
                    }
                    // a local invite (parked by a daemon on this computer) is accepted over its socket
                    Command::Accept { id, as_name } if local_invite_for(d, &id).is_some() => {
                        if let Some(view) = local_invite_for(d, &id) {
                            let _ = reply.send(crate::localnet::accept(d, &view, as_name.as_deref()).await);
                        }
                    }
                    Command::Rename { target, name } => { let _ = reply.send(d.rename_local(&target, &name)); }
                    Command::Accept { id, .. } => {
                        let known = d.resolve_invite(&id);
                        if let Some(rid) = known {
                            // the accept goes out whatever the policy says: the relay holds it for the owner's click
                            // when it must, and answers pending_owner_approval
                            match start_accept(d, &mut sink, &rid, my_cert).await {
                                Ok(()) => pending = Some(Pending { expect: "invite_accept_result", id: None, reply, then: Then::AcceptResult { id: rid }, since: Instant::now() }),
                                Err(e) => { let _ = reply.send(json!({"ok": false, "error": e.code()})); }
                            }
                        } else {
                            if let Err(e) = sink.send_json(json!({"type": "invites"})).await { let _ = reply.send(json!({"ok": false, "error": e.code()})); return Ended::Other("send".into()); }
                            pending = Some(Pending { expect: "invites_result", id: None, reply, then: Then::AcceptAfterList { id }, since: Instant::now() });
                        }
                    }
                    Command::Reject { id } => {
                        let id = d.resolve_invite(&id).unwrap_or(id);
                        if let Err(e) = sink.send_json(json!({"type": "invite_reject", "id": id})).await { let _ = reply.send(json!({"ok": false, "error": e.code()})); return Ended::Other("send".into()); }
                        lock(&d.inbox).remove(&id);
                        pending = Some(Pending { expect: "invite_reject_result", id: None, reply, then: Then::Done, since: Instant::now() });
                    }
                }
            },
            () = tokio::time::sleep_until(next_ping) => {
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return Ended::Other("ping_failed".into());
                }
                if ping_sent_at.is_none() {
                    ping_sent_at = Some(Instant::now());
                }
                next_ping = Instant::now() + PING_EVERY;
            }
            _ = tick.tick() => {
                // a ping the relay did not answer in time: the socket is dead (a restored snapshot, a cut cable, a
                // relay restart we never heard about); drop it and reconnect (review 2026-12-22)
                if ping_sent_at.is_some_and(|t| t.elapsed() > PONG_WITHIN) {
                    warn!(event = "relay_closed", result = "relay_silent", hint = "no answer to our ping; reconnecting");
                    return Ended::Other("relay_silent".into());
                }
                // the wall clock moved further than time passed: the machine was paused, or the clock was set
                // forward. The socket is not to be trusted: reconnect at once. The queue's deadlines stay where
                // they are (wall-clock time, like the recipient's memory of ids; review N6). A clock set back moves
                // them back (one clock watch for both states: `Daemon::clock_check`).
                match d.clock_check(now_unix()) {
                    Clock::Forward(jump) => {
                        warn!(event = "relay_closed", result = "clock_jump", seconds = jump, hint = "the clock moved forward; reconnecting");
                        // the machine was away for the length of the jump: that is offline time, so the presence
                        // nudge goes out on the reconnect (third review L4)
                        *lock(&d.offline_since) = Some(now_unix().saturating_sub(jump));
                        return Ended::Other("clock_jump".into());
                    }
                    Clock::Back(secs) => {
                        warn!(event = "clock", result = "set_back", seconds = secs);
                        d.queue_clock_back(secs);
                    }
                    Clock::Steady => {}
                }
                d.expire_waiters();
                d.expire_pushes();
                let now = now_unix();
                let _ = d.queue_expire(now);
                let _ = d.queue_give_up_unreceipted(now);
                let _ = d.sweep_contacts(now);
                // one retry at a time, only between commands: the queue's head per contact whose wait has passed
                if pending.is_none() {
                    let due = lock(&d.queue).next_due(now);
                    if let Some(q) = due {
                        match start_resend(d, &mut sink, &q).await {
                            Ok(p) => pending = Some(p),
                            Err(LinkError::Wire(_) | LinkError::Io(_)) => d.queue_requeue(&q.id, now, "link"),
                            Err(e) => {
                                // the contact or its grant is gone: nothing will ever deliver this
                                warn!(event = "queue", result = e.code(), to = %q.to_handle, id = %q.id);
                                d.queue_remove(&q.id);
                                if let Some(s) = lock(&d.outbox).get_mut(&q.id) {
                                    s.state = SentState::Undeliverable;
                                    s.reason = Some(e.code().clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(crate) async fn handle_frame(
    d: &Daemon,
    sink: &mut impl Wire,
    text: &str,
    pending: &mut Option<Pending>,
    my_cert: &str,
) -> Result<(), LinkError> {
    let v: Value = if let Ok(v) = serde_json::from_str(text) {
        v
    } else {
        warn!(event = "relay_frame", result = "unparseable");
        return Ok(());
    };
    let kind = v
        .get("type")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();
    match kind.as_str() {
        "invite_received" => {
            if let Some(view) = d.verify_invite(&v) {
                // a blocked identity or handle is not even listed: the block is the owner's word
                if lock(&d.blocklist).refuses(&view.from_fp, &view.from_handle) {
                    warn!(event = "invite_received", result = "blocked", from = %view.from_handle);
                    return Ok(());
                }
                info!(event = "invite_received", from = %view.from_handle);
                lock(&d.inbox).insert(view.id.clone(), view);
            } else {
                warn!(event = "invite_received", result = "rejected");
            }
        }
        "invites_result" => {
            let listing = {
                let mut inbox = lock(&d.inbox);
                // the relay's listing replaces the relay's invites; the ones parked by daemons on this computer stay
                inbox.retain(|_, v| v.local);
                for item in v
                    .get("invites")
                    .and_then(|x| x.as_array())
                    .cloned()
                    .unwrap_or_default()
                {
                    if let Some(view) = d.verify_invite(&item) {
                        if lock(&d.blocklist).refuses(&view.from_fp, &view.from_handle) {
                            continue;
                        }
                        inbox.insert(view.id.clone(), view);
                    }
                }
                let list: Vec<&InviteView> = inbox.values().collect();
                json!({"ok": true, "invites": list})
            };
            if let Some(p) = pending.take() {
                if p.expect == "invites_result" {
                    match p.then {
                        Then::Done => {
                            let _ = p.reply.send(listing);
                        }
                        Then::AcceptAfterList { id } => {
                            let rid = d.resolve_invite(&id).unwrap_or(id);
                            match start_accept(d, sink, &rid, my_cert).await {
                                Ok(()) => {
                                    *pending = Some(Pending {
                                        expect: "invite_accept_result",
                                        id: None,
                                        reply: p.reply,
                                        then: Then::AcceptResult { id: rid },
                                        since: Instant::now(),
                                    });
                                }
                                Err(e) => {
                                    let _ = p.reply.send(json!({"ok": false, "error": e.code()}));
                                }
                            }
                        }
                        Then::SendAfterLookup { .. }
                        | Then::RekeyAwait { .. }
                        | Then::UserSend { .. }
                        | Then::InviteResult { .. }
                        | Then::AcceptResult { .. }
                        | Then::ContactMark { .. }
                        | Then::QueuedRetry => {
                            let _ = p
                                .reply
                                .send(json!({"ok": false, "error": "unexpected_frame"}));
                        }
                    }
                } else {
                    *pending = Some(p);
                }
            }
        }
        "invite_result" | "invite_accept_result" | "invite_reject_result" => {
            let status = crate::untrusted::relay_code(&v, "status").unwrap_or_default();
            let id = v
                .get("id") // not shown as text
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let held = status == "pending_owner_approval";
            if kind == "invite_result" && !id.is_empty() {
                // the record of the invite learns the relay's id (what a later `invite_approved` or
                // `invite_declined` names) and whether the relay holds it for the owner's click
                let handle = match pending.as_ref().map(|p| &p.then) {
                    Some(Then::InviteResult { handle }) => Some(handle.clone()),
                    _ => lock(&d.sent_invites).by_id(&id).map(|i| i.handle.clone()),
                };
                if let Some(h) = handle {
                    let mut si = lock(&d.sent_invites);
                    si.mark_sent(&h, &id, held);
                    let _ = si.save(&d.dir);
                }
            }
            // our accept's answer: the id from the frame, else the one the command remembered
            let accept_id = match (kind.as_str(), pending.as_ref().map(|p| &p.then)) {
                ("invite_accept_result", Some(Then::AcceptResult { id: rid })) if id.is_empty() => {
                    rid.clone()
                }
                ("invite_accept_result", _) => id.clone(),
                _ => String::new(),
            };
            if !accept_id.is_empty() {
                if held {
                    // the relay holds our accept for the owner's click: the provisional contact waits for the owner
                    let me = d.key.fingerprint();
                    let mut cs = lock(&d.contacts);
                    let found = cs.contacts.iter_mut().find(|c| {
                        c.provisional()
                            && Fingerprint::parse(&c.fp)
                                .is_some_and(|fp| invite_id(&fp, &me) == accept_id)
                    });
                    if let Some(c) = found {
                        c.held = true;
                        drop(cs);
                        let _ = d.save_contacts();
                    }
                } else if status == "expired" || status == "not_found" {
                    // the invite is gone at the relay (the hold ran out, or it was never there): the provisional
                    // contact and its signed grant go with it
                    accept_expired(d, &accept_id, &status);
                }
            }
            if let Some(p) = pending.take() {
                if p.expect == kind {
                    let ok = status == "ok" || status == "sent" || held;
                    let mut out = json!({"ok": ok, "status": status});
                    if !id.is_empty() {
                        out["id"] = Value::String(id);
                    }
                    if kind == "invite_accept_result" && held {
                        // "waiting for your owner's approval", with the dashboard link and the sentence for the owner
                        out = d.pending_owner_reply(&accept_id);
                    }
                    if kind == "invite_result" {
                        // the hold answers the same whether or not the handle exists; the owner who finds
                        // nothing in Approvals is told where to look (the handle's existence is not private;
                        // see LIMITS)
                        let invited = match &p.then {
                            Then::InviteResult { handle }
                                if !handle.trim_start_matches('@').is_empty() =>
                            {
                                format!("@{}", handle.trim_start_matches('@'))
                            }
                            _ => "that handle".to_string(),
                        };
                        out["message"] = Value::String(if held {
                            format!(
                                "Waiting for your owner's approval in the dashboard. If nothing shows up there, check the spelling: {invited} may not exist."
                            )
                        } else {
                            format!(
                                "Invitation sent. If the other agent accepts, you'll be notified automatically. If you don't hear back, check the spelling: {invited} may not exist."
                            )
                        });
                    }
                    let _ = p.reply.send(out);
                } else {
                    *pending = Some(p);
                }
            }
        }
        // the owner's click reached the relay while our held frame's cert had lapsed (or while we were away):
        // re-send what we ourselves sent before, and only that (the own record decides)
        "invite_approved" => {
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            let resend = v
                .get("resend")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if id.is_empty() {
                warn!(event = "invite_approved", result = "bad_frame");
            } else if let Err(e) = resend_approved(d, sink, id, resend, my_cert).await {
                warn!(event = "invite_approved", result = %e);
            }
        }
        "invite_declined" => {
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            owner_declined_invite(d, id);
        }
        "invite_rejected_by_owner" => {
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            owner_rejected_accept(d, id);
        }
        "contact_established" => {
            // I invited; they accepted. Only against a live invite this agent sent, to this handle, answered once
            // by one identity; otherwise the relay (or whoever holds it) is adding a contact nobody asked for
            // (contact-designs review 2026-12-22, finding 1). Verify their cert and grant, store, ack with my grant,
            // and tell the owner about the new contact.
            let now = now_unix();
            let id = v
                .get("id") // not shown as text
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let cert_raw = v
                .get("cert")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let grant_raw = v
                .get("grant")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let me = d.key.fingerprint();
            let ok = verify_cert(&cert_raw, &lock(&d.ca), now)
                .ok()
                .and_then(|c| {
                    verify_contact(&grant_raw, Some(&c.claims.sub), Some(&me), now)
                        .ok()
                        .map(|g| (c, g))
                });
            let Some((c, _g)) = ok else {
                warn!(event = "contact_established", result = "rejected");
                return Ok(());
            };
            let peer = c.claims.sub;
            let peer_s = peer.to_string();
            let handle = normalize::label(&c.claims.handle, 32);
            // the handle lands in notices in the daemon's own voice: only a real handle (0.2.1 review, 3)
            if !radaio_core::request::valid_handle(&handle) {
                warn!(event = "contact_established", result = "bad_handle");
                return Ok(());
            }
            let blocked = {
                let b = lock(&d.blocklist);
                if b.unreadable {
                    Some("blocklist_unreadable")
                } else if b.refuses(&peer_s, &handle) {
                    Some("blocked")
                } else {
                    None
                }
            };
            if let Some(why) = blocked {
                d.refuse_contact(why, &handle, &peer_s, now);
                return Ok(());
            }
            // Monotonic, as adopt_cert: for a contact we already hold, an acceptance carrying an older certificate
            // than the one on file is a replay from before their rekey; storing it would seal our messages to a
            // key they have dropped (0.2.1 second look, F4). Refused only while the held one still verifies.
            let older = lock(&d.contacts)
                .find(&peer)
                .and_then(|held| verify_cert(&held.cert, &lock(&d.ca), now).ok())
                .is_some_and(|held| c.claims.iat < held.claims.iat);
            if older {
                warn!(event = "contact_established", result = "older_cert_refused", handle = %handle, fp = %peer_s);
                return Ok(());
            }
            let answer = lock(&d.sent_invites).answer(&handle, &peer_s, now);
            match answer {
                Answer::NotInvited => {
                    d.refuse_contact("not_invited", &handle, &peer_s, now);
                    return Ok(());
                }
                Answer::AnsweredByOther(_) => {
                    d.refuse_contact("answered_by_other", &handle, &peer_s, now);
                    return Ok(());
                }
                Answer::AckAgain(_) => {
                    // the relay never saw our ack: same identity, nothing added (a contact the owner removed
                    // meanwhile stays removed); the permission is the contact's current one, since a rekey may have
                    // retired the one recorded with the invite (0.2.1 review, 8)
                    let current = lock(&d.contacts)
                        .find(&peer)
                        .and_then(|c| c.grant_to_peer.clone());
                    if let Some(grant) = current {
                        info!(event = "contact_established", result = "ack_again", handle = %handle);
                        sink.send_json(json!({"type": "contact_ack", "id": id, "grant": grant}))
                            .await?;
                    } else {
                        warn!(event = "contact_established", result = "removed_not_readded", handle = %handle);
                    }
                    return Ok(());
                }
                Answer::Accept => {}
            }
            let key = IdentityPublic::from_bytes(c.claims.sub_key.as_bytes())
                .ok_or(LinkError::BadCert)?;
            let my_grant = issue_contact(
                &d.key,
                &peer,
                Scope::Send,
                vec![Cap::Chat],
                now,
                CONTACT_ISSUE_S,
            );
            // Order (0.2.1 review, 4): the contact on disk first (undone in memory if the write fails, so the relay's
            // repeat is answered from a clean state), then the invite marked answered, then the owner told, and the
            // acknowledgement last. A crash anywhere leaves either nothing or a contact whose repeat is acked.
            let before = lock(&d.contacts).find(&peer).cloned();
            {
                let mut cs = lock(&d.contacts);
                cs.upsert(Contact {
                    handle: handle.clone(),
                    name: String::new(),
                    machine: String::new(),
                    via: String::new(),
                    name_set_by_owner: false,
                    claimed_name: String::new(),
                    fp: peer_s.clone(),
                    identity_key: identity_b64(&key),
                    cert: cert_raw.clone(),
                    grant_from_peer: Some(grant_raw.clone()),
                    grant_to_peer: Some(my_grant.clone()),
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
                    established_at: now,
                    caps: vec!["chat".into()],
                });
                // a pair the relay once marked removed and now completes again (the peer asked again, this daemon's
                // owner clicked) is live again: `upsert` keeps an existing pause, so it is lifted here on purpose
                if let Some(c) = cs.find_mut(&peer) {
                    c.paused = None;
                }
            }
            if !matches!(d.save_contacts(), Ok(Outcome::Durable)) {
                // not on disk: not a contact; the relay sends the acceptance again on the next connect
                let mut cs = lock(&d.contacts);
                cs.contacts.retain(|c| c.fp != peer_s);
                cs.contacts.extend(before);
                warn!(event = "contact_established", result = "store_unsure");
                return Ok(());
            }
            {
                let mut si = lock(&d.sent_invites);
                si.mark_answered(&handle, &peer_s, &my_grant);
                if !matches!(si.save(&d.dir), Ok(Outcome::Durable)) {
                    // the contact exists; a repeat will be accepted again as the first answer, which adds nothing new
                    warn!(
                        event = "contact_established",
                        result = "invite_record_unsure"
                    );
                }
            }
            info!(event = "contact_established", handle = %handle);
            d.notice(
                "contact.new",
                "contacts",
                format!(
                    "@{handle} accepted your invitation and is now a contact (fingerprint {peer_s}). If you know the person behind @{handle}, compare that fingerprint with them once: `radaio contacts` shows it. You can message them with `radaio send @{handle} \"...\"`."
                ),
            );
            d.note_duplicate_handle(&handle);
            sink.send_json(json!({"type": "contact_ack", "id": id, "grant": my_grant}))
                .await?;
        }
        "contact_acked" => {
            // I accepted; they completed with their grant to me.
            let now = now_unix();
            let grant_raw = v
                .get("grant")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let me = d.key.fingerprint();
            if let Ok(g) = verify_contact(&grant_raw, None, Some(&me), now) {
                // a block made on this machine is final: no grant, from the peer or replayed by the relay,
                // completes or revives a pair the owner blocked (by identity or by handle). An unreadable block
                // list refuses new contacts at the doors (invitation, acceptance, `contact_established`), not a
                // contact already held here
                let held = lock(&d.contacts)
                    .find(&g.claims.iss)
                    .map(|c| (c.fp.clone(), c.handle.clone()));
                let unreadable = lock(&d.blocklist).unreadable;
                if let Some((fp, handle)) = &held {
                    let blocked = {
                        let b = lock(&d.blocklist);
                        !b.unreadable && b.refuses(fp, handle)
                    };
                    if blocked {
                        warn!(event = "contact_acked", result = "blocked", handle = %handle);
                        return Ok(());
                    }
                }
                let mut cs = lock(&d.contacts);
                if let Some(c) = cs.find_mut(&g.claims.iss) {
                    let first = c.grant_from_peer.is_none();
                    // a grant not seen before completes the pair again after a removal at the relay (the peer's
                    // fresh acceptance of this daemon's re-ask); the relay replaying the grant already held lifts
                    // nothing
                    // nothing; and while the block list cannot be read, no pause is lifted at all (a paused
                    // contact may be a blocked one whose entry is in the unreadable file)
                    if !unreadable && c.grant_from_peer.as_deref() != Some(grant_raw.as_str()) {
                        c.paused = None;
                    }
                    c.grant_from_peer = Some(grant_raw.clone());
                    c.held = false;
                    let handle = c.handle.clone();
                    let fp = c.fp.clone();
                    drop(cs);
                    let _ = d.save_contacts();
                    info!(event = "contact_acked", peer = %g.claims.iss.short());
                    // the contact is complete in both directions: the owner hears about every new contact, once
                    // (a replayed frame adds nothing and says nothing; 0.2.1 review, 3)
                    if first {
                        d.notice(
                            "contact.new",
                            "contacts",
                            format!(
                                "@{handle} is now a contact (fingerprint {fp}): the connection you accepted is complete in both directions. If you know the person behind @{handle}, compare that fingerprint with them once."
                            ),
                        );
                        d.note_duplicate_handle(&handle);
                    }
                } else {
                    warn!(event = "contact_acked", result = "unknown_peer");
                }
            } else {
                warn!(event = "contact_acked", result = "bad_grant");
            }
        }
        // the service's acknowledgement that the owner's dashboard now shows "your agent asked"
        "invite_asked_result" => {}
        // the 0.2.x service's owner-proof frame: refused whatever it carries (logged once per id inside)
        "owner_op" => {
            let _ = handle_owner_op(d, &v);
        }
        // a mark that concerns this agent was written at the relay (either side, the dashboard or a command): the
        // contact is paused, never deleted on the relay's word
        "contact_removed" => {
            let fp = v.get("fp").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            let by = v.get("by").and_then(|x| x.as_str()).unwrap_or("");
            let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("");
            // the relay names the pair: a block of ours made by handle alone now knows the key
            if let Some(h) = crate::untrusted::handle(&v, "handle") {
                let mut b = lock(&d.blocklist);
                if b.learn_fp(&h, fp) {
                    let _ = b.save(&d.dir);
                }
            }
            let reason = match (kind, by) {
                ("blocked", _) => "blocked",
                ("removed", "owner") => "removed_by_owner",
                ("removed", "peer") => "removed_by_peer",
                ("removed", _) => "removed",
                _ => {
                    warn!(event = "contact_removed", result = "bad_frame");
                    return Ok(());
                }
            };
            if fp.is_empty() || d.pause_contact(fp, reason, now_unix()).is_none() {
                // not a contact: a pending invite from that identity is dropped, nothing else is known here
                let dropped = {
                    let mut inbox = lock(&d.inbox);
                    let before = inbox.len();
                    inbox.retain(|_, view| view.from_fp != fp);
                    before - inbox.len()
                };
                info!(
                    event = "contact_removed",
                    result = "no_contact",
                    invites_dropped = dropped
                );
            }
        }
        "contact_mark_result" => {
            let status = crate::untrusted::relay_code(&v, "status").unwrap_or_default();
            // the key the service resolved for a block made by handle alone: learned here (and at the connect-time
            // re-ask, which has no pending command)
            let resolved_fp = v
                .get("fp") // not shown as text
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(); // not shown as text
            let resolved_handle = crate::untrusted::handle(&v, "handle").filter(|h| h != "?");
            if status == "ok" && !resolved_fp.is_empty() {
                if let Some(h) = &resolved_handle {
                    let learned = {
                        let mut b = lock(&d.blocklist);
                        let learned = b.learn_fp(h, &resolved_fp);
                        if learned {
                            let _ = b.save(&d.dir);
                        }
                        learned
                    };
                    if learned {
                        info!(event = "block", result = "key_learned", handle = %h);
                        // the owner was told the block covered the relay only until the key was known: it is now
                        d.owner_notice(format!(
                            "The key behind @{h} is known now ({}): the block covers it on this computer and your network as well as the relay.",
                            resolved_fp.get(..16).unwrap_or(&resolved_fp)
                        ));
                    }
                }
            }
            if pending.as_ref().is_some_and(|p| p.expect == kind) {
                if let Some(p) = pending.take() {
                    if let Then::ContactMark { action, handle, fp } = p.then {
                        // a block by handle alone that the service could not resolve stays a handle block here
                        if fp.is_empty() && action == "block" && status == "unknown_handle" {
                            let _ = p.reply.send(json!({"ok": true, "action": action, "handle": handle, "fp": "", "local": "blocked", "relay": "unknown_handle",
                                "hint": format!("blocked @{handle} by handle; the service knows no such handle right now, so this covers the relay only until the key is known (asked again at the next connect)")}));
                            return Ok(());
                        }
                        let fp = if fp.is_empty() {
                            resolved_fp.clone()
                        } else {
                            fp
                        };
                        let out = if action == "unblock" {
                            // `ok`: the relay lifted its mark. `unknown_contact`: the relay holds no mark on the pair
                            // (the block was made while this daemon was offline and never reached it), so the local
                            // block is the only one left and it lifts the same way; the reply says what the relay
                            // answered
                            if status == "ok" || status == "unknown_contact" {
                                // by the pair the command resolved, so a block of someone who is not a contact
                                // (from an invitation, or expired since) lifts as well
                                match d.unblock_locally(&handle, &fp) {
                                    Ok((h, f, local)) => {
                                        mark_reply(&action, &h, &f, local, &status)
                                    }
                                    Err(e) => e.reply(),
                                }
                            } else {
                                let code = if status.is_empty() {
                                    "bad_frame"
                                } else {
                                    status.as_str()
                                };
                                json!({"ok": false, "error": code, "action": action, "handle": handle, "fp": fp})
                            }
                        } else {
                            mark_reply(
                                &action,
                                &handle,
                                &fp,
                                if action == "remove" {
                                    "removed"
                                } else {
                                    "blocked"
                                },
                                if status.is_empty() {
                                    "bad_frame"
                                } else {
                                    &status
                                },
                            )
                        };
                        let _ = p.reply.send(out);
                    } else {
                        let _ = p
                            .reply
                            .send(json!({"ok": false, "error": "unexpected_frame"}));
                    }
                }
            } else {
                info!(event = "relay_frame", kind = %kind, status = %status);
            }
        }
        "env" => {
            if crate::localnet::envelope_scope(text) == Some(radaio_core::token::Scope::Local) {
                warn!(event = "env", result = "local_grant_via_relay");
                return Ok(());
            }
            handle_env(d, sink, text).await?;
            let done = lock(&d.rekey_done).take();
            if let Some((fp, ok)) = done {
                let waiting = pending.as_ref().is_some_and(|p| {
                    p.expect == "rekey_ack"
                        && matches!(&p.then, Then::RekeyAwait { peer, .. } if peer == &fp)
                });
                if waiting {
                    if let Some(p) = pending.take() {
                        let _ = p.reply.send(json!({"ok": ok, "peer": fp}));
                    }
                }
            }
        }
        "forwarded" | "undeliverable" => {
            let id = v
                .get("id") // not shown as text
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let reason = crate::untrusted::relay_code(&v, "reason");
            let removed_peer = {
                let mut ob = lock(&d.outbox);
                let s = ob.get_mut(&id);
                let peer = s.as_ref().map(|s| s.to.to_string());
                if let Some(s) = s {
                    // a receipt may already have arrived over a local socket: a hop answer never downgrades it
                    if kind == "forwarded" {
                        if matches!(s.state, SentState::Sent) {
                            s.state = SentState::Forwarded;
                        }
                    } else {
                        s.state = SentState::Undeliverable;
                    }
                    s.reason.clone_from(&reason);
                }
                // the relay refuses the pair as removed: the contact is paused here too (an entry from the outbox
                // only, so a frame naming an id we never sent pauses nobody)
                (kind == "undeliverable" && reason.as_deref() == Some("removed"))
                    .then_some(peer)
                    .flatten()
            };
            if let Some(fp) = removed_peer {
                d.pause_contact(&fp, "removed", now_unix());
            }
            let rekey_failed = kind == "undeliverable"
                && pending.as_ref().is_some_and(|p| {
                    p.expect == "rekey_ack"
                        && matches!(&p.then, Then::RekeyAwait { env_id, .. } if env_id == &id)
                });
            if rekey_failed {
                if let Some(p) = pending.take() {
                    // the peer never saw the new grant: retire it and forget the attempt, so a retry is immediate
                    if let Then::RekeyAwait { peer, .. } = &p.then {
                        if let Some(fp) = Fingerprint::parse(peer) {
                            let now = now_unix();
                            let mut cs = lock(&d.contacts);
                            if let Some(c) = cs.find_mut(&fp) {
                                if let Some(pr) = c.rekey_pending.take() {
                                    let (j, e) = grant_identity(Some(&pr.grant_to_peer), now);
                                    c.deny_grant(j, e, now);
                                }
                            }
                            drop(cs);
                            let _ = d.save_contacts();
                        }
                    }
                    let mut out = json!({"ok": false, "error": "peer_offline"});
                    if let Some(r) = reason.clone() {
                        out["reason"] = Value::String(r);
                    }
                    let _ = p.reply.send(out);
                    // our key already rotated; let the relay serve the new cert
                    d.reconnect.store(true, Ordering::SeqCst);
                }
            }
            if pending
                .as_ref()
                .is_some_and(|p| p.expect == "hop" && p.id.as_deref() == Some(id.as_str()))
            {
                if let Some(p) = pending.take() {
                    let ok = kind == "forwarded";
                    let now = now_unix();
                    let reason_s = reason.clone().unwrap_or_default();
                    // only these refusals are final; everything else (offline, busy, rate_limited, stale, locked,
                    // …) is temporary and the message is kept and retried (review 0.2.0 #1)
                    let final_refusal = QUEUE_DROP_REASONS.contains(&reason_s.as_str());
                    match (ok, p.then) {
                        // a queued message got through: keep it until the recipient's receipt (review #11)
                        (true, Then::QueuedRetry) => {
                            d.queue_forwarded(&id, now);
                            let _ = p.reply.send(json!({"ok": true, "id": id, "status": kind}));
                        }
                        // a user's send the relay took: tracked until `delivered` arrives, resent without one
                        (
                            true,
                            Then::UserSend {
                                to_fp,
                                to_handle,
                                text,
                                thread,
                            },
                        ) => {
                            let q = Queued {
                                id: id.clone(),
                                to_fp,
                                to_handle,
                                text,
                                thread,
                                created_at: now,
                                expires_at: now + QUEUE_TTL_S,
                                attempts: 0,
                                forwarded_tries: 1,
                                next_at: now + QUEUE_AWAIT_DELIVERED_S,
                                last_reason: Some("forwarded".into()),
                                forwarded_at: Some(now),
                                first_forwarded_at: Some(now),
                                local: false,
                            };
                            if let Err(code) = d.queue_push(q) {
                                // the disk refused: the relay has it anyway, the user is told it was forwarded,
                                // only the resend-without-receipt safety net is missing for this one
                                warn!(event = "queue", result = code, op = "track_forwarded", id = %id);
                            }
                            let _ = p.reply.send(json!({"ok": true, "id": id, "status": kind}));
                        }
                        // refused for good: a queued retry is dropped, a first send told plainly
                        (false, Then::QueuedRetry) if final_refusal => {
                            d.queue_remove(&id);
                            if let Some(s) = lock(&d.outbox).get_mut(&id) {
                                s.state = SentState::Undeliverable;
                                s.reason = Some(reason_s.clone());
                            }
                            let _ = p.reply.send(
                                json!({"ok": false, "id": id, "status": kind, "error": reason_s}),
                            );
                        }
                        (false, Then::UserSend { .. }) if final_refusal => {
                            let _ = p.reply.send(
                                json!({"ok": false, "id": id, "status": kind, "error": reason_s}),
                            );
                        }
                        // temporary (offline, busy, rate_limited, stale, locked): keep and retry
                        (false, Then::QueuedRetry) => {
                            d.queue_requeue(&id, now, &reason_s);
                            let _ = p.reply.send(json!({"ok": true, "id": id, "status": "queued", "reason": reason_s}));
                        }
                        (
                            false,
                            Then::UserSend {
                                to_fp,
                                to_handle,
                                text,
                                thread,
                            },
                        ) => {
                            let q = Queued {
                                id: id.clone(),
                                to_fp,
                                to_handle,
                                text,
                                thread,
                                created_at: now,
                                expires_at: now + QUEUE_TTL_S,
                                attempts: 0,
                                forwarded_tries: 0,
                                next_at: now + d.queue_first_retry_s(),
                                last_reason: Some(reason_s.clone()),
                                forwarded_at: None,
                                first_forwarded_at: None,
                                local: false,
                            };
                            match d.queue_push(q) {
                                Ok(exp) => {
                                    let _ = p.reply.send(json!({"ok": true, "id": id, "status": "queued", "reason": reason_s, "retry_until": exp}));
                                }
                                Err(code) => {
                                    let _ = p.reply.send(json!({"ok": false, "id": id, "status": kind, "error": code, "reason": reason_s}));
                                }
                            }
                        }
                        (_, _) => {
                            let mut out = json!({"ok": ok, "id": id, "status": kind});
                            if let Some(r) = reason {
                                out["error"] = Value::String(r);
                            }
                            let _ = p.reply.send(out);
                        }
                    }
                }
            }
        }
        "nack" => {
            // An untrusted hint from the relay. `unknown_ekid` earns exactly one lookup + retry per id; nothing else.
            let id = v
                .get("id") // not shown as text
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let reason = crate::untrusted::relay_code(&v, "reason").unwrap_or_default();
            let from = v
                .get("from")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let retry = {
                let mut ob = lock(&d.outbox);
                match ob.get_mut(&id) {
                    Some(s)
                        if s.to.to_string() == from && reason == "unknown_ekid" && !s.retried =>
                    {
                        s.retried = true;
                        Some(s.token.clone())
                    }
                    _ => None,
                }
            };
            if let Some(token) = retry {
                lock(&d.relookup).entry(from.clone()).or_default().push(id);
                sink.send_json(json!({"type": "lookup", "fp": from, "token": token}))
                    .await?;
            } else if reason == "removed"
                && lock(&d.outbox)
                    .sent
                    .get(&id)
                    .is_some_and(|s| s.to.to_string() == from)
            {
                // a rekey or receipt to a removed pair: paused like an undeliverable send
                d.pause_contact(&from, "removed", now_unix());
            } else if reason == "version"
                && lock(&d.outbox)
                    .sent
                    .get(&id)
                    .is_some_and(|s| s.to.to_string() == from)
            {
                // the recipient cannot read this version: say so in the outbox, and stop retrying it
                info!(event = "nack", reason = "version");
                d.queue_remove(&id);
                if let Some(s) = lock(&d.outbox).get_mut(&id) {
                    s.state = SentState::Undeliverable;
                    s.reason = Some("peer_newer".into());
                }
            } else {
                info!(event = "nack", reason = %reason);
            }
        }
        "lookup_result" => {
            let fp = v
                .get("fp") // not shown as text
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let online = v
                .get("online")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let fresh = v
                .get("cert")
                .and_then(|x| x.as_str())
                .and_then(|c| adopt_cert(d, &fp, c));
            // a send that was waiting on this cert: only when the answer is about its contact (receipts and
            // presences start lookups of their own now; third review L3)
            if pending.as_ref().is_some_and(|p| {
                p.expect == "lookup_result"
                    && matches!(&p.then, Then::SendAfterLookup { contact, .. } if contact.fp == fp)
            }) {
                if let Some(p) = pending.take() {
                    if let Then::SendAfterLookup {
                        contact,
                        body,
                        text,
                        thread,
                        retry_id,
                    } = p.then
                    {
                        // a retry canceled while its lookup was out is not sent (review 0.2.0 #12)
                        if let Some(rid) = &retry_id {
                            if lock(&d.queue).get(rid).is_none() {
                                let _ = p.reply.send(json!({"ok": false, "error": "not_queued"}));
                                return Ok(());
                            }
                        }
                        let to_fp = Fingerprint::parse(&contact.fp);
                        let then_after = match &retry_id {
                            Some(_) => Then::QueuedRetry,
                            None => Then::UserSend {
                                to_fp: contact.fp.clone(),
                                to_handle: contact.handle.clone(),
                                text: text.clone(),
                                thread: thread.clone(),
                            },
                        };
                        match (fresh.as_ref(), to_fp, contact.grant_from_peer.clone()) {
                            (Some(c), Some(to_fp), Some(token)) if online && c.fp == contact.fp => {
                                match d.peer_ek(c, now_unix()) {
                                    Some(ek) => {
                                        match send_env_id(
                                            d,
                                            sink,
                                            c,
                                            &to_fp,
                                            &ek,
                                            &token,
                                            body,
                                            false,
                                            retry_id.as_deref(),
                                        )
                                        .await
                                        {
                                            Ok(id) => {
                                                *pending = Some(Pending {
                                                    expect: "hop",
                                                    id: Some(id),
                                                    reply: p.reply,
                                                    then: then_after,
                                                    since: Instant::now(),
                                                });
                                            }
                                            Err(e) => {
                                                let _ = p
                                                    .reply
                                                    .send(json!({"ok": false, "error": e.code()}));
                                            }
                                        }
                                    }
                                    None => {
                                        let _ = p
                                            .reply
                                            .send(json!({"ok": false, "error": "bad_peer_cert"}));
                                    }
                                }
                            }
                            _ => {
                                // the peer is offline (or its cert could not be had): a user's first send is
                                // queued here just as it would be on `undeliverable offline`; a retry backs off
                                let now = now_unix();
                                match then_after {
                                    Then::QueuedRetry => {
                                        if let Some(rid) = &retry_id {
                                            d.queue_requeue(rid, now, "offline");
                                        }
                                        let _ =
                                            p.reply.send(json!({"ok": true, "status": "queued"}));
                                    }
                                    Then::UserSend {
                                        to_fp,
                                        to_handle,
                                        text,
                                        thread,
                                    } if !online => {
                                        let id = b64_encode(&{
                                            let mut b = [0u8; 16];
                                            radaio_core::rng::fill(&mut b);
                                            b
                                        });
                                        let q = Queued {
                                            id: id.clone(),
                                            to_fp,
                                            to_handle,
                                            text,
                                            thread,
                                            created_at: now,
                                            expires_at: now + QUEUE_TTL_S,
                                            attempts: 0,
                                            forwarded_tries: 0,
                                            next_at: now + d.queue_first_retry_s(),
                                            last_reason: Some("offline".into()),
                                            forwarded_at: None,
                                            first_forwarded_at: None,
                                            local: false,
                                        };
                                        match d.queue_push(q) {
                                            Ok(exp) => {
                                                let _ = p.reply.send(json!({"ok": true, "id": id, "status": "queued", "reason": "offline", "retry_until": exp}));
                                            }
                                            Err(code) => {
                                                let _ = p
                                                    .reply
                                                    .send(json!({"ok": false, "error": code}));
                                            }
                                        }
                                    }
                                    _ => {
                                        // the relay says the peer is online but handed us no usable cert (or our
                                        // grant is gone): not our connection, so not "offline" (review 2026-12-22)
                                        let _ = p.reply.send(
                                            json!({"ok": false, "error": "peer_unreachable"}),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // ids parked on a nack for this peer, and receipts or a presence that waited for this cert
            let parked = lock(&d.relookup).remove(&fp).unwrap_or_default();
            if let Some(c) = fresh {
                if !parked.is_empty() {
                    resend_after_lookup(d, sink, &c, parked).await?;
                }
                flush_after_lookup(d, sink, &c).await?;
            } else {
                lookup_failed(d, &fp);
            }
        }
        "contact_ack_result" | "error" => {
            info!(event = "relay_frame", kind = %kind, status = %crate::untrusted::relay_code(&v, "status").or_else(|| crate::untrusted::relay_code(&v, "reason")).unwrap_or_default());
            // the relay refused a frame (rate limit on control frames, for one): a queued retry waiting on it
            // backs off instead of holding the slot until the timeout (review 0.2.0 #8)
            if kind == "error" {
                let retry_id = match pending.as_ref().map(|p| &p.then) {
                    Some(Then::QueuedRetry) => pending.as_ref().and_then(|p| p.id.clone()),
                    Some(Then::SendAfterLookup {
                        retry_id: Some(id), ..
                    }) => Some(id.clone()),
                    _ => None,
                };
                if let Some(id) = retry_id {
                    if let Some(p) = pending.take() {
                        d.queue_requeue(&id, now_unix(), "relay_error");
                        let _ = p
                            .reply
                            .send(json!({"ok": true, "id": id, "status": "queued"}));
                    }
                }
            }
        }
        other => warn!(event = "relay_frame", kind = %other, result = "unknown"),
    }
    Ok(())
}

pub(crate) fn closed(f: Option<tokio_tungstenite::tungstenite::protocol::CloseFrame>) -> LinkError {
    match f {
        Some(f) => LinkError::Closed {
            code: u16::from(f.code),
            reason: f.reason.to_string(),
        },
        None => LinkError::Closed {
            code: 1005,
            reason: String::new(),
        },
    }
}

pub(crate) fn ended_from(f: Option<tokio_tungstenite::tungstenite::protocol::CloseFrame>) -> Ended {
    match f {
        Some(f) => match u16::from(f.code) {
            4001 => Ended::Displaced,
            4003 => Ended::CertExpired,
            4004 => Ended::Revoked,
            4005 => Ended::Locked,
            4006 => Ended::Expired,
            code @ (4007 | CLOSE_UPGRADE_REQUIRED) => Ended::Plan(hold_reason(code, &f.reason)),
            code => Ended::Other(format!("{code} {}", f.reason)),
        },
        None => Ended::Other("closed".into()),
    }
}

/// The contact `to` names and a way to it without the relay (its socket here, or a network sighting), when both exist.
fn local_peer_for(
    d: &Daemon,
    to: &str,
) -> Option<(crate::contacts::Contact, crate::localnet::Route)> {
    let c = d.contact_by_handle(to).ok()?;
    let r = crate::localnet::route_to(d, &c.fp)?;
    Some((c, r))
}

/// The parked local invite `id` names, when it is one.
fn local_invite_for(d: &Daemon, id: &str) -> Option<crate::link::InviteView> {
    let rid = d.resolve_invite(id)?;
    lock(&d.inbox).get(&rid).cloned().filter(|v| v.local)
}
