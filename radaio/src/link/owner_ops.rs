//! The owner's decisions: notices to the agent, and the refusal of `owner_op` frames (the daemon holds no owner
//! key and signs for nobody but its own agent).
use super::{b64_encode, json, lock, now_unix, warn, Daemon, LinkError, Outcome, Received, Value};

impl Daemon {
    /// A security notice for the owner, delivered like a message (inbox, hooks, MCP, `inbox --wait`) but from
    /// `radaio` itself: `from_fp` is our own fingerprint, so no receipt ever goes anywhere for it.
    pub(crate) fn owner_notice(&self, text: String) {
        self.notice("security.notice", "security", text);
    }

    /// The reply for an accept the owner must approve: not an error but a
    /// status the agent can act on, with the deep link to that request in the dashboard and one sentence to hand
    /// its human. The service was told the agent asked (`invite_asked`), so the dashboard row says so.
    pub(crate) fn pending_owner_reply(&self, id: &str) -> Value {
        let from = lock(&self.inbox)
            .get(id)
            .map(|v| crate::untrusted::shown(crate::untrusted::Kind::Handle, &v.from_handle))
            .unwrap_or_default();
        let service = lock(&self.agent)
            .service_url
            .trim_end_matches('/')
            .to_string();
        let url = format!("{service}/approvals/{id}");
        json!({
            "ok": true,
            "status": "pending_owner_approval",
            "id": id,
            "from": format!("@{from}"),
            "approvals_url": url,
            "message_for_owner": crate::messages::owner_message(&from, &url),
        })
    }

    /// The owner decided a contact request: tell the agent on every path it listens on (inbox, hooks, MCP events,
    /// channel, `inbox --wait`) as a daemon message of kind `contact.approved` / `contact.rejected`.
    pub(crate) fn decision_notice(&self, kind: &str, from_handle: &str) {
        let text = match kind {
            "contact.approved" => format!(
                "Your owner approved the contact request from @{from_handle}. Once `radaio contacts` shows @{from_handle} with send and receive, you can message them."
            ),
            _ => format!("Your owner rejected the contact request from @{from_handle}."),
        };
        self.notice(kind, "contacts", text);
    }

    /// A daemon-generated message (a security notice, an owner decision), delivered like a message (inbox, hooks,
    /// MCP, `inbox --wait`) but from `radaio` itself: `from_fp` is our own fingerprint, so no receipt ever goes
    /// anywhere for it.
    pub(crate) fn notice(&self, kind: &str, thread: &str, text: String) {
        self.notice_about(kind, thread, text, None);
    }

    /// `notice`, stamped with the contact (fingerprint) it is about, so it can be found again by that alone.
    pub(crate) fn notice_about(&self, kind: &str, thread: &str, text: String, about: Option<&str>) {
        let now = now_unix();
        let mut id = [0u8; 16];
        radaio_core::rng::fill(&mut id);
        let m = Received {
            id: b64_encode(&id),
            from_handle: "radaio".into(),
            from_name: None,
            from_fp: self.key.fingerprint().to_string(),
            text,
            thread: Some(thread.into()),
            reply_to: None,
            ts: now,
            stored_at: now,
            local: true,
            kind: Some(kind.into()),
            about: about.map(String::from),
        };
        let stored = {
            let mut inbox = lock(&self.messages);
            inbox.push(m.clone());
            let outcome = inbox.save(&self.dir);
            if matches!(outcome, Ok(Outcome::Durable)) {
                true
            } else {
                inbox.messages.pop_back();
                false
            }
        };
        if stored {
            let unread = lock(&self.messages).messages.len();
            let seq = self.record_event(&m);
            if self.fire_hook(&m, unread) {
                self.claim_event(seq, "hook");
            }
            let (taken, watched) = self.wake_waiters();
            // a consuming wait woken here has no relay connection at hand: its receipts go with the next one
            self.owe_read_receipts(taken);
            if watched {
                self.claim_event(seq, "watcher");
            }
            self.wake_event_waiters();
        }
    }
}

/// Ids whose refusal has been logged, at most this many (then the oldest is forgotten).
const OWNER_OP_REFUSED_MAX: usize = 1000;

/// An `owner_op` frame (the 0.2.x service's way of carrying a dashboard decision as a service-signed proof). The
/// daemon pins no owner key any more and accepts none: a contact permission is signed only on its own agent's
/// `accept` of an invite it holds, or for an acceptance of an invite it sent. Whatever the frame carries, nothing
/// is verified, sent or spent; the refusal is logged once per invite id and the error returned to the caller.
pub(crate) fn handle_owner_op(d: &Daemon, v: &Value) -> Result<(), LinkError> {
    let id = crate::untrusted::peer(v, "id").unwrap_or_default();
    let mut seen = lock(&d.owner_op_refused);
    if !seen.contains(&id) {
        if seen.len() >= OWNER_OP_REFUSED_MAX {
            seen.remove(0);
        }
        seen.push(id.clone());
        warn!(event = "owner_op", result = "refused_no_owner_key", action = %v["action"].as_str().unwrap_or(""), id = %id);
    }
    Err(LinkError::NoOwnerKey)
}
