//! Contacts: the peers this agent has consented to talk with, with the keys and grants from the handshake
//!. One atomic file, durable-or-nothing; persist-before-effect callers check the outcome.

use crate::store::{Outcome, StateDir, StoreError};
use radaio_core::encoding::b64_encode;
use radaio_core::fp::Fingerprint;
use serde::{Deserialize, Serialize};
use std::fmt;

pub(crate) const CONTACTS_FILE: &str = "contacts.json";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Contact {
    /// Service-verified handle from the peer's cert, without `@`; empty for a contact paired without the service
    /// (this computer, the tailnet, a LAN). `@name` always means a handle; a local name is never shown with `@`.
    pub handle: String,
    /// The name a locally paired agent gave itself (its local certificate), as a label for people: free text
    /// without `@`, pinned to the key here. Empty for a relay-only contact.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Where the local pairing happened, in the daemon's words ("this computer", "your own machine on the
    /// tailnet (same login, 100.x)", "this LAN (192.168.x)"), for listings.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine: String,
    /// The transport of the local pairing: "unix", "tailnet", "lan"; empty for a relay contact.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub via: String,
    /// The owner chose `name` (`radaio rename`, `radaio accept --as`): a peer's own claim never overwrites it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub name_set_by_owner: bool,
    /// What the peer last called itself (its certificate), so a change is noted once.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub claimed_name: String,
    pub fp: String,
    /// Peer identity public key, base64url.
    pub identity_key: String,
    /// The peer's device cert as last seen (holds its current encryption key).
    pub cert: String,
    /// Grant the peer issued to me (I present it when sending to the peer). `None` until their side completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_from_peer: Option<String>,
    /// Grant I issued to the peer (kept so renewal and removal know what is out there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_to_peer: Option<String>,
    /// The grants of a local pairing (scope `local`), when this contact is also a relay contact: one entry, two
    /// ways to reach it; the relay grants stay in `grant_from_peer`/`grant_to_peer`. For a contact paired only
    /// locally the local grants are in the main fields and these repeat them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_grant_from_peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_grant_to_peer: Option<String>,
    pub established_at: u64,
    /// Local policy: which capabilities I honour from this peer (effective caps = grant ∩ this).
    #[serde(default = "default_caps")]
    pub caps: Vec<String>,
    /// Grants I issued to this peer that a rekey superseded: an envelope presenting one of these
    /// is dropped even though the token still verifies. Pruned at each grant's own expiry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_grants: Vec<DeniedGrant>,
    /// I started a rekey with this peer and wait for its `rekey_ack`; the new grant is live for the ack only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey_pending: Option<PendingRekey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekeyed_at: Option<u64>,
    /// Every completed rekey with this peer, newest last, bounded: who started it and the encryption-key
    /// fingerprints before and after on both sides. The owner-visible record (decision 2026-12-20).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rekey_log: Vec<RekeyEvent>,
    /// When inbound `rekey` requests from this peer were applied (last 24 h): more than three a day is refused
    /// and surfaced as suspicious instead of applied.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound_rekeys: Vec<u64>,
    /// When the owner was last warned about this peer's excess rekeys: one SUSPICIOUS notice per contact per
    /// 24 h, so a misbehaving peer cannot flood the inbox with warnings about itself (review at 6153edd).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspicious_notified_at: Option<u64>,
    /// The relay said this pair is removed or blocked (`contact_removed`, `undeliverable removed`, or
    /// `ready.removals` at connect): nothing is sent to or taken from this contact, and it is never deleted on the
    /// relay's word; the entry goes when its permissions have expired, or with `radaio contacts remove`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<Paused>,
    /// The relay holds our `invite_accept` for the owner's click (`invite_accept_result` said
    /// `pending_owner_approval`). Meaningful only while the contact is provisional.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
}

/// A provisional contact (our accept sent, the other side's permission not back) is dropped after this long: the
/// invite's 24 h plus the relay's 24 h hold on the accept, plus skew.
pub(crate) const PROVISIONAL_TTL_S: u64 = 48 * 3600 + 900;

/// Why and since when a contact is paused. `reason` is `removed_by_owner`, `removed_by_peer`, `blocked`, or
/// `removed` when the relay refused traffic without saying who marked the pair.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Paused {
    pub at: u64,
    pub reason: String,
}

impl Paused {
    /// The reason in the words the agent reads.
    pub(crate) fn describe(reason: &str) -> &'static str {
        Self::describe_for(reason, false)
    }

    /// The same, for a contact that exists only on this computer or network (`local`): the relay is never named
    /// for it, because it was never involved.
    pub(crate) fn describe_for(reason: &str, local: bool) -> &'static str {
        match (reason, local) {
            ("removed_by_owner", _) => "removed by your owner from the dashboard",
            ("removed_by_peer", _) => "removed by the other side",
            ("blocked", true) => "blocked on this machine",
            ("blocked", false) => "blocked",
            (_, true) => "removed or blocked on this machine",
            (_, false) => "removed or blocked at the relay",
        }
    }
}

/// Inbound rekeys from one contact accepted per 24 h; anything beyond is refused and reported.
pub(crate) const INBOUND_REKEYS_PER_DAY: usize = 3;
const REKEY_LOG_MAX: usize = 20;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RekeyEvent {
    pub at: u64,
    /// "me" (I ran `radaio rekey @peer`) or "peer"
    pub by: String,
    /// short fingerprints of the peer's encryption key before and after
    pub peer_ek: (String, String),
    /// short fingerprints of my encryption key before and after
    pub my_ek: (String, String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DeniedGrant {
    /// base64url jti of the superseded grant
    pub jti: String,
    pub exp: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingRekey {
    /// the fresh grant I issued to the peer with the `rekey` message; becomes `grant_to_peer` on ack
    pub grant_to_peer: String,
    /// jti of the grant it replaces, to deny once the ack lands
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_jti: Option<String>,
    pub old_exp: u64,
    pub started_at: u64,
    /// my encryption-key fingerprint before the rotation, for the log entry written on ack
    #[serde(default)]
    pub my_ek_before: String,
}

impl fmt::Debug for PendingRekey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PendingRekey(started {})", self.started_at)
    }
}

impl Contact {
    /// How this contact is written: `@handle` for a registered one, the bare local name otherwise.
    pub(crate) fn label(&self) -> String {
        if self.handle.is_empty() {
            self.name.clone()
        } else {
            format!("@{}", self.handle)
        }
    }

    /// Our accept went out but the other side's permission has not come back: not a contact yet. Nothing is sent
    /// to it, nothing taken from it, until `contact_acked` completes it (or it is dropped).
    pub(crate) fn provisional(&self) -> bool {
        self.grant_from_peer.is_none()
    }

    /// What a provisional contact waits for: `owner` while the relay holds our accept, else `peer`.
    pub(crate) fn waiting_for(&self) -> Option<&'static str> {
        if !self.provisional() {
            None
        } else if self.held {
            Some("owner")
        } else {
            Some("peer")
        }
    }

    /// Is this grant jti one a rekey retired? (`now` prunes entries whose grant has expired on its own.)
    pub(crate) fn grant_denied(&self, jti_b64: &str) -> bool {
        self.denied_grants.iter().any(|d| d.jti == jti_b64)
    }

    pub(crate) fn log_rekey(&mut self, ev: RekeyEvent) {
        self.rekey_log.push(ev);
        while self.rekey_log.len() > REKEY_LOG_MAX {
            self.rekey_log.remove(0);
        }
    }

    /// Count this inbound rekey against the daily window. `false` = over the limit, do not apply.
    pub(crate) fn admit_inbound_rekey(&mut self, now: u64) -> bool {
        self.inbound_rekeys.retain(|t| *t + 86_400 > now);
        if self.inbound_rekeys.len() >= INBOUND_REKEYS_PER_DAY {
            return false;
        }
        self.inbound_rekeys.push(now);
        true
    }

    /// Should a refused rekey produce a SUSPICIOUS notice now? Once per 24 h per contact; the refusal itself is
    /// logged every time.
    pub(crate) fn note_suspicious(&mut self, now: u64) -> bool {
        match self.suspicious_notified_at {
            Some(t) if t + 86_400 > now => false,
            _ => {
                self.suspicious_notified_at = Some(now);
                true
            }
        }
    }

    pub(crate) fn deny_grant(&mut self, jti: Option<String>, exp: u64, now: u64) {
        self.denied_grants.retain(|d| d.exp > now);
        if let Some(j) = jti {
            if !self.grant_denied(&j) {
                self.denied_grants.push(DeniedGrant { jti: j, exp });
            }
        }
    }
}

fn default_caps() -> Vec<String> {
    vec!["chat".to_string()]
}

impl fmt::Debug for Contact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Contact")
            .field("handle", &self.handle)
            .field("fp", &&self.fp[..8])
            .field("mutual", &self.grant_from_peer.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Contacts {
    pub contacts: Vec<Contact>,
}

impl fmt::Debug for Contacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Contacts({})", self.contacts.len())
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ContactsError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("corrupt contacts file")]
    Corrupt,
}

impl Contacts {
    pub(crate) fn load(dir: &StateDir) -> Result<Self, ContactsError> {
        match dir.read(CONTACTS_FILE)? {
            Some(b) => serde_json::from_slice(&b).map_err(|_| ContactsError::Corrupt),
            None => Ok(Contacts::default()),
        }
    }

    pub(crate) fn save(&self, dir: &StateDir) -> Result<Outcome, ContactsError> {
        Ok(dir.write(
            CONTACTS_FILE,
            &radaio_core::encoding::json_bytes_pretty(self),
        )?)
    }

    #[allow(dead_code)] // the send path (decision 1) uses it
    pub(crate) fn find(&self, fp: &Fingerprint) -> Option<&Contact> {
        let s = fp.to_string();
        self.contacts.iter().find(|c| c.fp == s)
    }

    pub(crate) fn find_mut(&mut self, fp: &Fingerprint) -> Option<&mut Contact> {
        let s = fp.to_string();
        self.contacts.iter_mut().find(|c| c.fp == s)
    }

    pub(crate) fn find_fp_mut(&mut self, fp: &str) -> Option<&mut Contact> {
        self.contacts.iter_mut().find(|c| c.fp == fp)
    }

    /// Provisional contacts whose wait is over: the parked invite expired (`expired_fps`), or the accept is older
    /// than [`PROVISIONAL_TTL_S`] (the relay no longer holds it). Returns the handles removed.
    pub(crate) fn expire_provisional(&mut self, now: u64, expired_fps: &[String]) -> Vec<String> {
        let mut gone = Vec::new();
        self.contacts.retain(|c| {
            let drop = c.provisional()
                && (expired_fps.contains(&c.fp)
                    || now >= c.established_at.saturating_add(PROVISIONAL_TTL_S));
            if drop {
                gone.push(c.handle.clone());
            }
            !drop
        });
        gone
    }

    /// Paused contacts whose permissions have both lapsed (`expired(now)` says so per grant) are dropped: the
    /// pause came from the relay's word, the deletion from the passage of time. Returns the handles removed.
    pub(crate) fn expire_paused(
        &mut self,
        now: u64,
        grant_exp: impl Fn(Option<&str>) -> u64,
    ) -> Vec<String> {
        let mut gone = Vec::new();
        self.contacts.retain(|c| {
            let keep = c.paused.is_none()
                || grant_exp(c.grant_to_peer.as_deref()) > now
                || grant_exp(c.grant_from_peer.as_deref()) > now;
            if !keep {
                gone.push(c.handle.clone());
            }
            keep
        });
        gone
    }

    /// Insert or replace by fingerprint, keeping any grants already known that the new record lacks.
    pub(crate) fn upsert(&mut self, mut c: Contact) {
        if let Some(existing) = self.contacts.iter().position(|x| x.fp == c.fp) {
            let old = &self.contacts[existing];
            // one key, two ways to reach it: a local pairing never renames a relay contact (its handle stays
            // byte for byte), and a relay pairing keeps the local name and where it was made
            if c.handle.is_empty() {
                c.handle.clone_from(&old.handle);
            }
            if c.name.is_empty() {
                c.name.clone_from(&old.name);
                c.machine.clone_from(&old.machine);
                c.via.clone_from(&old.via);
            }
            // the owner's label wins over whatever a re-pairing brings
            if old.name_set_by_owner && !c.name_set_by_owner {
                c.name.clone_from(&old.name);
                c.name_set_by_owner = true;
            }
            // the peer's latest claim is kept even when the owner's name wins, so a change is noted once
            if c.claimed_name.is_empty() {
                c.claimed_name.clone_from(&old.claimed_name);
            }
            if c.grant_from_peer.is_none() {
                c.grant_from_peer.clone_from(&old.grant_from_peer);
            }
            if c.grant_to_peer.is_none() {
                c.grant_to_peer.clone_from(&old.grant_to_peer);
            }
            if c.local_grant_from_peer.is_none() {
                c.local_grant_from_peer
                    .clone_from(&old.local_grant_from_peer);
            }
            if c.local_grant_to_peer.is_none() {
                c.local_grant_to_peer.clone_from(&old.local_grant_to_peer);
            }
            if c.denied_grants.is_empty() {
                c.denied_grants.clone_from(&old.denied_grants);
            }
            if c.rekey_pending.is_none() {
                c.rekey_pending.clone_from(&old.rekey_pending);
            }
            if c.rekeyed_at.is_none() {
                c.rekeyed_at = old.rekeyed_at;
            }
            if c.rekey_log.is_empty() {
                c.rekey_log.clone_from(&old.rekey_log);
            }
            if c.inbound_rekeys.is_empty() {
                c.inbound_rekeys.clone_from(&old.inbound_rekeys);
            }
            if c.paused.is_none() {
                c.paused.clone_from(&old.paused);
            }
            if !c.held {
                c.held = old.held;
            }
            self.contacts[existing] = c;
        } else {
            self.contacts.push(c);
        }
    }
}

pub(crate) fn identity_b64(key: &radaio_core::identity::IdentityPublic) -> String {
    b64_encode(key.as_bytes())
}
