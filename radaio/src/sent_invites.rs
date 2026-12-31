//! The invites this agent sent (`invites-sent.json`): the only basis on which a `contact_established` frame is
//! accepted (review of the contact designs, 2026-12-22, finding 1: the relay used to be able to add a contact to
//! any agent by sending that frame unasked). One record per invited handle; it is answered at most once, by one
//! identity; a replay of the same acceptance (the relay never saw our ack) is answered again with the same grant;
//! anything else is refused and the owner told. Records live 48 h 15 min: the relay keeps an invite 24 h and the
//! acceptance for another 24 h.

use crate::store::{Outcome, StateDir, StoreError};
use serde::{Deserialize, Serialize};

pub(crate) const SENT_INVITES_FILE: &str = "invites-sent.json";
pub(crate) const BLOCKLIST_FILE: &str = "blocklist.json";
/// invite (24 h) + the relay holding the acceptance (24 h) + skew
pub(crate) const SENT_INVITE_TTL_S: u64 = 48 * 3600 + 900;
const SENT_INVITES_MAX: usize = 200;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SentInvite {
    /// the handle as invited, lowercase, without `@`
    pub handle: String,
    pub sent_at: u64,
    pub expires_at: u64,
    /// the identity that answered, once one has
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_by: Option<String>,
    /// the grant we issued to it (re-sent if the relay replays the acceptance because our ack was lost)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted: Option<String>,
    /// the relay's id for this invite (from `invite_result`), what `invite_approved` / `invite_declined` name
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// the note the invite carried, kept so a re-send after the owner's click carries the same one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// the relay holds the invite until the owner approves it in the dashboard (`pending_owner_approval`)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
    /// when the owner's approval reached this daemon (`invite_approved`, or `ready.approved` at connect)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<u64>,
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct SentInvites {
    pub items: Vec<SentInvite>,
}

/// What a `contact_established` frame may do, decided from the record for its handle.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// our invite, first answer: accept and record the identity
    Accept,
    /// the same identity again (our ack never reached the relay): ack again with this grant, change nothing
    AckAgain(String),
    /// no live invite to this handle: the relay made it up, or it is long expired
    NotInvited,
    /// the invite was already answered by another identity
    AnsweredByOther(String),
}

impl SentInvites {
    pub(crate) fn load(dir: &StateDir) -> Self {
        let mut s = match dir.read(SENT_INVITES_FILE) {
            Ok(Some(b)) => serde_json::from_slice::<SentInvites>(&b).unwrap_or_default(),
            _ => SentInvites::default(),
        };
        s.prune(radaio_core::time::now_unix());
        s
    }

    pub(crate) fn save(&self, dir: &StateDir) -> Result<Outcome, StoreError> {
        dir.write(
            SENT_INVITES_FILE,
            &radaio_core::encoding::json_bytes_pretty(self),
        )
    }

    fn prune(&mut self, now: u64) {
        self.items.retain(|i| i.expires_at > now);
    }

    pub(crate) fn normalize(handle: &str) -> String {
        handle.trim_start_matches('@').to_ascii_lowercase()
    }

    /// Record an invite about to be sent. Inviting a handle again is a deliberate act (review, 2026-12-22): it
    /// reopens the record, answered or not, so a contact removed and invited again within the record's life, or
    /// one whose handshake was interrupted, can be accepted; the record is kept before the frame goes out, so a
    /// crash in between leaves a harmless, expiring entry.
    pub(crate) fn record(&mut self, handle: &str, note: Option<&str>, now: u64) {
        self.prune(now);
        let h = Self::normalize(handle);
        if let Some(i) = self.items.iter_mut().find(|i| i.handle == h) {
            i.sent_at = now;
            i.expires_at = now + SENT_INVITE_TTL_S;
            i.accepted_by = None;
            i.granted = None;
            i.id = None;
            i.note = note.map(String::from);
            i.held = false;
            i.approved_at = None;
            return;
        }
        if self.items.len() >= SENT_INVITES_MAX {
            // answered records go first; a list full of open invites drops the oldest (fail closed: an acceptance
            // of the dropped invite is then refused with a notice, and inviting again reopens it; review 9)
            if let Some(i) = self.items.iter().position(|i| i.accepted_by.is_some()) {
                self.items.remove(i);
            } else {
                self.items.remove(0);
            }
        }
        self.items.push(SentInvite {
            handle: h,
            sent_at: now,
            expires_at: now + SENT_INVITE_TTL_S,
            accepted_by: None,
            granted: None,
            id: None,
            note: note.map(String::from),
            held: false,
            approved_at: None,
        });
    }

    /// The relay answered our invite to `handle` with its id (and whether it holds the invite for the owner).
    pub(crate) fn mark_sent(&mut self, handle: &str, id: &str, held: bool) {
        let h = Self::normalize(handle);
        if let Some(i) = self.items.iter_mut().find(|i| i.handle == h) {
            i.id = Some(id.to_string());
            i.held = held;
        }
    }

    /// The record of an invite this agent sent, by the relay's id: the own record that an `invite_approved` or
    /// `invite_declined` frame must match before anything is done.
    pub(crate) fn by_id(&self, id: &str) -> Option<&SentInvite> {
        self.items.iter().find(|i| i.id.as_deref() == Some(id))
    }

    /// The owner approved the held invite: no longer held, the time kept.
    pub(crate) fn mark_approved(&mut self, id: &str, now: u64) {
        if let Some(i) = self.items.iter_mut().find(|i| i.id.as_deref() == Some(id)) {
            i.held = false;
            i.approved_at = Some(now);
        }
    }

    /// The owner declined the held invite: the record goes (an acceptance can no longer be honoured).
    pub(crate) fn remove_by_id(&mut self, id: &str) -> Option<SentInvite> {
        let pos = self
            .items
            .iter()
            .position(|i| i.id.as_deref() == Some(id))?;
        Some(self.items.remove(pos))
    }

    pub(crate) fn answer(&mut self, handle: &str, fp: &str, now: u64) -> Answer {
        self.prune(now);
        let h = Self::normalize(handle);
        match self.items.iter().find(|i| i.handle == h) {
            None => Answer::NotInvited,
            Some(i) => match (&i.accepted_by, &i.granted) {
                (None, _) => Answer::Accept,
                (Some(by), Some(g)) if by == fp => Answer::AckAgain(g.clone()),
                (Some(by), None) if by == fp => Answer::Accept,
                (Some(by), _) => Answer::AnsweredByOther(by.clone()),
            },
        }
    }

    /// The invite to `handle` was answered by `fp`, who got `grant`.
    /// Forget every invite to `handle` and every invite `fp` answered (the owner removed that contact: a late or
    /// replayed acceptance must not add it back). Returns how many records went.
    pub(crate) fn forget(&mut self, handle: &str, fp: &str) -> usize {
        let h = Self::normalize(handle);
        let before = self.items.len();
        self.items
            .retain(|i| i.handle != h && (fp.is_empty() || i.accepted_by.as_deref() != Some(fp)));
        before - self.items.len()
    }

    pub(crate) fn mark_answered(&mut self, handle: &str, fp: &str, grant: &str) {
        let h = Self::normalize(handle);
        if let Some(i) = self.items.iter_mut().find(|i| i.handle == h) {
            i.accepted_by = Some(fp.to_string());
            i.granted = Some(grant.to_string());
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }
}

/// One block made with `radaio contacts block` or `radaio block`: the handle is blocked as well as the identity,
/// so the same peer re-registered under a new identity stays out.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Block {
    pub handle: String,
    pub fp: String,
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// `owner` (a command on this machine) or `self` (the agent's own block)
    pub by: String,
}

/// Identities and handles this agent refuses as contacts (`blocklist.json`: a JSON list of fingerprints,
/// `{"fps": [...]}`, or `{"fps": [...], "blocked": [{handle, fp, at, reason, by}]}`). Honoured so that a block,
/// once it exists, is never undone by an acceptance, an invite or a replayed frame. A file that exists but cannot
/// be read fails closed: every new contact is refused until it is fixed (review of 0.2.1, finding 7).
#[derive(Default)]
pub(crate) struct Blocklist {
    pub fps: Vec<String>,
    pub blocked: Vec<Block>,
    /// the file was there but not readable as either form: refuse everyone, say so
    pub unreadable: bool,
}

impl Blocklist {
    pub(crate) fn load(dir: &StateDir) -> Self {
        match dir.read(BLOCKLIST_FILE) {
            Ok(None) => Blocklist::default(),
            Ok(Some(b)) => {
                if let Some((fps, blocked)) = Self::parse(&b) {
                    Blocklist {
                        fps,
                        blocked,
                        unreadable: false,
                    }
                } else {
                    tracing::warn!(
                        event = "blocklist",
                        result = "unreadable",
                        hint = "blocklist.json is neither a JSON list of fingerprints nor {\"fps\": [...]}; every new contact is refused until it is fixed"
                    );
                    Blocklist {
                        fps: Vec::new(),
                        blocked: Vec::new(),
                        unreadable: true,
                    }
                }
            }
            Err(_) => {
                tracing::warn!(event = "blocklist", result = "unreadable", hint = "blocklist.json cannot be read; every new contact is refused until it is fixed");
                Blocklist {
                    fps: Vec::new(),
                    blocked: Vec::new(),
                    unreadable: true,
                }
            }
        }
    }

    fn parse(b: &[u8]) -> Option<(Vec<String>, Vec<Block>)> {
        #[derive(Deserialize)]
        struct Wrapped {
            #[serde(default)]
            fps: Vec<String>,
            #[serde(default)]
            blocked: Vec<Block>,
        }
        let (fps, blocked) = if let Ok(w) = serde_json::from_slice::<Wrapped>(b) {
            (w.fps, w.blocked)
        } else {
            (serde_json::from_slice::<Vec<String>>(b).ok()?, Vec::new())
        };
        let lower = |f: String| f.trim().to_ascii_lowercase();
        Some((
            fps.into_iter().map(lower).collect(),
            blocked
                .into_iter()
                .map(|mut x| {
                    x.fp = x.fp.trim().to_ascii_lowercase();
                    x.handle = SentInvites::normalize(&x.handle);
                    x
                })
                .collect(),
        ))
    }

    /// Writes the list in its full form. An unreadable file is never overwritten: the owner repairs it.
    pub(crate) fn save(&self, dir: &StateDir) -> Result<Outcome, StoreError> {
        #[derive(Serialize)]
        struct Wrapped<'a> {
            fps: &'a [String],
            blocked: &'a [Block],
        }
        dir.write(
            BLOCKLIST_FILE,
            &radaio_core::encoding::json_bytes_pretty(&Wrapped {
                fps: &self.fps,
                blocked: &self.blocked,
            }),
        )
    }

    /// Blocked by identity, or the list is unreadable (fail closed).
    pub(crate) fn contains(&self, fp: &str) -> bool {
        let fp = fp.to_ascii_lowercase();
        self.unreadable
            || self.fps.iter().any(|f| f == &fp)
            || self.blocked.iter().any(|b| b.fp == fp)
    }

    /// Blocked by identity or by handle (a blocked peer re-registered under a new identity keeps its handle), or
    /// the list is unreadable. An empty `fp` or `handle` matches nothing.
    pub(crate) fn refuses(&self, fp: &str, handle: &str) -> bool {
        let h = SentInvites::normalize(handle);
        (!fp.is_empty() && self.contains(fp))
            || self.unreadable
            || (!h.is_empty() && self.blocked.iter().any(|b| b.handle == h))
    }

    /// A block made by handle alone learns the identity behind it when the relay or an invitation names the pair:
    /// from then on the local path (which knows keys, not handles) refuses that key too. Returns whether anything
    /// changed.
    pub(crate) fn learn_fp(&mut self, handle: &str, fp: &str) -> bool {
        let h = SentInvites::normalize(handle);
        let fp = fp.trim().to_ascii_lowercase();
        if h.is_empty() || fp.is_empty() {
            return false;
        }
        let mut changed = false;
        for b in &mut self.blocked {
            if b.handle == h && b.fp.is_empty() {
                b.fp.clone_from(&fp);
                changed = true;
            }
        }
        if changed && !self.fps.contains(&fp) {
            self.fps.push(fp);
        }
        changed
    }

    /// Add a block (handle and identity); a second block of the same pair updates the reason and time.
    pub(crate) fn block(&mut self, b: Block) {
        if let Some(x) = self
            .blocked
            .iter_mut()
            .find(|x| x.fp == b.fp && x.handle == b.handle)
        {
            *x = b;
        } else {
            self.blocked.push(b);
        }
    }

    /// Remove every block naming this identity or handle; an empty `fp` or `handle` names nothing. Returns how
    /// many went.
    pub(crate) fn unblock(&mut self, fp: &str, handle: &str) -> usize {
        let fp = fp.to_ascii_lowercase();
        let h = SentInvites::normalize(handle);
        let before = self.blocked.len() + self.fps.len();
        self.blocked
            .retain(|b| (fp.is_empty() || b.fp != fp) && (h.is_empty() || b.handle != h));
        if !fp.is_empty() {
            self.fps.retain(|f| *f != fp);
        }
        before - self.blocked.len() - self.fps.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_answer_per_invite_from_one_identity() {
        let mut s = SentInvites::default();
        assert_eq!(s.answer("Bob", "fp1", 100), Answer::NotInvited);
        s.record("@Bob", Some("hi"), 100);
        assert_eq!(s.answer("bob", "fp1", 101), Answer::Accept);
        s.mark_answered("bob", "fp1", "grant-1");
        assert_eq!(
            s.answer("bob", "fp1", 102),
            Answer::AckAgain("grant-1".into())
        );
        assert_eq!(
            s.answer("bob", "fp2", 102),
            Answer::AnsweredByOther("fp1".into())
        );
        // inviting the handle again reopens the record: the next identity to answer is accepted (review 2026-12-22)
        s.record("bob", None, 103);
        assert_eq!(s.answer("bob", "fp2", 104), Answer::Accept);
        s.mark_answered("bob", "fp2", "grant-2");
        // expiry
        assert_eq!(
            s.answer("bob", "fp2", 103 + SENT_INVITE_TTL_S + 1),
            Answer::NotInvited
        );
        assert_eq!(s.len(), 0);
    }
}

#[cfg(test)]
mod blocklist_tests {
    use super::*;

    #[test]
    fn both_forms_are_read_and_an_unreadable_file_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("s")).unwrap();
        assert!(
            !Blocklist::load(&dir).contains("abc"),
            "no file: nobody blocked"
        );
        dir.write(BLOCKLIST_FILE, br#"["ABC"]"#).unwrap();
        let b = Blocklist::load(&dir);
        assert!(b.contains("abc") && !b.contains("xyz") && !b.unreadable);
        dir.write(BLOCKLIST_FILE, br#"{"fps":["abc"]}"#).unwrap();
        assert!(Blocklist::load(&dir).contains("abc"));
        // the full form: a block names the handle too, and survives a save
        dir.write(
            BLOCKLIST_FILE,
            br#"{"fps":["abc"],"blocked":[{"handle":"@Bob","fp":"DEF","at":5,"reason":"spam","by":"self"}]}"#,
        )
        .unwrap();
        let mut b = Blocklist::load(&dir);
        assert!(b.contains("def") && b.refuses("", "bob") && b.refuses("zzz", "BOB"));
        assert!(!b.refuses("zzz", "carol") && !b.refuses("", ""));
        assert_eq!(b.unblock("def", "bob"), 1);
        assert!(!b.refuses("def", "bob") && b.contains("abc"));
        b.save(&dir).unwrap();
        let b = Blocklist::load(&dir);
        assert!(b.contains("abc") && b.blocked.is_empty());
        dir.write(BLOCKLIST_FILE, br#"{"fps":["abc",]}"#).unwrap();
        let b = Blocklist::load(&dir);
        assert!(
            b.unreadable && b.contains("anyone"),
            "damaged: everyone refused"
        );
    }
}
