//! What the daemon keeps on disk: the identity seed, the agent record (service URL, CA key, claim code), the current
//! device cert with its encryption-key seed. Everything else (sessions, replay sets, presence) is RAM.

use crate::store::{Outcome, StateDir, StoreError};
use radaio_core::encoding::{b64_decode, b64_encode};
use radaio_core::identity::{IdentityKey, IdentityPublic};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const IDENTITY_FILE: &str = "identity.key";
pub(crate) const AGENT_FILE: &str = "agent.json";
pub(crate) const CERT_FILE: &str = "cert.json";

#[derive(Debug, thiserror::Error)]
pub(crate) enum StateError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("corrupt {0}")]
    Corrupt(&'static str),
    #[error("not registered: run `radaio register` first")]
    NotRegistered,
    #[error("no cert: run `radaio cert` first")]
    NoCert,
}

/// Load the identity, creating it on first run. The file holds the 32-byte seed, nothing else.
pub(crate) fn load_or_create_identity(dir: &StateDir) -> Result<(IdentityKey, bool), StateError> {
    if let Some(bytes) = dir.read(IDENTITY_FILE)? {
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| StateError::Corrupt(IDENTITY_FILE))?;
        Ok((IdentityKey::from_seed(seed), false))
    } else {
        let key = IdentityKey::generate();
        let seed = key.seed();
        dir.write(IDENTITY_FILE, seed.as_ref())?;
        Ok((key, true))
    }
}

pub(crate) fn load_identity(dir: &StateDir) -> Result<IdentityKey, StateError> {
    match dir.read(IDENTITY_FILE)? {
        Some(bytes) => {
            let seed: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| StateError::Corrupt(IDENTITY_FILE))?;
            Ok(IdentityKey::from_seed(seed))
        }
        None => Err(StateError::NotRegistered),
    }
}

/// The agent record written by `radaio register`.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct AgentRecord {
    pub service_url: String,
    /// Public address without the `@`.
    #[serde(default)]
    pub handle: String,
    pub name: String,
    pub fp: String,
    /// Service CA public key, base64url, pinned at registration.
    pub ca_public_key: String,
    /// Shown to the human until the agent is claimed; whoever holds it can claim the agent, so it stays 0600.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_url: Option<String>,
    /// Relay id pinned from the first successful connect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_id: Option<String>,
    /// Webhook: every received text message is `POSTed` here as JSON; a `{"reply": "..."}` body in the response is
    /// sent back to the sender (`radaio hook <url>`; `radaio hook --clear`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_url: Option<String>,
    /// Extra request headers for the webhook (`radaio hook <url> --header 'Authorization: Bearer …'`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_headers: Vec<(String, String)>,
    /// Webhook signing secret (`--sign`): each POST carries `X-Webhook-Timestamp` and `X-Webhook-Signature-V2`,
    /// the hex HMAC-SHA256 of `"<timestamp>.<body>"` (the generic scheme Hermes and similar receivers verify).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_secret: Option<String>,
    /// How a received message is pushed when more than one push path is live: `single` (default) hands it to the
    /// first path that takes it (the configured hook target first, then live MCP subscribers in order), `all` fans
    /// it out to every path and leaves deduplication to the user. Pull paths (`inbox`, `events/poll`) are never gated.
    #[serde(default)]
    pub push_delivery: PushDelivery,
    /// Seconds before the first retry of a message queued on `offline` (`radaio config set queue_first_retry_s`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_first_retry_s: Option<u64>,
}

/// The field 0.2.x used for the service-held owner key. It is read only to be removed: the daemon signs a
/// contact permission for its own agent's `accept` or for an acceptance of an invite it sent, never for a key
/// the service published.
const LEGACY_OWNER_KEY: &str = "owner_key";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum PushDelivery {
    #[default]
    Single,
    All,
}

impl PushDelivery {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "single" => Some(Self::Single),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::All => "all",
        }
    }
}

impl fmt::Debug for AgentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentRecord")
            .field("service_url", &self.service_url)
            .field("name", &self.name)
            .field("fp", &self.fp)
            .finish_non_exhaustive()
    }
}

impl AgentRecord {
    pub(crate) fn ca_key(&self) -> Result<IdentityPublic, StateError> {
        let b = b64_decode(&self.ca_public_key).ok_or(StateError::Corrupt(AGENT_FILE))?;
        let arr: [u8; 32] = b.try_into().map_err(|_| StateError::Corrupt(AGENT_FILE))?;
        IdentityPublic::from_bytes(&arr).ok_or(StateError::Corrupt(AGENT_FILE))
    }
}

/// Load `agent.json`. A file written by 0.2.x may carry `owner_key`; it is dropped and the file rewritten without
/// it the first time any reader (the daemon or the CLI) loads it, so nothing on disk names a service-held key.
pub(crate) fn load_agent(dir: &StateDir) -> Result<AgentRecord, StateError> {
    let Some(b) = dir.read(AGENT_FILE)? else {
        return Err(StateError::NotRegistered);
    };
    let mut v: serde_json::Value =
        serde_json::from_slice(&b).map_err(|_| StateError::Corrupt(AGENT_FILE))?;
    let had_legacy_key = v
        .as_object_mut()
        .is_some_and(|o| o.remove(LEGACY_OWNER_KEY).is_some());
    let agent: AgentRecord =
        serde_json::from_value(v).map_err(|_| StateError::Corrupt(AGENT_FILE))?;
    if had_legacy_key {
        if matches!(save_agent(dir, &agent), Ok(Outcome::Durable)) {
            tracing::info!(event = "owner_key", result = "removed", file = AGENT_FILE);
        } else {
            tracing::warn!(
                event = "owner_key",
                result = "remove_failed",
                file = AGENT_FILE
            );
        }
    }
    Ok(agent)
}

pub(crate) fn save_agent(dir: &StateDir, a: &AgentRecord) -> Result<Outcome, StateError> {
    Ok(dir.write(AGENT_FILE, &radaio_core::encoding::json_bytes_pretty(a))?)
}

/// The current device cert plus the secret for the encryption key it names.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CertRecord {
    pub cert: String,
    pub exp: u64,
    pub jti: String,
    /// X-Wing decapsulation seed, base64url (32 B).
    pub ek_secret: String,
    /// X-Wing encapsulation key, base64url (1216 B), as published in the cert.
    pub ek_public: String,
    /// Legacy single previous key (older cert.json files); read, never written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<PreviousKey>,
    /// Earlier keys, each kept until its cert's exp + envelope ttl + skew so late messages still open
    ///; two rekeys in a day keep both.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_keys: Vec<PreviousKey>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PreviousKey {
    pub ek_secret: String,
    pub exp: u64,
}

impl fmt::Debug for PreviousKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PreviousKey(exp {})", self.exp)
    }
}

impl fmt::Debug for CertRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertRecord")
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

impl CertRecord {
    #[allow(dead_code)] // the daemon receive path (next commit) reads these
    pub(crate) fn ek_secret_bytes(&self) -> Result<Zeroizing<[u8; 32]>, StateError> {
        let b = b64_decode(&self.ek_secret).ok_or(StateError::Corrupt(CERT_FILE))?;
        let arr: [u8; 32] = b.try_into().map_err(|_| StateError::Corrupt(CERT_FILE))?;
        Ok(Zeroizing::new(arr))
    }

    pub(crate) fn new(
        cert: String,
        exp: u64,
        jti: [u8; 16],
        ek_secret: &[u8; 32],
        ek_public: &[u8],
        old: Option<CertRecord>,
    ) -> Self {
        let now = radaio_core::time::now_unix();
        let mut previous_keys: Vec<PreviousKey> = Vec::new();
        if let Some(o) = old {
            previous_keys.push(PreviousKey {
                ek_secret: o.ek_secret,
                exp: o.exp,
            });
            previous_keys.extend(o.previous_keys);
            previous_keys.extend(o.previous);
        }
        previous_keys.retain(|p| Self::still_openable(p.exp, now));
        CertRecord {
            cert,
            exp,
            jti: b64_encode(&jti),
            ek_secret: b64_encode(ek_secret),
            ek_public: b64_encode(ek_public),
            previous: None,
            previous_keys,
        }
    }

    /// A key stays usable for opening until its cert exp + max envelope ttl (300) + skew (120): a sender may
    /// legitimately have sealed to it that late under the freshness rule.
    pub(crate) fn still_openable(exp: u64, now: u64) -> bool {
        exp + 300 + 120 > now
    }

    /// Current key first, then every earlier key still inside its opening window.
    pub(crate) fn enc_secrets(
        &self,
        now: u64,
    ) -> Result<Vec<radaio_core::kem::EncSecret>, StateError> {
        let mut out = vec![radaio_core::kem::EncSecret::from_seed(
            *self.ek_secret_bytes()?,
        )];
        for p in self.previous_keys.iter().chain(self.previous.iter()) {
            if Self::still_openable(p.exp, now) {
                let b = b64_decode(&p.ek_secret).ok_or(StateError::Corrupt(CERT_FILE))?;
                let arr: [u8; 32] = b.try_into().map_err(|_| StateError::Corrupt(CERT_FILE))?;
                out.push(radaio_core::kem::EncSecret::from_seed(arr));
            }
        }
        Ok(out)
    }
}

pub(crate) fn load_cert(dir: &StateDir) -> Result<CertRecord, StateError> {
    match dir.read(CERT_FILE)? {
        Some(b) => serde_json::from_slice(&b).map_err(|_| StateError::Corrupt(CERT_FILE)),
        None => Err(StateError::NoCert),
    }
}

pub(crate) fn save_cert(dir: &StateDir, c: &CertRecord) -> Result<Outcome, StateError> {
    Ok(dir.write(CERT_FILE, &radaio_core::encoding::json_bytes_pretty(c))?)
}
