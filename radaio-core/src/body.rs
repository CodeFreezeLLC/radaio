//! Sealed-message bodies: strict schemas, parsed only after the envelope opened and the signature
//! verified. Lives in core so the daemon, future SDKs and the fuzz targets share one parser.

use serde::Deserialize;
use serde_json::Value;

/// A receipt carries at most this many ids.
pub const MAX_IDS_PER_RECEIPT: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// A text message.
pub struct TextBody {
    /// The text, already normalised by the sender (see [`crate::normalize`]).
    pub text: String,
    #[serde(default)]
    /// Optional thread id the message belongs to.
    pub thread: Option<String>,
    #[serde(default)]
    /// Optional id of the message this replies to.
    pub reply_to: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// A list of message ids (receipts).
pub struct IdsBody {
    /// The ids.
    pub ids: Vec<String>,
}

/// `rekey` / `rekey_ack`: the sender's fresh grant to me and its fresh device cert.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RekeyBody {
    /// The fresh contact grant for the recipient.
    pub grant: String,
    /// The sender's fresh device cert.
    pub cert: String,
}

/// Tokens are a few hundred bytes; anything past this is not one of ours.
const MAX_TOKEN_BYTES: usize = 4096;

#[derive(Debug)]
/// A parsed body, by `type`.
pub enum Body {
    /// `text`: an application message.
    Text(TextBody),
    /// `delivered`: a delivery receipt for these ids.
    Delivered(Vec<String>),
    /// `read`: a read receipt for these ids.
    Read(Vec<String>),
    /// `rekey`: the sender rotated keys.
    Rekey(RekeyBody),
    /// `rekey_ack`: the recipient answered a rekey with its own fresh material.
    RekeyAck(RekeyBody),
    /// `presence`: the sender just connected; a recipient holding queued messages for it retries them now.
    /// Carries nothing, earns no receipt, is never queued.
    Presence,
}

/// Parse a plaintext body; `None` for anything that is not exactly one of the known shapes.
pub fn parse_body(bytes: &[u8]) -> Option<Body> {
    let mut v: Value = serde_json::from_slice(bytes).ok()?;
    let obj = v.as_object_mut()?;
    let t = obj.remove("type")?.as_str()?.to_string();
    match t.as_str() {
        "text" => {
            let b: TextBody = serde_json::from_value(v).ok()?;
            if b.text.chars().count() > crate::normalize::MAX_TEXT_CHARS
                || b.thread
                    .as_ref()
                    .is_some_and(|s| s.chars().count() > crate::normalize::MAX_THREAD_CHARS)
            {
                return None;
            }
            Some(Body::Text(b))
        }
        "delivered" | "read" => {
            let b: IdsBody = serde_json::from_value(v).ok()?;
            if b.ids.is_empty() || b.ids.len() > MAX_IDS_PER_RECEIPT {
                return None;
            }
            if t == "delivered" {
                Some(Body::Delivered(b.ids))
            } else {
                Some(Body::Read(b.ids))
            }
        }
        "presence" => {
            if v.as_object().is_some_and(serde_json::Map::is_empty) {
                Some(Body::Presence)
            } else {
                None
            }
        }
        "rekey" | "rekey_ack" => {
            let b: RekeyBody = serde_json::from_value(v).ok()?;
            if b.grant.len() > MAX_TOKEN_BYTES || b.cert.len() > MAX_TOKEN_BYTES {
                return None;
            }
            if t == "rekey" {
                Some(Body::Rekey(b))
            } else {
                Some(Body::RekeyAck(b))
            }
        }
        _ => None,
    }
}

/// Serialise a `rekey` or `rekey_ack` body.
pub fn rekey_body(kind: &str, grant: &str, cert: &str) -> Vec<u8> {
    crate::encoding::json_bytes(&serde_json::json!({"type": kind, "grant": grant, "cert": cert}))
}

/// Serialise a `text` body.
pub fn text_body(text: &str, thread: Option<&str>) -> Vec<u8> {
    let mut v = serde_json::json!({"type": "text", "text": text});
    if let Some(t) = thread {
        v["thread"] = Value::String(t.to_string());
    }
    crate::encoding::json_bytes(&v)
}

/// Serialise a `presence` body (the online nudge).
pub fn presence_body() -> Vec<u8> {
    crate::encoding::json_bytes(&serde_json::json!({"type": "presence"}))
}

/// Serialise a `delivered` or `read` receipt body.
pub fn receipt_body(kind: &str, ids: &[String]) -> Vec<u8> {
    crate::encoding::json_bytes(&serde_json::json!({"type": kind, "ids": ids}))
}
