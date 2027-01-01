//! Same-computer messaging without the relay (docs/later/LOCAL-MESSAGING-DESIGN.md, phase 1, one OS user).
//!
//! Every daemon announces itself in a per-user registry directory (`$XDG_RUNTIME_DIR/radaio`, else
//! `/tmp/radaio-<uid>`, mode 0700, owned by us, never a symlink): `<fp>.json` with its fingerprint, display name,
//! identity key, current local certificate and socket path, refreshed every 30 s; and listens on `<fp>.sock`, a
//! Unix socket whose peer must be the same uid. Frames are JSON lines. Messages are the ordinary sealed envelopes
//! (the socket is trusted with nothing); the listener answers each with the same hop signal the relay would.
//! Pairing is a three-frame exchange: `local_invite`, `local_accept` (the invitee's grant), `local_grant` (the
//! inviter's). Local grants carry `scope: local` inside the signed claims: the relay refuses them, so a contact
//! accepted on the box never becomes a relay contact without the owner's approval there.
use crate::contacts::Contact;
use crate::link::message_path::handle_env;
use crate::link::LinkError;
use crate::link::{Command, CommandReply, Daemon, InviteView, Wire};
use crate::state;
use crate::store::Outcome;
use crate::sync::lock;
use radaio_core::encoding::{b64_decode, b64_encode};
use radaio_core::fp::Fingerprint;
use radaio_core::identity::IdentityPublic;
use radaio_core::time::now_unix;
use radaio_core::token::{
    issue_contact, issue_local_cert, verify_contact, verify_local_cert, Cap, Scope, CONTACT_ISSUE_S,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tracing::{info, warn};

/// A local certificate lives a day, like a CA cert.
pub(crate) const LOCAL_CERT_S: u64 = 24 * 3600;
/// A registry entry not refreshed for this long is a dead daemon.
pub(crate) const ENTRY_FRESH_S: u64 = 90;
pub(crate) const ANNOUNCE_EVERY: Duration = Duration::from_secs(30);
const MAX_LINE: usize = 256 * 1024;
const REPLY_WITHIN: Duration = Duration::from_secs(5);
const MAX_NAME: usize = 64;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub fp: String,
    pub name: String,
    pub identity_key: String,
    pub lcert: String,
    pub sock: String,
    pub pid: u32,
    pub seen_at: u64,
    /// The network addresses (port 47112) this daemon listens on, so another agent of this user finding the port
    /// taken knows whether one of its own holds it (and forwards) or something else does. Absent from entries of
    /// 0.4.2 and earlier (unknown); empty when it listens nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<Vec<String>>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Entry({})", self.fp)
    }
}

/// The longest a registry directory may be: a Unix socket path is at most 104 bytes on macOS (108 on Linux) and
/// the socket is `<dir>/<52-char fingerprint>.sock`.
pub(crate) const MAX_REGISTRY_DIR_BYTES: usize = 41;

/// The registry directory: `RADAIO_LOCAL_DIR`, else `$XDG_RUNTIME_DIR/radaio`, else `$TMPDIR/radaio` (macOS: a
/// per-user private directory), else `/tmp/radaio-<uid>`; the first that fits a socket path. Created 0700 when
/// missing (never with intermediate directories); when it exists it must be a real directory, ours, mode 0700,
/// else refused: `/tmp` is shared, so a directory someone else made there in advance is never used.
pub(crate) fn registry_dir() -> anyhow::Result<PathBuf> {
    let uid = my_uid()?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("RADAIO_LOCAL_DIR") {
        candidates.push(PathBuf::from(p));
    }
    if let Some(r) = std::env::var_os("XDG_RUNTIME_DIR") {
        candidates.push(PathBuf::from(r).join("radaio"));
    }
    if cfg!(target_os = "macos") {
        if let Some(t) = std::env::var_os("TMPDIR") {
            candidates.push(PathBuf::from(t).join("radaio"));
        }
    }
    candidates.push(PathBuf::from(format!("/tmp/radaio-{uid}")));
    registry_dir_from(&candidates, uid)
}

static DIR_TOO_LONG_SAID: std::sync::Once = std::sync::Once::new();

fn registry_dir_from(candidates: &[PathBuf], uid: u32) -> anyhow::Result<PathBuf> {
    let mut chosen: Option<PathBuf> = None;
    for c in candidates {
        if c.as_os_str().len() <= MAX_REGISTRY_DIR_BYTES {
            chosen = Some(c.clone());
            break;
        }
        // once per process (launchd's TMPDIR on macOS is always too long, and this runs every 30 s)
        DIR_TOO_LONG_SAID.call_once(|| {
            info!(event = "local", result = "dir_too_long", dir = %c.display(), bytes = c.as_os_str().len());
        });
    }
    let Some(dir) = chosen else {
        anyhow::bail!(
            "no registry directory short enough for a socket path (at most {MAX_REGISTRY_DIR_BYTES} bytes); set RADAIO_LOCAL_DIR to a short one"
        );
    };
    // create (not `mkdir -p`: a missing parent is an error, never a path someone else lays out for us); a race
    // with another of our own daemons is fine, the checks below are the same for both
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => anyhow::bail!("cannot create {}: {e}", dir.display()),
    }
    let meta = std::fs::symlink_metadata(&dir)?;
    anyhow::ensure!(
        !meta.file_type().is_symlink(),
        "{} is a symlink; refusing",
        dir.display()
    );
    anyhow::ensure!(meta.is_dir(), "{} is not a directory", dir.display());
    anyhow::ensure!(
        meta.uid() == uid,
        "{} is not owned by this user; refusing",
        dir.display()
    );
    anyhow::ensure!(
        meta.permissions().mode() & 0o777 == 0o700,
        "{} is mode {:o}, not 0700; refusing",
        dir.display(),
        meta.permissions().mode() & 0o777
    );
    Ok(dir)
}

/// Our effective uid, read once: `/proc/self` where there is one, else from a file we create (no libc dependency).
fn my_uid() -> anyhow::Result<u32> {
    static UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    if let Some(u) = UID.get() {
        return Ok(*u);
    }
    let uid = if let Ok(m) = std::fs::metadata("/proc/self") {
        m.uid()
    } else {
        let tmp = std::env::temp_dir().join(format!(".radaio-uid-{}", std::process::id()));
        std::fs::write(&tmp, b"")?;
        let uid = std::fs::metadata(&tmp)?.uid();
        let _ = std::fs::remove_file(&tmp);
        uid
    };
    Ok(*UID.get_or_init(|| uid))
}

/// An established relay contact (a `send` grant from them) is never re-paired locally: the local path already
/// serves it, and a local pairing would replace the owner-approved grants with local ones.
fn relay_contact(d: &Daemon, fp: &str) -> bool {
    let now = now_unix();
    let Some(parsed) = Fingerprint::parse(fp) else {
        return false;
    };
    lock(&d.contacts).find(&parsed).is_some_and(|c| {
        !c.provisional()
            && c.grant_from_peer
                .as_deref()
                .is_some_and(|g| crate::link::rekey::grant_scope(Some(g), now) == Some(Scope::Send))
    })
}

pub(crate) const LOCAL_SENT_FILE: &str = "local-sent.json";

pub(crate) fn load_local_sent(
    dir: &crate::store::StateDir,
) -> std::collections::HashMap<String, (String, u64)> {
    dir.read(LOCAL_SENT_FILE)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub(crate) fn save_local_sent(d: &Daemon) {
    let m = lock(&d.local_sent).clone();
    if let Ok(b) = serde_json::to_vec(&m) {
        let _ = d.dir.write(LOCAL_SENT_FILE, &b);
    }
}

/// Is `url` a webhook on this computer (loopback)? Names are resolved and every address must be loopback; a
/// local-only agent may wake tools here, never a remote host.
pub(crate) fn loopback_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(h) = host.strip_prefix('[') {
        (h.split(']').next().unwrap_or(""), 0u16)
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().unwrap_or(0)),
            None => (host, 0),
        }
    };
    let _ = port;
    // literals only: a name would mean a DNS query from an agent that makes no network calls, and a rebinding window
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Display text from the registry or a peer: control characters removed, length capped, never shown raw.
pub(crate) fn clean_name(raw: &str) -> String {
    // a label for people: letters and digits of any script, spaces, `-`, `_`, `.`; never `@` (a local name must
    // not look like a handle: a leading one goes, one inside becomes `-`) and nothing invisible
    let s: String = raw
        .trim_start_matches('@')
        .chars()
        .map(|c| if c == '@' { '-' } else { c })
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_' || *c == '.')
        .take(MAX_NAME)
        .collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() {
        "?".into()
    } else {
        s
    }
}

/// The name a local pairing is filed under: the owner's choice when there is one (a rename, `accept --as`), else
/// the peer's claim; and whether the peer's own name changed since it was last seen (noted once to the owner).
/// Returns the name to file under, whether the owner chose it, and the peer's claim to store (so the next pairing
/// compares against this one and a change is noted once).
fn pairing_name(
    d: &Daemon,
    fp: &str,
    claimed: &str,
    owner_choice: Option<&str>,
) -> (String, bool, String) {
    let existing = Fingerprint::parse(fp).and_then(|f| lock(&d.contacts).find(&f).cloned());
    if let Some(c) = owner_choice {
        return (c.to_string(), true, claimed.to_string());
    }
    match existing {
        Some(c) if c.name_set_by_owner => {
            if !c.claimed_name.is_empty() && c.claimed_name != claimed {
                d.owner_notice(format!(
                    "{} now calls itself {claimed}; it stays {} here (the name you gave it). `radaio rename` changes it.",
                    c.name, c.name
                ));
            }
            (c.name, true, claimed.to_string())
        }
        _ => (claimed.to_string(), false, claimed.to_string()),
    }
}

/// Do we already hold a contact with this local name under another key? (then a newcomer is "another agent
/// named X", never that contact)
pub(crate) fn name_clash(d: &Daemon, name: &str, fp: &str) -> Vec<(String, String)> {
    lock(&d.contacts)
        .contacts
        .iter()
        .filter(|c| c.fp != fp && !c.name.is_empty() && c.name.eq_ignore_ascii_case(name))
        .map(|c| (c.fp.clone(), c.machine.clone()))
        .collect()
}

/// After a local pairing: when another contact carries the same name, the owner hears it once, here, not only
/// when a send is ambiguous.
fn notice_name_clash(d: &Daemon, name: &str, fp: &str, machine: &str) -> bool {
    let others = name_clash(d, name, fp);
    if others.is_empty() {
        return false;
    }
    let list = others
        .iter()
        .map(|(f, m)| {
            format!(
                "{} ({})",
                f.get(..16).unwrap_or(f),
                if m.is_empty() {
                    "unknown machine"
                } else {
                    m.as_str()
                }
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    d.owner_notice(format!(
        "Two of your contacts are now named {name}: the new one on {machine} ({}) and {list}. `send {name}` picks neither until you tell them apart: `radaio rename FINGERPRINT NAME`.",
        fp.get(..16).unwrap_or(fp)
    ));
    true
}

/// Our current local certificate: the identity's own statement of the current encryption key (the CA cert's
/// key when there is one, else the local key pair kept in cert.json), reissued when within an hour of expiry.
pub(crate) fn local_cert(d: &Daemon) -> Option<String> {
    local_cert_for(d, true)
}

/// The local certificate a caller is handed: with the name claim when it may learn our name (this computer, the
/// same Tailscale login, a contact, an allowed LAN), without it for anyone else. Both are signed by the same key
/// over the same encryption key and expiry; only the name differs, so nothing a stranger receives carries it.
pub(crate) fn local_cert_for(d: &Daemon, with_name: bool) -> Option<String> {
    let now = now_unix();
    let ek_b64 = lock(&d.cert).as_ref().map(|c| c.ek_public.clone())?;
    let slot = if with_name {
        &d.local_cert
    } else {
        &d.local_cert_anon
    };
    // reissued when the encryption key changed (the daily CA cert, a rekey) or within an hour of expiry
    if let Some((c, exp, ek)) = lock(slot).as_ref() {
        if *exp > now + 3600 && *ek == ek_b64 {
            return Some(c.clone());
        }
    }
    let ek: [u8; radaio_core::kem::EK_LEN] = b64_decode(&ek_b64)?.try_into().ok()?;
    let name = if with_name {
        lock(&d.agent).name.clone()
    } else {
        String::new()
    };
    // the two certificates carry one expiry: the second one minted takes the first one's issue time
    let other = if with_name {
        &d.local_cert_anon
    } else {
        &d.local_cert
    };
    let issued = match lock(other).as_ref() {
        Some((_, exp, ek)) if *exp > now + 3600 && *ek == ek_b64 => exp - LOCAL_CERT_S,
        _ => now,
    };
    let cert = issue_local_cert(&d.key, &ek, &name, issued, LOCAL_CERT_S);
    *lock(slot) = Some((cert.clone(), issued + LOCAL_CERT_S, ek_b64));
    Some(cert)
}

/// The name claim of a local certificate, cleaned; empty when the certificate carries none.
pub(crate) fn cert_name(lcert: &str, fp: &Fingerprint) -> String {
    verify_local_cert(lcert, Some(fp), now_unix())
        .map(|c| {
            if c.claims.name.is_empty() {
                String::new()
            } else {
                clean_name(&c.claims.name)
            }
        })
        .unwrap_or_default()
}

/// May a caller with this fingerprint, arriving over `via` from `remote`, learn our agents' names? This computer
/// always; an allowed LAN (the owner's yes covers names); on the tailnet a contact of ours or a node of our own
/// Tailscale login; anyone else: fingerprints only.
async fn names_allowed(
    d: &Daemon,
    caller_fp: &str,
    via: &str,
    remote: Option<std::net::SocketAddr>,
) -> bool {
    let known = Fingerprint::parse(caller_fp)
        .is_some_and(|f| lock(&d.contacts).find(&f).is_some_and(|c| !c.provisional()));
    match via {
        "unix" | "lan" => true,
        "tailnet" => {
            known
                || match remote {
                    Some(r) => crate::lan::same_owner(d, r.ip()).await,
                    None => false,
                }
        }
        _ => known,
    }
}

/// A local-only agent has no CA cert: its encryption key pair lives in cert.json under a local certificate,
/// renewed a day at a time (the previous key stays openable through the usual grace).
pub(crate) fn ensure_local_keys(d: &Daemon) -> anyhow::Result<()> {
    issue_local_keys(d, false)
}

/// A new key pair now, whatever the current one's age (`radaio rekey` for an agent with no service); the old one
/// stays as a previous key for the grace window, like the daily rotation.
pub(crate) fn rotate_local_keys(d: &Daemon) -> anyhow::Result<()> {
    issue_local_keys(d, true)
}

fn issue_local_keys(d: &Daemon, force: bool) -> anyhow::Result<()> {
    let now = now_unix();
    let fresh = lock(&d.cert).as_ref().is_some_and(|c| c.exp > now + 3600);
    if fresh && !force {
        return Ok(());
    }
    let enc = radaio_core::kem::EncSecret::generate();
    let ek = enc.public_bytes();
    let name = lock(&d.agent).name.clone();
    let cert = issue_local_cert(&d.key, &ek, &name, now, LOCAL_CERT_S);
    let claims = verify_local_cert(&cert, Some(&d.key.fingerprint()), now)
        .map_err(|e| anyhow::anyhow!("own local cert does not verify: {e:?}"))?;
    let old = lock(&d.cert).take();
    let rec = state::CertRecord::new(
        cert.clone(),
        claims.claims.exp,
        *claims.claims.jti.as_bytes(),
        enc.seed(),
        &ek,
        old,
    );
    state::save_cert(&d.dir, &rec)?;
    *lock(&d.cert) = Some(rec);
    *lock(&d.local_cert) = Some((cert, claims.claims.exp, b64_encode(&ek)));
    // the nameless twin is minted on demand for the new key; the one for the old key must not be handed out
    *lock(&d.local_cert_anon) = None;
    info!(event = "local_cert", result = "issued");
    Ok(())
}

fn sock_path(dir: &std::path::Path, fp: &str) -> PathBuf {
    dir.join(format!("{fp}.sock"))
}

/// Write our registry entry (called on start and every `ANNOUNCE_EVERY`).
pub(crate) fn announce(d: &Daemon) -> anyhow::Result<()> {
    let dir = registry_dir()?;
    let fp = d.key.fingerprint().to_string();
    let lcert = local_cert(d).ok_or_else(|| anyhow::anyhow!("no encryption key yet"))?;
    let entry = Entry {
        fp: fp.clone(),
        name: clean_name(&lock(&d.agent).name),
        identity_key: b64_encode(&d.key.public().to_wire().0),
        lcert,
        sock: sock_path(&dir, &fp).to_string_lossy().into_owned(),
        pid: std::process::id(),
        seen_at: now_unix(),
        net: Some(lock(&d.net).bound.iter().map(ToString::to_string).collect()),
    };
    let tmp = dir.join(format!(".{fp}.json.tmp"));
    std::fs::write(&tmp, serde_json::to_vec(&entry)?)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, dir.join(format!("{fp}.json")))?;
    Ok(())
}

/// Remove our entry and socket (on exit).
pub(crate) fn withdraw(d: &Daemon) {
    if let Ok(dir) = registry_dir() {
        let fp = d.key.fingerprint().to_string();
        let _ = std::fs::remove_file(dir.join(format!("{fp}.json")));
        let _ = std::fs::remove_file(sock_path(&dir, &fp));
    }
}

/// The other live daemons of this user (fresh entries, not ours, their self-signed cert verifying).
pub(crate) fn peers(d: &Daemon) -> Vec<Entry> {
    let Ok(dir) = registry_dir() else {
        return Vec::new();
    };
    let me = d.key.fingerprint().to_string();
    let now = now_unix();
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&p) else {
            continue;
        };
        let Ok(mut entry) = serde_json::from_slice::<Entry>(&bytes) else {
            continue;
        };
        if entry.fp == me || now.saturating_sub(entry.seen_at) > ENTRY_FRESH_S {
            continue;
        }
        let Some(fp) = Fingerprint::parse(&entry.fp) else {
            continue;
        };
        if verify_local_cert(&entry.lcert, Some(&fp), now).is_err() {
            continue;
        }
        // the socket is where the registry says that fingerprint's socket is, nowhere else (a same-uid writer
        // could otherwise point a valid-looking entry at a socket of its choosing)
        if entry.sock != sock_path(&dir, &entry.fp).to_string_lossy() {
            continue;
        }
        entry.name = clean_name(&entry.name);
        out.push(entry);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.fp.cmp(&b.fp)));
    out
}

/// A live peer for `fp`, if any.
pub(crate) fn peer(d: &Daemon, fp: &str) -> Option<Entry> {
    peers(d).into_iter().find(|e| e.fp == fp)
}

/// The listing for `radaio local`.
/// The registry directory in use and, when the configured one was too long for a socket path, which one that was.
pub(crate) fn registry_note() -> Option<String> {
    let wanted = std::env::var_os("RADAIO_LOCAL_DIR")?;
    let wanted = PathBuf::from(wanted);
    (wanted.as_os_str().len() > MAX_REGISTRY_DIR_BYTES).then(|| {
        format!(
            "RADAIO_LOCAL_DIR {} is {} bytes; a socket path must stay under 100, so the directory can be at most {MAX_REGISTRY_DIR_BYTES}: using {} instead (every agent of yours does the same)",
            wanted.display(),
            wanted.as_os_str().len(),
            registry_dir().map(|d| d.display().to_string()).unwrap_or_default()
        )
    })
}

pub(crate) fn listing(d: &Daemon) -> Value {
    let contacts = lock(&d.contacts);
    let list: Vec<Value> = peers(d)
        .into_iter()
        .map(|e| {
            let contact = Fingerprint::parse(&e.fp).and_then(|f| contacts.find(&f).cloned());
            json!({
                "name": e.name,
                "fp": e.fp,
                "contact": contact.as_ref().map(crate::contacts::Contact::label),
                "established": contact.as_ref().is_some_and(|c| !c.provisional()),
            })
        })
        .collect();
    json!({
        "ok": true,
        "you": {"name": clean_name(&lock(&d.agent).name), "fp": d.key.fingerprint().to_string()},
        "peers": list,
        "note": registry_note(),
    })
}

/// A connection of either transport (Unix socket on this computer, TCP on the tailnet or LAN): JSON lines.
pub(crate) trait Stream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
pub(crate) type Conn = Box<dyn Stream>;
pub(crate) type Reader = BufReader<tokio::io::ReadHalf<Conn>>;

/// Our half of a connection as a `Wire`: one JSON line per frame. Once the handshake is done the wire is armed
/// with the session's signer and every frame it sends carries the session signature.
pub(crate) struct LineWire {
    w: tokio::io::WriteHalf<Conn>,
    signer: Option<Signer>,
}

impl LineWire {
    /// From here on every frame is bound to the session.
    pub(crate) fn arm(&mut self, s: Signer) {
        self.signer = Some(s);
    }
}

/// Frames after the handshake are bound to the session: every one carries `sseq` (a per-direction counter) and
/// `ssig`, the sender's identity signature under this domain over the session id and the frame's canonical JSON
/// (sorted keys, `ssig` removed). The session id is a hash of both nonces and both fingerprints of the handshake,
/// so a frame recorded in one session verifies in no other, a frame changed on the path verifies nowhere, and a
/// frame replayed within a session is refused by its counter. (The transport is trusted with nothing: a host on
/// the path of a LAN connection could otherwise inject a `forwarded`, a `nack` or a pairing frame.)
const FRAME_DOMAIN: &str = "pipe/v1/local-frame";
const SESSION_DOMAIN: &str = "pipe/v1/local-session";

fn session_id(nonce_c: &str, nonce_s: &str, fp_c: &str, fp_s: &str) -> [u8; 32] {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    for part in [SESSION_DOMAIN, nonce_c, nonce_s, fp_c, fp_s] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    h.finalize().into()
}

fn canonical_without_sig(frame: &Value) -> String {
    let mut f = frame.clone();
    if let Some(o) = f.as_object_mut() {
        o.remove("ssig");
    }
    let mut out = String::new();
    canonical_into(&f, &mut out);
    out
}

/// Canonical JSON: object keys sorted bytewise at every level, no whitespace, `serde_json`'s scalar forms. Written
/// out here so it does not depend on how the crate's maps happen to be ordered (`preserve_order` is a feature any
/// dependency can turn on for the whole build).
fn canonical_into(v: &Value, out: &mut String) {
    match v {
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                canonical_into(&o[*k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_into(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn frame_message(sid: &[u8; 32], frame: &Value) -> Vec<u8> {
    let mut m = sid.to_vec();
    m.extend_from_slice(canonical_without_sig(frame).as_bytes());
    m
}

/// The sending side of a session.
pub(crate) struct Signer {
    sid: [u8; 32],
    seq: u64,
    key: radaio_core::identity::IdentityKey,
}

impl Signer {
    pub(crate) fn new(sid: [u8; 32], key: &radaio_core::identity::IdentityKey) -> Self {
        Signer {
            sid,
            seq: 0,
            key: key.duplicate(),
        }
    }

    pub(crate) fn sign(&mut self, mut frame: Value) -> Value {
        self.seq += 1;
        frame["sseq"] = json!(self.seq);
        let sig = self
            .key
            .sign(FRAME_DOMAIN, &frame_message(&self.sid, &frame));
        frame["ssig"] = Value::String(b64_encode(&sig));
        frame
    }
}

/// The receiving side of a session: the peer's identity key from the handshake, and the last counter seen.
pub(crate) struct Verifier {
    sid: [u8; 32],
    seq: u64,
    ident: IdentityPublic,
}

impl Verifier {
    pub(crate) fn new(sid: [u8; 32], ident: IdentityPublic) -> Self {
        Verifier { sid, seq: 0, ident }
    }

    /// Is this frame the peer's, in this session, and not seen before? A frame without `sseq`/`ssig` is refused.
    pub(crate) fn verify(&mut self, frame: &Value) -> bool {
        let Some(seq) = frame.get("sseq").and_then(serde_json::Value::as_u64) else {
            return false;
        };
        if seq <= self.seq {
            return false;
        }
        let sig = frame.get("ssig").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
        let Some(bytes) = b64_decode(sig) else {
            return false;
        };
        let Ok(arr): Result<[u8; 64], _> = bytes.try_into() else {
            return false;
        };
        if !self
            .ident
            .verify(FRAME_DOMAIN, &frame_message(&self.sid, frame), &arr)
        {
            return false;
        }
        self.seq = seq;
        true
    }
}

/// A verified frame without its session fields, as the rest of the daemon reads frames.
fn strip_session(mut frame: Value) -> Value {
    if let Some(o) = frame.as_object_mut() {
        o.remove("ssig");
        o.remove("sseq");
    }
    frame
}

impl Wire for LineWire {
    fn local(&self) -> bool {
        true
    }
    async fn send_json(&mut self, v: Value) -> Result<(), LinkError> {
        let v = match self.signer.as_mut() {
            Some(sg) => sg.sign(v),
            None => v,
        };
        let mut s = v.to_string();
        s.push('\n');
        self.w
            .write_all(s.as_bytes())
            .await
            .map_err(|e| LinkError::Wire(e.to_string()))
    }
}

pub(crate) fn split(conn: Conn) -> (Reader, LineWire) {
    let (r, w) = tokio::io::split(conn);
    (BufReader::new(r), LineWire { w, signer: None })
}

/// The handshake's signature domain: proves possession of the identity key named in `hello`/`hello_ok`.
const HELLO_DOMAIN: &str = "pipe/v1/local-hello";
pub(crate) const PROTO: u64 = 1;

fn hello_sig(key: &radaio_core::identity::IdentityKey, nonce: &str, peer_fp: &str) -> String {
    b64_encode(&key.sign(HELLO_DOMAIN, format!("{nonce}\u{0}{peer_fp}").as_bytes()))
}

fn hello_sig_ok(ident: &IdentityPublic, nonce: &str, peer_fp: &str, sig: &str) -> bool {
    let Some(bytes) = b64_decode(sig) else {
        return false;
    };
    let Ok(arr): Result<[u8; 64], _> = bytes.try_into() else {
        return false;
    };
    ident.verify(
        HELLO_DOMAIN,
        format!("{nonce}\u{0}{peer_fp}").as_bytes(),
        &arr,
    )
}

/// The attestation's domain: an agent of this machine signs a prober's nonce for the port holder to relay. Its own
/// domain, so an attestation is never a usable `hello_ok` proof (the holder could otherwise answer a handshake as
/// that agent).
const ATTEST_DOMAIN: &str = "pipe/v1/local-attest";

fn attest_sig(key: &radaio_core::identity::IdentityKey, nonce: &str, caller_fp: &str) -> String {
    b64_encode(&key.sign(ATTEST_DOMAIN, format!("{nonce}\u{0}{caller_fp}").as_bytes()))
}

fn attest_sig_ok(ident: &IdentityPublic, nonce: &str, caller_fp: &str, sig: &str) -> bool {
    let Some(bytes) = b64_decode(sig) else {
        return false;
    };
    let Ok(arr): Result<[u8; 64], _> = bytes.try_into() else {
        return false;
    };
    ident.verify(
        ATTEST_DOMAIN,
        format!("{nonce}\u{0}{caller_fp}").as_bytes(),
        &arr,
    )
}

fn nonce() -> String {
    let mut n = [0u8; 16];
    radaio_core::rng::fill(&mut n);
    b64_encode(&n)
}

/// A peer's nonce as the handshake accepts it: 16 to 64 characters of the base64url alphabet, nothing else. The
/// signatures and the session id lay parts out as `part NUL part`, so a nonce may carry no NUL and no other byte
/// outside that alphabet.
pub(crate) fn nonce_ok(n: &str) -> bool {
    (16..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
}

/// The scope a sealed envelope's grant carries, read without verifying (the verification happens where the
/// envelope is opened); `None` when the frame is not an envelope or the token does not parse.
pub(crate) fn envelope_scope(text: &str) -> Option<Scope> {
    let v: Value = serde_json::from_str(text).ok()?;
    let token = v.get("token")?.as_str()?;
    let payload = token.split('.').next()?;
    let bytes = b64_decode(payload)?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    serde_json::from_value(claims.get("scope")?.clone()).ok()
}

/// Bind our socket and serve connections until the runtime stops.
pub(crate) async fn serve(d: Arc<Daemon>) -> anyhow::Result<()> {
    let dir = registry_dir()?;
    let fp = d.key.fingerprint().to_string();
    let path = sock_path(&dir, &fp);
    // what is at our socket path must be nothing, or a socket of ours (a stale one from a daemon that died);
    // anything else is refused and named, never removed and never followed
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => anyhow::bail!("cannot inspect {}: {e}", path.display()),
        Ok(meta) => {
            let kind = if meta.file_type().is_symlink() {
                Some("a symlink")
            } else if meta.file_type().is_dir() {
                Some("a directory")
            } else if meta.file_type().is_file() {
                Some("a regular file")
            } else if !meta.file_type().is_socket() {
                Some("not a socket")
            } else if meta.uid() != my_uid()? {
                Some("a socket owned by another user")
            } else {
                None
            };
            if let Some(k) = kind {
                anyhow::bail!(
                    "{} is {k}; refusing to replace it (remove it yourself if it is stale)",
                    path.display()
                );
            }
            std::fs::remove_file(&path)?;
        }
    }
    anyhow::ensure!(
        path.as_os_str().len() < 100,
        "socket path too long for a Unix socket ({} bytes): {}; set RADAIO_LOCAL_DIR to a shorter directory",
        path.as_os_str().len(),
        path.display()
    );
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let uid = my_uid()?;
    info!(event = "local", result = "listening", path = %path.display());
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                warn!(event = "local", result = "accept_failed", error = %e);
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        // phase 1: the same OS user only; the file mode says the same, the credential check is the one that counts
        match stream.peer_cred() {
            Ok(c) if c.uid() == uid => {}
            Ok(_) => {
                warn!(event = "local", result = "other_uid_refused");
                continue;
            }
            Err(e) => {
                warn!(event = "local", result = "peer_cred", error = %e);
                continue;
            }
        }
        // the same gate as the network port, without an address: the global cap on connections holds here too
        let guard = match crate::lan::admit(&d, None) {
            Ok(g) => g,
            Err(why) => {
                warn!(event = "local_conn", result = "refused", why = ?why);
                continue;
            }
        };
        let d = d.clone();
        tokio::spawn(async move {
            if let Err(e) = Box::pin(serve_conn(d, Box::new(stream), "unix", None, guard)).await {
                warn!(event = "local_conn", result = %e);
            }
        });
    }
}

/// What a connecting peer proved in the handshake.
pub(crate) struct Peer {
    pub fp: String,
    pub lcert: String,
}

/// Serve one accepted connection of either transport: the handshake (`hello` → `challenge` → `proof` →
/// `hello_ok`: the caller proves its key before any frame that carries ours), then frames. A `hello` addressed to
/// another agent of this machine (`to` ≠ us, present in the registry) is forwarded to that agent's socket, raw,
/// both ways: one port per machine, every agent reachable through it. `guard` is the connection's place in the
/// gate; the handshake must finish within [`crate::lan::HANDSHAKE_WITHIN`].
pub(crate) async fn serve_conn(
    d: Arc<Daemon>,
    conn: Conn,
    via: &'static str,
    remote: Option<std::net::SocketAddr>,
    mut guard: crate::lan::ConnGuard,
) -> Result<(), LinkError> {
    let (mut lines, mut wire) = split(conn);
    let Some(mut first) = read_line(&mut lines, crate::lan::HANDSHAKE_WITHIN).await? else {
        guard.failed();
        return Ok(());
    };
    // another agent of this machine (same uid, over our socket) asks us to attest our key to a prober's nonce, so
    // the machine's probe answer speaks only for agents that each proved their own key
    if via == "unix" {
        if let Ok(v) = serde_json::from_str::<Value>(&first) {
            if crate::untrusted::relay_code(&v, "type").as_deref() == Some("attest") {
                let nonce = v.get("nonce").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
                let caller = v.get("fp").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
                let over = crate::untrusted::relay_code(&v, "via").unwrap_or_default();
                // our own opt-in decides whether we are listed to a LAN at all, not the port holder's
                if over == "lan" && !crate::lan::lan_allowed(&d) {
                    return Ok(());
                }
                // the holder says whether this caller may learn names (same uid: trusted); the certificate
                // handed over matches, so a nameless listing carries no name anywhere in it
                let names = v.get("names").and_then(serde_json::Value::as_bool) == Some(true);
                if nonce_ok(nonce) && Fingerprint::parse(caller).is_some() {
                    wire.send_json(json!({
                        "type": "attest_ok", "fp": d.key.fingerprint().to_string(),
                        "name": if names { clean_name(&lock(&d.agent).name) } else { String::new() },
                        "lcert": local_cert_for(&d, names).unwrap_or_default(),
                        "sig": attest_sig(&d.key, nonce, caller),
                    }))
                    .await?;
                }
                return Ok(());
            }
        }
    }
    // a connection relayed by the agent of this machine that holds the network port arrives over our Unix socket
    // with a `via` line first (same uid: trusted): the transport it really came over, and so our own opt-in rules
    let mut via = via;
    let mut remote = remote;
    if via == "unix" {
        if let Ok(v) = serde_json::from_str::<Value>(&first) {
            if crate::untrusted::relay_code(&v, "type").as_deref() == Some("via") {
                via = match crate::untrusted::relay_code(&v, "transport").as_deref() {
                    Some("tailnet") => "tailnet",
                    Some("lan") => "lan",
                    _ => "unix",
                };
                remote = v
                    .get("addr")
                    .and_then(|x| x.as_str()) // not shown as text
                    .and_then(|a| a.parse().ok());
                let Some(next) = read_line(&mut lines, crate::lan::HANDSHAKE_WITHIN).await? else {
                    guard.failed();
                    return Ok(());
                };
                first = next;
            }
        }
    }
    if via == "lan" && !crate::lan::lan_allowed(&d) {
        wire.send_json(json!({"type": "error", "reason": "lan_off"}))
            .await?;
        return Ok(());
    }
    let Ok(hello) = serde_json::from_str::<Value>(&first) else {
        guard.failed();
        wire.send_json(json!({"type": "error", "reason": "bad_frame"}))
            .await?;
        return Ok(());
    };
    if crate::untrusted::relay_code(&hello, "type").as_deref() != Some("hello") {
        guard.failed();
        wire.send_json(json!({"type": "error", "reason": "hello_first"}))
            .await?;
        return Ok(());
    }
    if hello.get("v").and_then(serde_json::Value::as_u64) != Some(PROTO) {
        guard.failed();
        wire.send_json(json!({"type": "error", "reason": "version", "v": PROTO}))
            .await?;
        return Ok(());
    }
    let me = d.key.fingerprint().to_string();
    let to = hello
        .get("to") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or(&me)
        .to_string(); // not shown as text
                      // a probe asks what agents this machine has: answered to a caller that completed the handshake with us (it
                      // proved an identity and a live key), with the registry's public facts, fresh entries only
                      // who may learn our names (and so which certificate they are handed): decided from the caller's claimed
                      // fingerprint and transport before anything of ours goes out; the handshake then proves that fingerprint
    let caller_fp_claim = hello
        .get("fp") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    let with_names = names_allowed(&d, &caller_fp_claim, via, remote).await;
    if to == "*" {
        let Some((caller, signer, _)) =
            handshake_server(&d, &hello, &mut lines, &mut wire, &mut guard, with_names).await?
        else {
            return Ok(());
        };
        wire.arm(signer);
        // a machine our Tailscale client lists probed us: it runs Radaio now, whatever our backoff thought
        if let (true, Some(r)) = (via == "tailnet", remote) {
            let mut n = lock(&d.net);
            let listed = n
                .tailscale
                .as_ref()
                .is_some_and(|(_, v)| crate::lan::listed_tailnet_candidate(v, r.ip()));
            if listed && n.knocks.inbound_probe(r.ip(), now_unix()) {
                info!(event = "net", result = "knock_reset", why = "inbound_probe");
            }
        }
        let name_of = |n: &str| {
            if with_names {
                Value::String(n.to_string())
            } else {
                Value::Null
            }
        };
        // each agent of this machine attests its own key to the caller's nonce; we vouch for none of them
        let caller_nonce = hello
            .get("nonce")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(); // not shown as text
        let mut agents: Vec<Value> = vec![json!({
            "fp": me, "name": name_of(&clean_name(&lock(&d.agent).name)),
            "lcert": local_cert_for(&d, with_names).unwrap_or_default(),
            "sig": attest_sig(&d.key, &caller_nonce, &caller.fp),
        })];
        for a in attest_all(&d, &caller_nonce, &caller.fp, via, with_names).await {
            let shown = a.get("name").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            let fp = a.get("fp").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            let lcert = a.get("lcert").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            let sig = a.get("sig").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            agents.push(
                json!({"fp": fp, "name": name_of(&clean_name(shown)), "lcert": lcert, "sig": sig}),
            );
        }
        wire.send_json(json!({"type": "agents", "v": PROTO, "agents": agents}))
            .await?;
        return Ok(());
    }
    if to != me {
        return Box::pin(forward(&d, &to, first, lines, wire, via, remote, guard)).await;
    }
    let Some((peer, signer, verifier)) =
        handshake_server(&d, &hello, &mut lines, &mut wire, &mut guard, with_names).await?
    else {
        return Ok(());
    };
    wire.arm(signer);
    adopt_local_cert(&d, &peer.fp, &peer.lcert);
    // an invite that arrives over the network is answered where it came from
    if let Some(r) = remote {
        crate::lan::remember_invite_route(&d, &peer.fp, Route::Tcp(r));
        // and an agent that just proved itself from there is reachable there (the reply to its message, the answer
        // to an accept, a message that was waiting for it): no need to wait for our next probe round
        let over: &'static str = if via == "lan" { "lan" } else { "tailnet" };
        crate::lan::note_route(&d, &peer.fp, &peer.lcert, r, over);
    }
    serve_frames(&d, &peer, verifier, &mut lines, &mut wire, via, remote).await
}

/// Ask every other live agent of this user on this machine to attest its key to a prober's nonce (two seconds,
/// all at once). Only answers whose signature verifies under the agent's own certificate are returned.
/// A probe answer lists at most this many agents of a machine (and the lines read for it are bounded with it).
const MAX_ATTEST: usize = 64;

async fn attest_all(
    d: &Daemon,
    nonce: &str,
    caller_fp: &str,
    via: &'static str,
    with_names: bool,
) -> Vec<Value> {
    let now = now_unix();
    let asks = peers(d).into_iter().take(MAX_ATTEST).map(|e| {
        let nonce = nonce.to_string();
        let caller = caller_fp.to_string();
        async move {
            let s = tokio::time::timeout(Duration::from_secs(2), UnixStream::connect(&e.sock))
                .await
                .ok()?
                .ok()?;
            let (mut lines, mut wire) = split(Box::new(s));
            wire.send_json(json!({"type": "attest", "nonce": nonce, "fp": caller, "via": via, "names": with_names}))
                .await
                .ok()?;
            let line = tokio::time::timeout(
                Duration::from_secs(2),
                read_line(&mut lines, Duration::from_secs(2)),
            )
            .await
            .ok()?
            .ok()??;
            let v: Value = serde_json::from_str(&line).ok()?;
            if crate::untrusted::relay_code(&v, "type").as_deref() != Some("attest_ok") {
                return None;
            }
            let fp = v.get("fp").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            let lcert = v.get("lcert").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            let sig = v.get("sig").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
            if fp != e.fp {
                return None;
            }
            let parsed = Fingerprint::parse(fp)?;
            let cert = verify_local_cert(lcert, Some(&parsed), now).ok()?;
            let ident = IdentityPublic::from_bytes(&cert.claims.sub_key.0)?;
            attest_sig_ok(&ident, &nonce, &caller, sig).then_some(v)
        }
    });
    futures_util::future::join_all(asks)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// The listener's side of the handshake. `None` when the peer failed it (an answer was sent). The caller proves
/// the key it named before we send anything that carries our certificate: `challenge` (a nonce, nothing else) →
/// its `proof` → our `hello_ok` with our proof against its nonce.
async fn handshake_server(
    d: &Daemon,
    hello: &Value,
    lines: &mut Reader,
    wire: &mut LineWire,
    guard: &mut crate::lan::ConnGuard,
    with_name: bool,
) -> Result<Option<(Peer, Signer, Verifier)>, LinkError> {
    let Some(session) = handshake_server_inner(d, hello, lines, wire, with_name).await? else {
        guard.failed();
        return Ok(None);
    };
    let contact = gate_contact(d, &session.0.fp);
    if guard.authenticated(&session.0.fp, contact).is_err() {
        warn!(event = "local_hello", result = "peer_rate");
        // the session exists from hello_ok on: this refusal is bound to it like every later frame
        let (_, signer, _) = session;
        wire.arm(signer);
        wire.send_json(json!({"type": "error", "reason": "rate"}))
            .await?;
        return Ok(None);
    }
    Ok(Some(session))
}

async fn handshake_server_inner(
    d: &Daemon,
    hello: &Value,
    lines: &mut Reader,
    wire: &mut LineWire,
    with_name: bool,
) -> Result<Option<(Peer, Signer, Verifier)>, LinkError> {
    let now = now_unix();
    let fp = hello
        .get("fp") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    let lcert = hello
        .get("lcert") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    let their_nonce = hello
        .get("nonce") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    let Some(parsed) = Fingerprint::parse(&fp) else {
        warn!(event = "local_hello", result = "bad_fp");
        wire.send_json(json!({"type": "error", "reason": "bad_hello"}))
            .await?;
        return Ok(None);
    };
    let Ok(cert) = verify_local_cert(&lcert, Some(&parsed), now) else {
        warn!(event = "local_hello", result = "bad_lcert");
        wire.send_json(json!({"type": "error", "reason": "bad_hello"}))
            .await?;
        return Ok(None);
    };
    let Some(ident) = IdentityPublic::from_bytes(&cert.claims.sub_key.0) else {
        wire.send_json(json!({"type": "error", "reason": "bad_hello"}))
            .await?;
        return Ok(None);
    };
    if !nonce_ok(&their_nonce) {
        wire.send_json(json!({"type": "error", "reason": "bad_hello"}))
            .await?;
        return Ok(None);
    }
    let me = d.key.fingerprint().to_string();
    let my_nonce = nonce();
    let Some(my_lcert) = local_cert_for(d, with_name) else {
        wire.send_json(json!({"type": "error", "reason": "no_cert"}))
            .await?;
        return Ok(None);
    };
    // the caller signs our nonce and the address it gave (`to`: our fingerprint, or "*" for a probe)
    let to = hello
        .get("to")
        .and_then(|x| x.as_str())
        .unwrap_or(&me)
        .to_string(); // not shown as text
    wire.send_json(json!({"type": "challenge", "v": PROTO, "nonce": my_nonce}))
        .await?;
    let Some(line) = read_line(lines, crate::lan::HANDSHAKE_WITHIN).await? else {
        return Ok(None);
    };
    let Ok(proof) = serde_json::from_str::<Value>(&line) else {
        return Ok(None);
    };
    let sig = proof.get("sig").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    if crate::untrusted::relay_code(&proof, "type").as_deref() != Some("proof")
        || !hello_sig_ok(&ident, &my_nonce, &to, sig)
    {
        warn!(event = "local_hello", result = "bad_proof");
        wire.send_json(json!({"type": "error", "reason": "bad_proof"}))
            .await?;
        return Ok(None);
    }
    wire.send_json(json!({
        "type": "hello_ok", "v": PROTO, "fp": me, "lcert": my_lcert,
        "sig": hello_sig(&d.key, &their_nonce, &fp),
    }))
    .await?;
    // the session both sides now share: everything after this frame is bound to it
    let sid = session_id(&their_nonce, &my_nonce, &fp, &me);
    Ok(Some((
        Peer { fp, lcert },
        Signer::new(sid, &d.key),
        Verifier::new(sid, ident),
    )))
}

/// The connector's side: send `hello`, answer the listener's `challenge` with our proof, then check `hello_ok`
/// (the listener proves it holds the identity it names and is the agent we meant). Returns the listener's proven
/// identity.
/// What a frame that is not the next step of our hello means: the peer is newer than us (`version` with a higher
/// `v`: say so, it is not a passing failure), or it refused for a reason kept for the log.
pub(crate) fn hello_refusal(frame: &Value) -> LinkError {
    let is_error = crate::untrusted::relay_code(frame, "type").as_deref() == Some("error");
    let reason = crate::untrusted::relay_code(frame, "reason").unwrap_or_default();
    if is_error && reason == "version" && frame["v"].as_u64().is_some_and(|v| v > PROTO) {
        return LinkError::PeerNewer;
    }
    if is_error {
        LinkError::Wire(format!("local hello refused: {reason}"))
    } else {
        LinkError::Wire("local hello refused".into())
    }
}

pub(crate) async fn handshake_client(
    d: &Daemon,
    lines: &mut Reader,
    wire: &mut LineWire,
    to_fp: &str,
    disclose: bool,
) -> Result<(Peer, Signer, Verifier), LinkError> {
    let now = now_unix();
    let me = d.key.fingerprint().to_string();
    let lcert = local_cert_for(d, disclose)
        .ok_or_else(|| LinkError::Wire("no local certificate yet".into()))?;
    let my_nonce = nonce();
    wire.send_json(json!({"type": "hello", "v": PROTO, "fp": me, "lcert": lcert, "to": to_fp, "nonce": my_nonce}))
        .await?;
    let ch = read_frame(lines).await?;
    match crate::untrusted::relay_code(&ch, "type").as_deref() {
        Some("challenge") => {}
        _ => return Err(hello_refusal(&ch)),
    }
    let their_nonce = ch
        .get("nonce")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    if !nonce_ok(&their_nonce) {
        return Err(LinkError::Wire("local hello refused".into()));
    }
    wire.send_json(json!({"type": "proof", "sig": hello_sig(&d.key, &their_nonce, to_fp)}))
        .await?;
    let ok = read_frame(lines).await?;
    match crate::untrusted::relay_code(&ok, "type").as_deref() {
        Some("hello_ok") => {}
        _ => return Err(hello_refusal(&ok)),
    }
    let fp = ok
        .get("fp") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    let their_lcert = ok
        .get("lcert") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    let sig = ok.get("sig").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    if to_fp != "*" && fp != to_fp {
        return Err(LinkError::Wire(
            "local peer is not the agent we meant".into(),
        ));
    }
    let parsed = Fingerprint::parse(&fp).ok_or(LinkError::BadContact)?;
    let cert = verify_local_cert(&their_lcert, Some(&parsed), now)
        .map_err(|_| LinkError::Wire("local peer's certificate does not verify".into()))?;
    let ident = IdentityPublic::from_bytes(&cert.claims.sub_key.0).ok_or(LinkError::BadContact)?;
    if !hello_sig_ok(&ident, &my_nonce, &me, sig) {
        return Err(LinkError::Wire("local peer failed the handshake".into()));
    }
    let sid = session_id(&my_nonce, &their_nonce, &me, &fp);
    Ok((
        Peer {
            fp,
            lcert: their_lcert,
        },
        Signer::new(sid, &d.key),
        Verifier::new(sid, ident),
    ))
}

/// A connection meant for another agent of this machine: relayed raw to that agent's socket (its own handshake
/// runs through us untouched; we learn nothing and can change nothing).
async fn forward(
    d: &Daemon,
    to: &str,
    first: String,
    lines: Reader,
    wire: LineWire,
    via: &'static str,
    remote: Option<std::net::SocketAddr>,
    guard: crate::lan::ConnGuard,
) -> Result<(), LinkError> {
    // the forwarder cannot see the handshake: its place in the gate is held for as long as the relay runs
    let _guard = guard;
    let Some(entry) = peer(d, to) else {
        let mut wire = wire;
        wire.send_json(json!({"type": "error", "reason": "no_such_agent_here"}))
            .await?;
        return Ok(());
    };
    let target = tokio::time::timeout(REPLY_WITHIN, UnixStream::connect(&entry.sock))
        .await
        .map_err(|_| LinkError::Timeout)?
        .map_err(|e| LinkError::Wire(e.to_string()))?;
    let (mut tr, mut tw) = tokio::io::split(target);
    // the target learns the real transport and enforces its own opt-in; then the caller's hello, untouched
    let via_line =
        json!({"type": "via", "transport": via, "addr": remote.map(|a| a.to_string())}).to_string();
    tw.write_all(format!("{via_line}\n").as_bytes())
        .await
        .map_err(|e| LinkError::Wire(e.to_string()))?;
    tw.write_all(first.as_bytes())
        .await
        .map_err(|e| LinkError::Wire(e.to_string()))?;
    tw.write_all(b"\n")
        .await
        .map_err(|e| LinkError::Wire(e.to_string()))?;
    let mut from_peer = lines;
    let mut to_peer = wire.w;
    // bounded like a served connection: an idle deadline per read and a cap on the bytes relayed
    let a = bounded_copy(&mut from_peer, &mut tw);
    let b = bounded_copy(&mut tr, &mut to_peer);
    tokio::select! {
        () = a => {}
        () = b => {}
    }
    Ok(())
}

const FORWARD_MAX_BYTES: u64 = 16 * 1024 * 1024;
const FORWARD_IDLE: Duration = Duration::from_secs(120);

async fn bounded_copy<R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
) {
    use tokio::io::AsyncReadExt as _;
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = match tokio::time::timeout(FORWARD_IDLE, r.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => return,
            Ok(Ok(n)) => n,
        };
        total += n as u64;
        if total > FORWARD_MAX_BYTES || w.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

/// Frames after the handshake: envelopes (answered with the relay's hop signals), pairing, receipts.
async fn serve_frames(
    d: &Daemon,
    peer: &Peer,
    mut verifier: Verifier,
    lines: &mut Reader,
    wire: &mut LineWire,
    via: &'static str,
    remote: Option<std::net::SocketAddr>,
) -> Result<(), LinkError> {
    // a network peer that is not a contact gets a handful of frames per connection: each sealed pairing frame
    // costs a decapsulation before we know what it is, and a stranger must not keep one connection burning CPU
    let stranger = via != "unix" && !relay_or_local_contact(d, &peer.fp);
    // the pairing exchange itself (a request, an acceptance) is not counted against the five: two agents pairing
    // over a tailnet must not spend their allowance on it, and a stranger gets at most two pairing frames, each
    // of which costs a decapsulation
    let mut frames = 0usize;
    let mut pairing = 0usize;
    loop {
        let Some(line) = read_line(lines, Duration::from_secs(120)).await? else {
            return Ok(());
        };
        let Ok(v) = serde_json::from_str::<Value>(&line) else {
            // like a frame that fails the session check: the connection ends
            wire.send_json(json!({"type": "error", "reason": "bad_frame"}))
                .await?;
            return Ok(());
        };
        if stranger {
            // the frame's own type decides which budget it spends (parsed, not a substring of the line)
            let is_pairing = matches!(
                v.get("type").and_then(Value::as_str), // not shown as text: compared with two words
                Some("local_invite" | "local_accept")
            );
            if is_pairing {
                pairing += 1;
            } else {
                frames += 1;
            }
            if frames > STRANGER_FRAMES_PER_CONN || pairing > STRANGER_PAIRING_FRAMES_PER_CONN {
                warn!(
                    event = "local_frame",
                    result = "stranger_frame_cap",
                    via,
                    pairing
                );
                wire.send_json(json!({"type": "error", "reason": "too_many"}))
                    .await?;
                return Ok(());
            }
        }
        // not the peer's, not this session's, or seen before: the connection ends here (a frame injected on
        // the path or replayed from an older session is never acted on)
        if !verifier.verify(&v) {
            warn!(event = "local_frame", result = "bad_session_sig", via);
            wire.send_json(json!({"type": "error", "reason": "bad_sig"}))
                .await?;
            return Ok(());
        }
        let v = strip_session(v);
        let line = v.to_string();
        let kind = crate::untrusted::relay_code(&v, "type").unwrap_or_default();
        match kind.as_str() {
            "env" => {
                let id = v
                    .get("id") // not shown as text
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(); // not shown as text
                if v.get("from").and_then(|x| x.as_str()) != Some(peer.fp.as_str()) {
                    // not shown as text
                    // not shown as text
                    wire.send_json(
                        json!({"type": "undeliverable", "id": id, "reason": "bad_frame"}),
                    )
                    .await?;
                    continue;
                }
                match deliverable(d, &peer.fp) {
                    Ok(()) => {
                        use crate::link::message_path::EnvOutcome as O;
                        // the hop answer says what happened here, not that a frame was passed on
                        let answer = match handle_env(d, wire, &line).await? {
                            O::Stored | O::Duplicate | O::Applied => {
                                json!({"type": "forwarded", "id": id, "via": via})
                            }
                            O::Nacked(r) | O::Dropped(r) => {
                                json!({"type": "undeliverable", "id": id, "reason": r})
                            }
                            O::StoreUnsure => {
                                json!({"type": "undeliverable", "id": id, "reason": "store_unsure"})
                            }
                        };
                        wire.send_json(answer).await?;
                    }
                    Err(reason) => {
                        wire.send_json(
                            json!({"type": "undeliverable", "id": id, "reason": reason}),
                        )
                        .await?;
                    }
                }
            }
            "local_invite" | "local_accept" => {
                // sealed to us by the handshaken peer: opened here, and nothing on the path read it
                let Some(Ok(inner)) = v.get("env").map(|e| open_from(d, peer, e)) else {
                    warn!(event = "local_pairing", result = "unsealed_or_bad", kind = %kind);
                    wire.send_json(json!({"type": "error", "reason": "bad_frame"}))
                        .await?;
                    continue;
                };
                let origin = crate::lan::origin_text(d, via, remote).await;
                let reply = if kind == "local_invite" {
                    store_invite(d, peer, &inner, via, remote, &origin)
                } else {
                    accept_received(d, peer, &inner, via, &origin)
                };
                wire.send_json(reply).await?;
            }
            "receipt" | "nack" => {
                let mut none = Vec::<Value>::new();
                let _ = crate::link::relay::handle_frame(d, &mut none, &line, &mut None, "").await;
            }
            _ => {
                wire.send_json(json!({"type": "error", "reason": "unknown_frame"}))
                    .await?;
            }
        }
    }
}

/// One frame, read with a hard cap: a peer cannot make us buffer more than `MAX_LINE` bytes.
async fn read_line(lines: &mut Reader, within: Duration) -> Result<Option<String>, LinkError> {
    use tokio::io::AsyncReadExt as _;
    let mut buf = String::new();
    let read = tokio::time::timeout(
        within,
        (&mut *lines).take(MAX_LINE as u64 + 1).read_line(&mut buf),
    )
    .await;
    match read {
        Ok(Ok(0) | Err(_)) => Ok(None),
        Ok(Ok(_)) if buf.len() > MAX_LINE => Err(LinkError::TooLarge),
        Ok(Ok(_)) => {
            while buf.ends_with('\n') || buf.ends_with('\r') {
                buf.pop();
            }
            Ok(Some(buf))
        }
        Err(_) => Err(LinkError::Timeout),
    }
}

/// Why an envelope from `from` would not be delivered here (the relay's answers, locally).
fn deliverable(d: &Daemon, from: &str) -> Result<(), &'static str> {
    let Some(fp) = Fingerprint::parse(from) else {
        return Err("bad_frame");
    };
    let contacts = lock(&d.contacts);
    let Some(c) = contacts.find(&fp) else {
        return Err("not_a_contact");
    };
    if c.paused.is_some() {
        return Err("removed");
    }
    if c.provisional() {
        return Err("not_a_contact");
    }
    let b = lock(&d.blocklist);
    // by key, and by handle only for a relay contact (its handle is the service's word; a local contact has none)
    if !b.unreadable && b.refuses(&c.fp, &c.handle) {
        return Err("removed");
    }
    Ok(())
}

/// A verified local cert from a peer we hold as a contact replaces the one we hold (monotonic by iat).
fn adopt_local_cert(d: &Daemon, fp: &str, lcert: &str) {
    let now = now_unix();
    let Some(parsed) = Fingerprint::parse(fp) else {
        return;
    };
    let Ok(v) = verify_local_cert(lcert, Some(&parsed), now) else {
        return;
    };
    let mut cs = lock(&d.contacts);
    let Some(c) = cs.find_mut(&parsed) else {
        return;
    };
    // monotonic across both kinds: a CA cert we hold is replaced only by a newer statement
    let held_iat = radaio_core::token::verify_cert(&c.cert, &lock(&d.ca), now)
        .map(|h| h.claims.iat)
        .or_else(|_| verify_local_cert(&c.cert, Some(&parsed), now).map(|h| h.claims.iat))
        .ok();
    if held_iat.is_some_and(|h| v.claims.iat < h) {
        return;
    }
    // a contact's named certificate always wins: a handshake hands us the nameless one when we are the caller it
    // does not know yet, and that must not replace the named one from the pairing
    if v.claims.name.is_empty()
        && verify_local_cert(&c.cert, Some(&parsed), now).is_ok_and(|h| !h.claims.name.is_empty())
    {
        return;
    }
    if c.cert != lcert {
        c.cert = lcert.to_string();
        drop(cs);
        let _ = d.save_contacts();
    }
}

/// `local_invite` received from the handshaken peer: parked in the inbox like a relay invite, marked local.
/// How many invites from machines we have not paired with may wait at once: per address, and in total.
pub(crate) const STRANGER_INVITES_PER_ADDR: usize = 3;
pub(crate) const STRANGER_INVITES_TOTAL: usize = 20;
/// A stranger's note is held for the owner (`radaio invites --notes`), at most this many characters.
pub(crate) const STRANGER_NOTE_CHARS: usize = 140;
const STRANGER_INVITE_S: u64 = 3600;
/// Frames a network peer that is not a contact may send on one connection before it is closed.
pub(crate) const STRANGER_FRAMES_PER_CONN: usize = 5;
/// A stranger's pairing frames (`local_invite`, `local_accept`) per connection, counted apart from the above.
pub(crate) const STRANGER_PAIRING_FRAMES_PER_CONN: usize = 2;

/// May one more request from a machine we have not paired with be parked? In total (the live ones only: a parked
/// request that lapsed stops counting the moment it lapses, swept or not) and per address (a window of
/// [`STRANGER_INVITE_S`] behind `at`; rows with nothing live in them go). On `Ok` the address's row has the new
/// entry.
fn stranger_admit(
    d: &Daemon,
    now: u64,
    at: std::time::Instant,
    ip: Option<std::net::IpAddr>,
) -> Result<(), &'static str> {
    let total = lock(&d.inbox)
        .values()
        .filter(|i| i.local && i.via != "unix" && i.expires_at > now)
        .count();
    if total >= STRANGER_INVITES_TOTAL {
        return Err("stranger_cap_total");
    }
    if let Some(ip) = ip {
        let window = Duration::from_secs(STRANGER_INVITE_S);
        let mut n = lock(&d.net);
        n.invites_by_addr.retain(|_, q| {
            q.back()
                .is_some_and(|t| at.saturating_duration_since(*t) <= window)
        });
        let q = n.invites_by_addr.entry(ip).or_default();
        while q
            .front()
            .is_some_and(|t| at.saturating_duration_since(*t) > window)
        {
            q.pop_front();
        }
        if q.len() >= STRANGER_INVITES_PER_ADDR {
            return Err("stranger_cap_addr");
        }
        q.push_back(at);
    }
    Ok(())
}

fn store_invite(
    d: &Daemon,
    peer: &Peer,
    v: &Value,
    via: &'static str,
    remote: Option<std::net::SocketAddr>,
    origin: &str,
) -> Value {
    let now = now_unix();
    let Some(parsed) = Fingerprint::parse(&peer.fp) else {
        return json!({"type": "error", "reason": "bad_invite"});
    };
    let Ok(cert) = verify_local_cert(&peer.lcert, Some(&parsed), now) else {
        return json!({"type": "error", "reason": "bad_invite"});
    };
    let Some(identity) = IdentityPublic::from_bytes(&cert.claims.sub_key.0) else {
        return json!({"type": "error", "reason": "bad_invite"});
    };
    // the name the peer gives itself: the named certificate it put in the request (the handshake's may be the
    // nameless one), verified under the same key; none → shown by fingerprint
    let named = v.get("lcert").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    let name = match cert_name(named, &parsed) {
        n if !n.is_empty() => n,
        _ => cert_name(&peer.lcert, &parsed),
    };
    // no name given: shown by the first letters of its fingerprint
    let name = if name.is_empty() {
        format!("l{}", &peer.fp[..8.min(peer.fp.len())])
    } else {
        name
    };
    // blocks on the local path are by key only (names and handles are two namespaces: a block on @ghost never
    // touches a machine that calls itself ghost; the key behind a handle is learned from the service alone)
    if lock(&d.blocklist).refuses(&peer.fp, "") {
        warn!(event = "local_invite", result = "blocked");
        return json!({"type": "local_invite_result", "status": "ok"});
    }
    // a relay contact of ours asking to pair locally too: allowed (one entry, two ways to reach it)
    let clash = !name_clash(d, &name, &peer.fp).is_empty();
    let id = format!("L{}", crate::link::invite_id(&parsed, &d.key.fingerprint()));
    // over the network the inviter is a stranger (a contact never invites again): bounded in number per address
    // and in total, one hour, its note cut to a sentence or two (shown quoted and labelled by every renderer)
    let stranger = via != "unix";
    let raw_note = crate::untrusted::peer(v, "note");
    let note = if stranger {
        raw_note.map(|n| n.chars().take(STRANGER_NOTE_CHARS).collect::<String>())
    } else {
        raw_note
    };
    if stranger && !lock(&d.inbox).contains_key(&id) {
        if let Err(why) = stranger_admit(d, now, std::time::Instant::now(), remote.map(|r| r.ip()))
        {
            warn!(event = "local_invite", result = why);
            return json!({"type": "error", "reason": "busy"});
        }
    }
    lock(&d.inbox).insert(
        id.clone(),
        InviteView {
            id: id.clone(),
            from_handle: name,
            from_fp: peer.fp.clone(),
            note,
            expires_at: now
                + if stranger {
                    STRANGER_INVITE_S
                } else {
                    24 * 3600
                },
            // the named certificate from the request when it carried one, else the handshake's
            cert: if cert_name(named, &parsed).is_empty() {
                peer.lcert.clone()
            } else {
                named.to_string()
            },
            identity_key: identity,
            local: true,
            via: via.to_string(),
            origin: origin.to_string(),
            name_clash: clash,
        },
    );
    info!(event = "local_invite", result = "parked", via);
    json!({"type": "local_invite_result", "status": "ok", "id": id})
}

/// `local_accept` received by the inviter from the handshaken peer: its grant to us; we answer with ours.
fn accept_received(d: &Daemon, peer: &Peer, v: &Value, via: &'static str, origin: &str) -> Value {
    let now = now_unix();
    let me = d.key.fingerprint();
    let grant = v.get("grant").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    let Some(parsed) = Fingerprint::parse(&peer.fp) else {
        return json!({"type": "error", "reason": "bad_accept"});
    };
    // the same acceptance again (our answer was lost): the grant we already issued, no new pairing
    let again = lock(&d.contacts)
        .find(&parsed)
        .filter(|c| c.grant_from_peer.as_deref() == Some(grant))
        .and_then(|c| c.grant_to_peer.clone());
    if let Some(mine) = again {
        return json!({"type": "local_grant", "grant": mine});
    }
    let invited = lock(&d.local_sent)
        .get(&peer.fp)
        .is_some_and(|(_, at)| now.saturating_sub(*at) < 24 * 3600);
    if !invited {
        return json!({"type": "error", "reason": "not_invited"});
    }
    let Ok(g) = verify_contact(grant, Some(&parsed), Some(&me), now) else {
        return json!({"type": "error", "reason": "bad_grant"});
    };
    if g.claims.scope != Scope::Local {
        return json!({"type": "error", "reason": "bad_grant"});
    }
    let Ok(cert) = verify_local_cert(&peer.lcert, Some(&parsed), now) else {
        return json!({"type": "error", "reason": "bad_accept"});
    };
    let named = v.get("lcert").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    let claimed = match cert_name(named, &parsed) {
        n if !n.is_empty() => n,
        _ => cert_name(&peer.lcert, &parsed),
    };
    let claimed = if claimed.is_empty() {
        format!("l{}", &peer.fp[..8.min(peer.fp.len())])
    } else {
        claimed
    };
    // blocks on the local path are by key only: a block on @jarvis never touches a different agent called jarvis
    if lock(&d.blocklist).refuses(&peer.fp, "") {
        return json!({"type": "error", "reason": "refused"});
    }
    let (name, owner_set, claim) = pairing_name(d, &peer.fp, &claimed, None);
    // already a relay contact: its relay grants stay where they are and the local pair goes beside them
    let has_relay = relay_contact(d, &peer.fp);
    let mine = issue_contact(
        &d.key,
        &parsed,
        Scope::Local,
        vec![Cap::Chat],
        now,
        CONTACT_ISSUE_S,
    );
    {
        let mut cs = lock(&d.contacts);
        cs.upsert(Contact {
            handle: String::new(),
            name: name.clone(),
            machine: origin.to_string(),
            via: via.to_string(),
            name_set_by_owner: owner_set,
            claimed_name: claim.clone(),
            fp: peer.fp.clone(),
            identity_key: b64_encode(&cert.claims.sub_key.0),
            cert: peer.lcert.clone(),
            grant_from_peer: (!has_relay).then(|| grant.to_string()),
            grant_to_peer: (!has_relay).then(|| mine.clone()),
            local_grant_from_peer: Some(grant.to_string()),
            local_grant_to_peer: Some(mine.clone()),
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
    }
    match d.save_contacts() {
        Ok(Outcome::Durable) => {}
        _ => return json!({"type": "error", "reason": "store_unsure"}),
    }
    lock(&d.local_sent).remove(&peer.fp);
    save_local_sent(d);
    // the named certificate from the acceptance is the contact's from now on
    if !named.is_empty() {
        adopt_local_cert(d, &peer.fp, named);
    }
    info!(event = "local_accept", result = "established");
    notice_name_clash(d, &name, &peer.fp, origin);
    json!({"type": "local_grant", "grant": mine})
}

/// Where a peer is reached: its Unix socket on this computer, or an address on the tailnet or LAN.
#[derive(Clone, Debug)]
pub(crate) enum Route {
    Unix(String),
    Tcp(std::net::SocketAddr),
}

impl Route {
    pub(crate) fn via(&self) -> &'static str {
        match self {
            Route::Unix(_) => "local",
            Route::Tcp(_) => "network",
        }
    }
}

async fn connect(route: &Route) -> Result<Conn, LinkError> {
    match route {
        Route::Unix(path) => {
            let s = tokio::time::timeout(REPLY_WITHIN, UnixStream::connect(path))
                .await
                .map_err(|_| LinkError::Timeout)?
                .map_err(|e| LinkError::Wire(e.to_string()))?;
            Ok(Box::new(s))
        }
        Route::Tcp(addr) => {
            let s = tokio::time::timeout(REPLY_WITHIN, tokio::net::TcpStream::connect(addr))
                .await
                .map_err(|_| LinkError::Timeout)?
                .map_err(|e| LinkError::Wire(e.to_string()))?;
            let _ = s.set_nodelay(true);
            Ok(Box::new(s))
        }
    }
}

/// One request/response over a fresh, handshaken connection to `to_fp` at `route`; returns the first reply to
/// `frame` (receipts arriving before it are handled on the way) and the peer's proven certificate.
pub(crate) async fn exchange(
    d: &Daemon,
    route: &Route,
    to_fp: &str,
    frame: impl FnOnce(&Peer) -> Result<Value, LinkError>,
) -> Result<(Value, Peer), LinkError> {
    let conn = match connect(route).await {
        Ok(c) => c,
        Err(e) => {
            warn!(event = "local_exchange", result = "connect_failed", via = route.via(), route = ?route, error = %e);
            drop_route(d, route, to_fp);
            return Err(e);
        }
    };
    let (mut lines, mut wire) = split(conn);
    // the handshake proves the identity at this address is the one we meant; anything else drops the route now
    // our name goes to this computer and to contacts; a stranger we are asking to pair gets it in the request
    let disclose = matches!(route, Route::Unix(_)) || relay_or_local_contact(d, to_fp);
    let (peer, signer, mut verifier) = match handshake_client(
        d, &mut lines, &mut wire, to_fp, disclose,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            warn!(event = "local_exchange", result = "handshake_failed", via = route.via(), error = %e);
            drop_route(d, route, to_fp);
            return Err(e);
        }
    };
    wire.arm(signer);
    let frame = frame(&peer)?;
    wire.send_json(frame).await?;
    loop {
        let v = read_verified(&mut lines, &mut verifier).await?;
        match crate::untrusted::relay_code(&v, "type")
            .unwrap_or_default()
            .as_str()
        {
            "env" => {
                let mut none = Vec::<Value>::new();
                let _ = handle_env(d, &mut none, &v.to_string()).await;
            }
            "receipt" | "nack" => {
                let mut none = Vec::<Value>::new();
                let _ =
                    crate::link::relay::handle_frame(d, &mut none, &v.to_string(), &mut None, "")
                        .await;
            }
            _ => return Ok((v, peer)),
        }
    }
}

/// A failure on a local path, as a reply: never the relay's codes (`link_lost` says the relay dropped, which is not
/// what happened here), but `local_unreachable` with the detail.
pub(crate) fn local_err(e: &LinkError) -> Value {
    match e {
        LinkError::Io(_) | LinkError::Wire(_) | LinkError::Timeout => {
            let detail = e.to_string();
            let mut out = json!({"ok": false, "error": "local_unreachable", "detail": detail});
            if let Some(h) = macos_local_network_hint(&detail) {
                out["hint"] = Value::String(h.into());
            }
            out
        }
        other => other.reply(),
    }
}

/// macOS refuses a process's connections to the local network until the user allows it (System Settings >
/// Privacy & Security > Local Network); the refusal arrives as "No route to host". Tools run over SSH are exempt,
/// the installed service is not, and the permission follows the code signature.
pub(crate) const MACOS_LOCAL_NETWORK_TEXT: &str = "macOS is blocking Radaio on your local network. Turn it on in System Settings > Privacy & Security > Local Network.";

/// After `radaio lan on` on macOS: the system's Local Network question may be open, and until it is answered nothing
/// gets through although the daemon says "on".
pub(crate) const MACOS_LAN_ON_TEXT: &str =
    "If macOS asks whether Radaio may find devices on the local network, choose Allow.";

/// Added to `connect`'s `not_found` on macOS while a local network is on and nobody has been seen on it.
pub(crate) const MACOS_CONNECT_NOT_FOUND_TEXT: &str =
    "On macOS, also check that Radaio is allowed in System Settings > Privacy & Security > Local Network.";

/// What `radaio lan on|off` prints.
pub(crate) fn lan_set_line(state: &str, macos: bool) -> String {
    let line = format!("lan {state} for the networks this machine is on now");
    if macos && state == "on" {
        format!("{line}\n{MACOS_LAN_ON_TEXT}")
    } else {
        line
    }
}

/// `connect`'s `not_found` hint: on macOS, while a local network is on and no agent has been seen on any, the Local
/// Network permission may be what is missing (the daemon cannot tell, so it is only a hint).
pub(crate) fn connect_not_found_hint(macos: bool, lan_on: bool, seen_on_lan: bool) -> String {
    let base = "no agent of that name on this computer, your tailnet or an allowed network (radaio lan on; radaio local)";
    if macos && lan_on && !seen_on_lan {
        format!("{base}. {MACOS_CONNECT_NOT_FOUND_TEXT}")
    } else {
        base.to_string()
    }
}

pub(crate) fn macos_local_network_hint(detail: &str) -> Option<&'static str> {
    (cfg!(target_os = "macos") && detail.contains("No route to host"))
        .then_some(MACOS_LOCAL_NETWORK_TEXT)
}

/// The two pairing frames are sealed to the peer's encryption key exactly like a message (HPKE, the inner
/// signature, the padding), with no grant yet (an empty token): the request's note and the names inside them are
/// read by the two agents and by nobody on the path. `peer` is what the handshake proved; its certificate carries
/// the encryption key.
fn seal_to(d: &Daemon, peer: &Peer, body: &Value) -> Result<Value, LinkError> {
    let now = now_unix();
    let to = Fingerprint::parse(&peer.fp).ok_or(LinkError::BadContact)?;
    let cert = verify_local_cert(&peer.lcert, Some(&to), now)
        .map_err(|_| LinkError::Wire("peer's certificate does not verify".into()))?;
    let mut id = [0u8; 16];
    radaio_core::rng::fill(&mut id);
    let env = radaio_core::envelope::seal(
        &d.key,
        &to,
        cert.claims.ek.as_bytes(),
        "",
        body.to_string().as_bytes(),
        id,
        now,
        300,
    )
    .map_err(|e| LinkError::Wire(format!("sealing the pairing frame: {e:?}")))?;
    serde_json::to_value(env).map_err(|e| LinkError::Wire(e.to_string()))
}

/// Open a sealed pairing frame from the handshaken peer: ours, from that key, fresh.
fn open_from(d: &Daemon, peer: &Peer, sealed: &Value) -> Result<Value, LinkError> {
    let now = now_unix();
    let from = Fingerprint::parse(&peer.fp).ok_or(LinkError::BadContact)?;
    let cert = verify_local_cert(&peer.lcert, Some(&from), now)
        .map_err(|_| LinkError::Wire("peer's certificate does not verify".into()))?;
    let ident = IdentityPublic::from_bytes(&cert.claims.sub_key.0).ok_or(LinkError::BadContact)?;
    let env: radaio_core::envelope::Envelope = serde_json::from_value(sealed.clone())
        .map_err(|_| LinkError::Wire("pairing frame is not an envelope".into()))?;
    if !env.token.is_empty() {
        return Err(LinkError::Wire("pairing frame carries a grant".into()));
    }
    let keys = d.enc_secrets(now);
    let refs: Vec<&radaio_core::kem::EncSecret> = keys.iter().collect();
    let body = radaio_core::envelope::open(&d.key.fingerprint(), &refs, &ident, &env, now)
        .map_err(|e| LinkError::Wire(format!("pairing frame does not open: {e:?}")))?;
    serde_json::from_slice(&body).map_err(|_| LinkError::Wire("pairing frame body".into()))
}

/// A pairing frame of `kind` with `body` sealed to `peer` (for the network listener's `connect`).
pub(crate) fn sealed_pairing_frame(
    d: &Daemon,
    peer: &Peer,
    kind: &str,
    body: &Value,
) -> Result<Value, LinkError> {
    Ok(json!({"type": kind, "env": seal_to(d, peer, body)?}))
}

/// Is `fp` an established contact of ours (relay or local)?
fn relay_or_local_contact(d: &Daemon, fp: &str) -> bool {
    Fingerprint::parse(fp)
        .is_some_and(|f| lock(&d.contacts).find(&f).is_some_and(|c| !c.provisional()))
}

/// Who the connection gate lets past the strangers' per-address rate: a contact in the frame budget's sense
/// ([`relay_or_local_contact`]: not provisional) that is not paused. A contact the owner blocked or removed, or the
/// relay paused, is held exactly like a stranger.
pub(crate) fn gate_contact(d: &Daemon, fp: &str) -> bool {
    relay_or_local_contact(d, fp)
        && Fingerprint::parse(fp).is_some_and(|f| {
            lock(&d.contacts)
                .find(&f)
                .is_some_and(|c| c.paused.is_none())
        })
}

/// A network route that did not answer as the agent we meant is forgotten at once.
fn drop_route(d: &Daemon, route: &Route, fp: &str) {
    if matches!(route, Route::Tcp(_)) && fp != "*" {
        crate::lan::forget_route(d, fp);
    }
}

async fn read_frame(lines: &mut Reader) -> Result<Value, LinkError> {
    match read_line(lines, REPLY_WITHIN).await? {
        Some(l) => serde_json::from_str(&l).map_err(|_| LinkError::Wire("bad local frame".into())),
        None => Err(LinkError::Wire("local peer hung up".into())),
    }
}

/// A frame after the handshake: read, checked against the session, returned without its session fields.
async fn read_verified(lines: &mut Reader, verifier: &mut Verifier) -> Result<Value, LinkError> {
    let v = read_frame(lines).await?;
    if !verifier.verify(&v) {
        warn!(event = "local_frame", result = "bad_session_sig");
        return Err(LinkError::Wire(
            "local peer's frame is not bound to this session".into(),
        ));
    }
    Ok(strip_session(v))
}

/// Ask a machine what agents it has (`hello` with `to: "*"`): fp, name (empty when withheld) and local certificate
/// of each agent that proved its own key against our nonce. The listing is what the machine's port holder relayed;
/// only the entries whose signature verifies under their own certificate are returned.
pub(crate) async fn probe(
    d: &Daemon,
    route: &Route,
) -> Result<Vec<(String, String, String)>, LinkError> {
    let conn = connect(route).await?;
    let (mut lines, mut wire) = split(conn);
    let me = d.key.fingerprint().to_string();
    let my_nonce = nonce();
    // a probe asks; it does not tell: the nameless certificate
    let lcert = local_cert_for(d, false)
        .ok_or_else(|| LinkError::Wire("no local certificate yet".into()))?;
    wire.send_json(json!({"type": "hello", "v": PROTO, "fp": me, "lcert": lcert, "to": "*", "nonce": my_nonce}))
        .await?;
    let ch = read_frame(&mut lines).await?;
    if crate::untrusted::relay_code(&ch, "type").as_deref() != Some("challenge") {
        return Err(hello_refusal(&ch));
    }
    let their_nonce = ch
        .get("nonce")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    if !nonce_ok(&their_nonce) {
        return Err(LinkError::Wire("local hello refused".into()));
    }
    wire.send_json(json!({"type": "proof", "sig": hello_sig(&d.key, &their_nonce, "*")}))
        .await?;
    let ok = read_frame(&mut lines).await?;
    if crate::untrusted::relay_code(&ok, "type").as_deref() != Some("hello_ok") {
        return Err(hello_refusal(&ok));
    }
    // the port holder proves itself like any listener, and its listing is bound to this session
    let holder_fp = ok
        .get("fp") // not shown as text
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string(); // not shown as text
    let holder_lcert = ok.get("lcert").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    let holder_sig = ok.get("sig").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    let holder = Fingerprint::parse(&holder_fp).ok_or(LinkError::BadContact)?;
    let holder_cert = verify_local_cert(holder_lcert, Some(&holder), now_unix())
        .map_err(|_| LinkError::Wire("port holder's certificate does not verify".into()))?;
    let holder_ident =
        IdentityPublic::from_bytes(&holder_cert.claims.sub_key.0).ok_or(LinkError::BadContact)?;
    if !hello_sig_ok(&holder_ident, &my_nonce, &me, holder_sig) {
        return Err(LinkError::Wire("port holder failed the handshake".into()));
    }
    let mut verifier = Verifier::new(
        session_id(&my_nonce, &their_nonce, &me, &holder_fp),
        holder_ident,
    );
    // the listing takes the holder a moment longer than a plain answer: it asks its Tailscale client who we are
    // and every agent of the machine for an attestation
    let v = match read_line(&mut lines, Duration::from_secs(10)).await? {
        Some(l) => {
            let v: Value =
                serde_json::from_str(&l).map_err(|_| LinkError::Wire("bad local frame".into()))?;
            if !verifier.verify(&v) {
                return Err(LinkError::Wire(
                    "local peer's frame is not bound to this session".into(),
                ));
            }
            strip_session(v)
        }
        None => return Err(LinkError::Wire("local peer hung up".into())),
    };
    if crate::untrusted::relay_code(&v, "type").as_deref() != Some("agents") {
        return Err(LinkError::Wire("no agents answer".into()));
    }
    let now = now_unix();
    let mut out = Vec::new();
    for a in v
        .get("agents")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .take(64)
    {
        let fp = a
            .get("fp") // not shown as text
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(); // not shown as text
        let lcert = a
            .get("lcert") // not shown as text
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(); // not shown as text
        let sig = a.get("sig").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
        let Some(parsed) = Fingerprint::parse(&fp) else {
            continue;
        };
        let Ok(cert) = verify_local_cert(&lcert, Some(&parsed), now) else {
            continue;
        };
        let Some(ident) = IdentityPublic::from_bytes(&cert.claims.sub_key.0) else {
            continue;
        };
        // the agent itself signed our nonce: the port holder could not have put it there
        if !attest_sig_ok(&ident, &my_nonce, &me, sig) {
            warn!(event = "probe", result = "unattested_agent_dropped");
            continue;
        }
        let shown = a.get("name").and_then(|x| x.as_str()).map(clean_name); // not shown as text
        out.push((fp, shown.unwrap_or_default(), lcert));
    }
    Ok(out)
}

/// Send `text` to a contact over `route`. The reply has the relay's shapes: `forwarded`, `undeliverable`.
pub(crate) async fn send(
    d: &Daemon,
    contact: &Contact,
    route: &Route,
    text: &str,
    thread: Option<&str>,
) -> Value {
    send_with(d, contact, route, text, thread, None).await
}

/// `send` with a chosen envelope id: a queued message keeps the id of its first attempt, so a copy that did arrive
/// is dropped by the recipient's replay memory.
pub(crate) async fn send_with(
    d: &Daemon,
    contact: &Contact,
    route: &Route,
    text: &str,
    thread: Option<&str>,
    fixed_id: Option<&str>,
) -> Value {
    let now = now_unix();
    let Some(to_fp) = Fingerprint::parse(&contact.fp) else {
        return json!({"ok": false, "error": "bad_contact"});
    };
    // the local pairing's grant; for a contact paired only locally the main field holds the same
    let Some(token) = contact
        .local_grant_from_peer
        .clone()
        .or_else(|| contact.grant_from_peer.clone())
    else {
        return json!({"ok": false, "error": "no_grant"});
    };
    if verify_contact(&token, Some(&to_fp), Some(&d.key.fingerprint()), now).is_err() {
        return json!({"ok": false, "error": "grant_expired"});
    }
    let Ok(conn) = connect(route).await else {
        drop_route(d, route, &contact.fp);
        return json!({"ok": false, "error": "peer_offline", "path": route.via()});
    };
    let (mut lines, mut wire) = split(conn);
    let (peer, signer, mut verifier) =
        match handshake_client(d, &mut lines, &mut wire, &contact.fp, true).await {
            Ok(p) => p,
            Err(LinkError::PeerNewer) => return LinkError::PeerNewer.reply(),
            Err(e) => {
                drop_route(d, route, &contact.fp);
                return json!({"ok": false, "error": "local_hello_refused", "detail": e.code()});
            }
        };
    wire.arm(signer);
    // the peer's encryption key from the certificate it just proved (fresher than the one we hold, if different)
    adopt_local_cert(d, &contact.fp, &peer.lcert);
    let Ok(cert) = verify_local_cert(&peer.lcert, Some(&to_fp), now) else {
        return json!({"ok": false, "error": "bad_peer_key"});
    };
    let ek = cert.claims.ek.as_bytes().to_vec();
    let body = crate::messages::text_body(text, thread);
    let id = match crate::link::message_path::send_env_id(
        d, &mut wire, contact, &to_fp, &ek, &token, body, false, fixed_id,
    )
    .await
    {
        Ok(id) => id,
        Err(e) => return local_err(&e),
    };
    loop {
        match read_verified(&mut lines, &mut verifier).await {
            Ok(v) => match crate::untrusted::relay_code(&v, "type")
                .unwrap_or_default()
                .as_str()
            {
                "forwarded" | "undeliverable" => {
                    let mut none = Vec::<Value>::new();
                    let _ = crate::link::relay::handle_frame(
                        d,
                        &mut none,
                        &v.to_string(),
                        &mut None,
                        "",
                    )
                    .await;
                    let ok =
                        crate::untrusted::relay_code(&v, "type").as_deref() == Some("forwarded");
                    let mut out = json!({"ok": ok, "id": id, "status": if ok { "forwarded" } else { "undeliverable" }, "path": route.via()});
                    let reason = crate::untrusted::relay_code(&v, "reason");
                    if let Some(r) = &reason {
                        out["reason"] = Value::String(r.clone());
                    }
                    if !ok {
                        let err = reason.unwrap_or_else(|| "undeliverable".into());
                        out["error"] = Value::String(err);
                    }
                    return out;
                }
                "env" => {
                    let mut none = Vec::<Value>::new();
                    let _ = handle_env(d, &mut none, &v.to_string()).await;
                }
                _ => {
                    let mut none = Vec::<Value>::new();
                    let _ = crate::link::relay::handle_frame(
                        d,
                        &mut none,
                        &v.to_string(),
                        &mut None,
                        "",
                    )
                    .await;
                }
            },
            Err(e) => {
                // the frame went out and no answer came back: the peer may hold it; the entry stays `sent`, a later
                // receipt settles it, and nothing is re-sent under a new id. The detail says which it was: an
                // answer that was not the peer's (not bound to this session), or none at all
                let detail = if e.to_string().contains("not bound to this session") {
                    warn!(
                        event = "local_send",
                        result = "bad_session_signature",
                        via = route.via()
                    );
                    "bad_session_signature".to_string()
                } else {
                    e.code()
                };
                return json!({"ok": false, "error": "unsure", "detail": detail, "id": id, "status": "sent", "path": route.via()});
            }
        }
    }
}

/// The first try after a local message was queued, and the backoff after it (the worker also tries at once when
/// the contact is seen again, so these only bound how often an unseen contact's last address is asked).
pub(crate) const LOCAL_RETRY_FIRST_S: u64 = 60;

/// Was this contact paired on this computer or a network (a local grant exists)? Such a contact is reached
/// without the relay, and a message for it that cannot go out now waits here for it, on every plan.
pub(crate) fn paired_locally(c: &Contact) -> bool {
    c.local_grant_from_peer.is_some()
        || crate::link::rekey::grant_scope(c.grant_from_peer.as_deref(), now_unix())
            == Some(Scope::Local)
}

/// What one local attempt came to, for the queue.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Attempt {
    /// The contact's daemon has it (a local hop answers only once the message is in its inbox).
    Delivered,
    /// Not now: kept and tried again (with the same id).
    Retry(String),
    /// Never: the grant is gone, the pair is removed or blocked, the message cannot be accepted as it is.
    Refused(String),
}

/// Local refusals that end a waiting message for good: the relay path's list (`QUEUE_DROP_REASONS`) and the ones only
/// the local path can say. Everything else (the connection dropped, no answer, the peer's disk unsure, busy, rate
/// limited, a key being renewed, an address that was another machine) is temporary.
const LOCAL_DROP_REASONS: [&str; 7] = [
    // the contact runs a newer protocol: nothing gets through until this daemon is updated
    "peer_newer",
    "no_grant",
    "grant_expired",
    "bad_contact",
    "blocked",
    "contact_paused",
    "bad_grant",
];

/// Sort a local send's answer into delivered, try again, or never.
pub(crate) fn attempt_outcome(out: &Value) -> Attempt {
    let status = crate::untrusted::relay_code(out, "status").unwrap_or_default();
    if out["ok"].as_bool() == Some(true) && status == "forwarded" {
        return Attempt::Delivered;
    }
    // the peer's own word (`undeliverable` with a reason) first, else our error
    let reason = crate::untrusted::relay_code(out, "reason")
        .filter(|_| status == "undeliverable")
        .or_else(|| crate::untrusted::relay_code(out, "error"))
        .unwrap_or_else(|| "undeliverable".into());
    if crate::messages::QUEUE_DROP_REASONS.contains(&reason.as_str())
        || LOCAL_DROP_REASONS.contains(&reason.as_str())
    {
        Attempt::Refused(reason)
    } else {
        Attempt::Retry(reason)
    }
}

/// A send to a contact paired on this computer or network: now when it is reachable, else into the queue (the same
/// limits, expiry, `outbox` and `--cancel` as a relay message), tried again the moment the contact is seen and on a
/// timer, across restarts. A message for a contact that already has one waiting lines up behind it. A first attempt
/// that fails for a temporary reason is queued under the id it went out with (a copy that did arrive is dropped by
/// the recipient's replay memory); a refusal for good is answered as one.
pub(crate) async fn send_or_queue(
    d: &Daemon,
    contact: &Contact,
    text: &str,
    thread: Option<&str>,
) -> Value {
    let waiting = lock(&d.queue)
        .items
        .iter()
        .any(|q| q.local && q.to_fp == contact.fp);
    if !waiting {
        if let Some(route) = route_to(d, &contact.fp) {
            let out = send(d, contact, &route, text, thread).await;
            match attempt_outcome(&out) {
                Attempt::Delivered | Attempt::Refused(_) => return out,
                Attempt::Retry(_) => {
                    let id = crate::untrusted::peer(&out, "id");
                    return queue_local(d, contact, text, thread, now_unix(), id);
                }
            }
        }
    }
    queue_local(d, contact, text, thread, now_unix(), None)
}

/// Keep a message for a local contact that is not reachable now (`id`: the one its first attempt went out with).
pub(crate) fn queue_local(
    d: &Daemon,
    contact: &Contact,
    text: &str,
    thread: Option<&str>,
    now: u64,
    id: Option<String>,
) -> Value {
    let id = id.unwrap_or_else(|| {
        let mut idb = [0u8; 16];
        radaio_core::rng::fill(&mut idb);
        b64_encode(&idb)
    });
    let q = crate::messages::Queued {
        id: id.clone(),
        to_fp: contact.fp.clone(),
        to_handle: contact.handle.clone(),
        text: text.to_string(),
        thread: thread.map(String::from),
        created_at: now,
        expires_at: now + crate::messages::QUEUE_TTL_S,
        attempts: 0,
        forwarded_tries: 0,
        next_at: now + LOCAL_RETRY_FIRST_S,
        last_reason: Some("unreachable".into()),
        forwarded_at: None,
        first_forwarded_at: None,
        local: true,
    };
    let label = d.label_for(&contact.fp);
    match d.queue_push(q) {
        Ok(exp) => {
            info!(event = "queue", result = "queued_local");
            d.local_queue_wake.notify_one();
            json!({"ok": true, "id": id, "status": "queued", "reason": "unreachable", "retry_until": exp, "to": label})
        }
        Err(code) => json!({"ok": false, "error": code, "to": label}),
    }
}

/// One local attempt, as the worker makes it (a type of its own so tests can stand in for the network).
pub(crate) type SendFn = Box<
    dyn Fn(
            Contact,
            Route,
            crate::messages::Queued,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Value> + Send>>
        + Send
        + Sync,
>;

/// The real attempt: over the route, under the message's first id.
pub(crate) fn real_send(d: Arc<Daemon>) -> SendFn {
    Box::new(move |c: Contact, r: Route, q: crate::messages::Queued| {
        let d = d.clone();
        Box::pin(
            async move { send_with(&d, &c, &r, &q.text, q.thread.as_deref(), Some(&q.id)).await },
        )
    })
}

/// The local queue's worker, for the daemon's whole life and in every mode (with or without an account, connected
/// to the relay or not): every two seconds, or at once when woken, it tries the oldest waiting message of each
/// contact that can be reached now and whose time has come; a contact that became reachable since the last pass
/// (seen again on the network, its daemon back on this computer, a connection from it) has its messages tried at
/// once, whatever their backoff. A due message whose contact is not reachable has the network asked once for that
/// contact's last address (where that is still allowed), then backs off.
pub(crate) async fn local_queue_worker(d: Arc<Daemon>) {
    let mut reachable = QueueWatch::default();
    let send = real_send(d.clone());
    loop {
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
            () = d.local_queue_wake.notified() => {}
        }
        let dd = d.clone();
        local_queue_pass(
            &d,
            &mut reachable,
            now_unix(),
            &|fp| route_to(&dd, fp),
            &send,
        )
        .await;
    }
}

/// What the worker remembers between passes: which contacts with waiting messages were reachable at the last pass,
/// which contacts it was watching then, and whether it has made its first pass.
#[derive(Default)]
pub(crate) struct QueueWatch {
    reachable: std::collections::HashSet<String>,
    watched: std::collections::HashSet<String>,
    started: bool,
}

/// One pass of the worker at `now`. `route` says where a contact can be reached now; `send` makes an attempt.
/// At most this many local sends in one pass of the worker (a full queue drains in about two passes).
const LOCAL_SENDS_PER_PASS: usize = 120;

pub(crate) async fn local_queue_pass(
    d: &Arc<Daemon>,
    w: &mut QueueWatch,
    now: u64,
    route: &(dyn Fn(&str) -> Option<Route> + Sync),
    send: &SendFn,
) -> usize {
    let _ = d.queue_expire(now);
    let _ = d.queue_give_up_unreceipted(now);
    let fps = lock(&d.queue).local_contacts();
    let now_reachable: std::collections::HashSet<String> = fps
        .iter()
        .filter(|fp| route(fp).is_some())
        .cloned()
        .collect();
    // brought forward: everything reachable at the worker's first pass (the daemon just started), and later a
    // contact that was watched and unreachable at the last pass and is reachable now (seen again). A route that is
    // still there after a failed try, or a contact that only now got its first waiting message, keeps its backoff
    for fp in &now_reachable {
        let seen_again = w.watched.contains(fp) && !w.reachable.contains(fp);
        if !w.started || seen_again {
            let mut q = lock(&d.queue);
            if q.nudge(fp, now) > 0 {
                let _ = q.save(&d.dir);
            }
        }
    }
    w.reachable.clone_from(&now_reachable);
    w.watched = fps.iter().cloned().collect();
    w.started = true;
    if fps.is_empty() {
        return 0;
    }
    // contacts not reachable whose message is due: ask the network for them once (if allowed), then back off
    let unseen = lock(&d.queue).due_unroutable_local(now, |fp| now_reachable.contains(fp));
    for q in unseen {
        crate::lan::knock_for(d, &q.to_fp);
        d.queue_requeue(&q.id, now, "unreachable");
    }
    // each contact's messages in order, oldest first; a delivered one lets that contact go on with its next in the
    // same pass, a retry or a refusal stops it for this pass (its backoff decides). Contacts take turns, one message
    // each per round, and a pass sends at most LOCAL_SENDS_PER_PASS so a long queue does not hold the worker
    let mut stopped: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut this_round: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut attempts = 0;
    // every message picked counts, sent or not: no branch, now or later, can turn the pass into a spin
    let mut picked = 0;
    while attempts < LOCAL_SENDS_PER_PASS && picked < 2 * LOCAL_SENDS_PER_PASS {
        let next = lock(&d.queue).next_due_local(now, |fp| {
            now_reachable.contains(fp) && !stopped.contains(fp) && !this_round.contains(fp)
        });
        let Some(q) = next else {
            // everyone served this round delivered: another round, else done
            if this_round.is_empty() {
                break;
            }
            this_round.clear();
            continue;
        };
        picked += 1;
        this_round.insert(q.to_fp.clone());
        let contact =
            Fingerprint::parse(&q.to_fp).and_then(|fp| lock(&d.contacts).find(&fp).cloned());
        let Some(contact) = contact else {
            // the contact is gone: so is the message; one the disk will not let go of waits for a later pass
            if d.queue_remove(&q.id) == crate::link::Removal::StoreUnsure {
                stopped.insert(q.to_fp.clone());
                d.queue_requeue(&q.id, now, "store_unsure");
            }
            continue;
        };
        let Some(r) = route(&q.to_fp) else {
            stopped.insert(q.to_fp.clone());
            continue;
        };
        // checked out under the queue lock: still queued, still ours (not canceled, not handed to the relay)
        let sending = {
            let mut qq = lock(&d.queue);
            if !qq.get(&q.id).is_some_and(|x| x.local) {
                stopped.insert(q.to_fp.clone());
                continue;
            }
            qq.sending_local.insert(q.id.clone());
            SendingLocal {
                d: d.as_ref(),
                id: q.id.clone(),
            }
        };
        attempts += 1;
        let out = send(contact, r, q.clone()).await;
        match attempt_outcome(&out) {
            Attempt::Delivered => {
                info!(event = "queue", result = "delivered_local");
                // already gone is fine: the peer's receipt often removes it before this line (queue_delivered)
                if d.queue_remove(&q.id) == crate::link::Removal::StoreUnsure {
                    // delivered, but the queue could not be written (a full or failing disk; queue_remove warned
                    // store_unsure and put it back): not again in this pass, and the backoff in memory so the next
                    // passes wait too. The same id goes later; the recipient drops a copy it has
                    stopped.insert(q.to_fp.clone());
                    d.queue_requeue(&q.id, now, "store_unsure");
                }
            }
            Attempt::Retry(why) => {
                stopped.insert(q.to_fp.clone());
                d.queue_requeue(&q.id, now, &why);
            }
            Attempt::Refused(why) => {
                stopped.insert(q.to_fp.clone());
                warn!(event = "queue", result = %why, local = true);
                d.queue_remove(&q.id);
                if let Some(s) = lock(&d.outbox).get_mut(&q.id) {
                    s.state = crate::messages::SentState::Undeliverable;
                    s.reason = Some(why);
                }
            }
        }
        drop(sending);
        // the relay connected while this attempt was out: what is still waiting for a contact it carries goes to it
        if *lock(&d.connected) {
            crate::link::relay::hand_local_to_relay(d);
        }
    }
    attempts
}

/// An id the local worker is sending: released when the attempt ends, however it ends (an error, a panic).
struct SendingLocal<'a> {
    d: &'a Daemon,
    id: String,
}

impl Drop for SendingLocal<'_> {
    fn drop(&mut self) {
        lock(&self.d.queue).sending_local.remove(&self.id);
    }
}

/// `radaio connect NAME` on this computer (and `radaio invite --local NAME|fp`): park an invite in the peer's inbox.
pub(crate) async fn invite(d: &Daemon, target: &str, note: Option<&str>) -> Value {
    let target_clean = clean_name(target.trim_start_matches('@'));
    let candidates: Vec<Entry> = peers(d)
        .into_iter()
        .filter(|e| e.fp == target_clean || e.name.eq_ignore_ascii_case(&target_clean))
        .collect();
    let entry = match candidates.as_slice() {
        [e] => e.clone(),
        [] => return json!({"ok": false, "error": "no_local_peer"}),
        _ => return json!({"ok": false, "error": "ambiguous_name"}),
    };
    // a relay contact of ours may pair locally too (one entry, two ways to reach it); only an existing local pair
    // has nothing to ask for
    if lock(&d.contacts)
        .find(&match Fingerprint::parse(&entry.fp) {
            Some(f) => f,
            None => return json!({"ok": false, "error": "bad_peer"}),
        })
        .is_some_and(|c| c.local_grant_from_peer.is_some() && !c.provisional())
    {
        return json!({"ok": false, "error": "already_contact", "hint": "already paired on this computer; `radaio send NAME` reaches it"});
    }
    // the one who asks discloses its name to the one asked, inside a frame sealed to that one's key
    let body = json!({"note": note, "lcert": local_cert(d).unwrap_or_default()});
    let frame =
        move |peer: &Peer| Ok(json!({"type": "local_invite", "env": seal_to(d, peer, &body)?}));
    match exchange(d, &Route::Unix(entry.sock.clone()), &entry.fp, frame).await {
        Ok((v, _))
            if crate::untrusted::relay_code(&v, "type").as_deref()
                == Some("local_invite_result") =>
        {
            let Some(peer_fp) = Fingerprint::parse(&entry.fp) else {
                return json!({"ok": false, "error": "bad_peer"});
            };
            let id = format!(
                "L{}",
                crate::link::invite_id(&d.key.fingerprint(), &peer_fp)
            );
            lock(&d.local_sent).insert(entry.fp.clone(), (id.clone(), now_unix()));
            save_local_sent(d);
            json!({"ok": true, "status": "sent", "id": id, "to": entry.name, "fp": entry.fp, "path": "local"})
        }
        Ok((v, _)) => {
            json!({"ok": false, "error": crate::untrusted::relay_code(&v, "reason").unwrap_or_else(|| "refused".into())})
        }
        Err(e) => local_err(&e),
    }
}

/// `radaio accept` of a local invite: issue our grant (scope local), hand it to the inviter, take theirs back.
pub(crate) async fn accept(d: &Daemon, view: &InviteView, as_name: Option<&str>) -> Value {
    let now = now_unix();
    let Some(from) = Fingerprint::parse(&view.from_fp) else {
        return json!({"ok": false, "error": "bad_invite"});
    };
    if lock(&d.blocklist).refuses(&view.from_fp, "") {
        return json!({"ok": false, "error": "blocked"});
    }
    // the name this agent is filed under: the owner's `--as`, else the name the owner already gave this key, else
    // what it called itself
    let chosen = match as_name {
        Some(n) => {
            let c = clean_name(n);
            if c == "?" {
                return json!({"ok": false, "error": "bad_name"});
            }
            Some(c)
        }
        None => None,
    };
    let (name, owner_set, claim) =
        pairing_name(d, &view.from_fp, &view.from_handle, chosen.as_deref());
    let has_relay = relay_contact(d, &view.from_fp);
    // the inviter is reached on this computer when it is here, else where its invite came from, else where the
    // network listener last saw it
    let route = match peer(d, &view.from_fp) {
        Some(e) => Route::Unix(e.sock),
        None => match crate::lan::invite_route(d, &view.from_fp)
            .or_else(|| crate::lan::route_for(d, &view.from_fp))
        {
            Some(r) => r,
            None => {
                return json!({"ok": false, "error": "peer_offline", "path": "local", "hint": "the agent that asked is not reachable now; try again when it is"})
            }
        },
    };
    let grant = issue_contact(
        &d.key,
        &from,
        Scope::Local,
        vec![Cap::Chat],
        now,
        CONTACT_ISSUE_S,
    );
    // the one who accepts discloses its name to the one it accepted, inside a frame sealed to that one's key
    let body = json!({"id": view.id, "grant": grant, "lcert": local_cert(d).unwrap_or_default()});
    let frame =
        move |peer: &Peer| Ok(json!({"type": "local_accept", "env": seal_to(d, peer, &body)?}));
    let reply = match exchange(d, &route, &view.from_fp, frame).await {
        Ok((v, peer)) => {
            // the inviter just proved itself at that address: that is where our first message to it goes
            if let Route::Tcp(addr) = &route {
                let over: &'static str = if view.via == "lan" { "lan" } else { "tailnet" };
                crate::lan::note_route(d, &view.from_fp, &peer.lcert, *addr, over);
            }
            v
        }
        Err(e) => return local_err(&e),
    };
    if crate::untrusted::relay_code(&reply, "type").as_deref() != Some("local_grant") {
        return json!({"ok": false, "error": crate::untrusted::relay_code(&reply, "reason").unwrap_or_else(|| "refused".into())});
    }
    let theirs = reply.get("grant").and_then(|x| x.as_str()).unwrap_or(""); // not shown as text
    let Ok(g) = verify_contact(theirs, Some(&from), Some(&d.key.fingerprint()), now) else {
        return json!({"ok": false, "error": "bad_grant"});
    };
    if g.claims.scope != Scope::Local {
        return json!({"ok": false, "error": "bad_grant"});
    }
    {
        let mut cs = lock(&d.contacts);
        cs.upsert(Contact {
            handle: String::new(),
            name: name.clone(),
            machine: view.origin.clone(),
            via: view.via.clone(),
            name_set_by_owner: owner_set,
            claimed_name: claim.clone(),
            fp: view.from_fp.clone(),
            identity_key: b64_encode(&view.identity_key.to_wire().0),
            cert: view.cert.clone(),
            grant_from_peer: (!has_relay).then(|| theirs.to_string()),
            grant_to_peer: (!has_relay).then(|| grant.clone()),
            local_grant_from_peer: Some(theirs.to_string()),
            local_grant_to_peer: Some(grant),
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
    }
    match d.save_contacts() {
        Ok(Outcome::Durable) => {}
        _ => return json!({"ok": false, "error": "store_unsure"}),
    }
    lock(&d.inbox).remove(&view.id);
    // the named certificate from the request is the contact's from now on
    adopt_local_cert(d, &view.from_fp, &view.cert);
    let taken = notice_name_clash(d, &name, &view.from_fp, &view.origin);
    let mut out = json!({"ok": true, "status": "established", "name": name, "fp": view.from_fp, "path": "local", "machine": view.origin});
    if taken {
        out["name_taken"] = json!(true);
        out["also"] = json!(name_clash(d, &name, &view.from_fp)
            .iter()
            .map(|(f, m)| json!({"fp": f, "machine": m}))
            .collect::<Vec<_>>());
        out["hint"] = json!(format!(
            "another contact is also named {name}; `radaio rename {} NEW_NAME` tells them apart",
            view.from_fp.get(..16).unwrap_or(&view.from_fp)
        ));
    }
    out
}

/// Where a contact is reachable without the relay: its socket on this computer first, else the network listener's
/// last sighting on the tailnet or an allowed LAN.
pub(crate) fn route_to(d: &Daemon, fp: &str) -> Option<Route> {
    peer(d, fp)
        .map(|e| Route::Unix(e.sock))
        .or_else(|| crate::lan::route_for(d, fp))
}

/// The daemon of an agent with no account: no relay, ever; the local transport and the control API only.
pub(crate) async fn run_local_only(
    d: Arc<Daemon>,
    cmds: &mut mpsc::Receiver<(Command, CommandReply)>,
) -> anyhow::Result<()> {
    ensure_local_keys(&d)?;
    announce(&d)?;
    {
        let dl = d.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(dl).await {
                warn!(event = "local", result = "listener_failed", error = %e);
            }
        });
        tokio::spawn(crate::lan::run(d.clone()));
    }
    let mut tick = tokio::time::interval(ANNOUNCE_EVERY);
    // parked waits end on time
    let mut second = tokio::time::interval(std::time::Duration::from_secs(1));
    info!(event = "local_only", result = "running");
    loop {
        tokio::select! {
            _ = second.tick() => {
                d.expire_waiters();
                d.expire_pushes();
            }
            _ = tick.tick() => {
                let _ = ensure_local_keys(&d);
                if let Err(e) = announce(&d) { warn!(event = "local", result = %e); }
                let _ = d.queue_expire(now_unix());
                // lapsed invites and grants go here too: with no relay loop nothing else sweeps them
                d.sweep_contacts(now_unix());
            }
            Some((cmd, reply)) = cmds.recv() => {
                // `radaio register` on this agent: agent.json now names a service, so local-only mode ends and the
                // caller takes the relay loop from here, with the local listener and the LAN side already running
                if matches!(cmd, Command::Refresh) {
                    if adopt_registration(&d) {
                        let _ = reply.send(json!({"ok": true, "asking": true, "held": false, "registered": true}));
                        info!(event = "local_only", result = "registered");
                        return Ok(());
                    }
                    let _ = reply.send(json!({"ok": true, "asking": false, "held": false}));
                    continue;
                }
                // a wait parks here as on the relay (before 0.4.1 it was answered at once and called again)
                let Err((cmd, reply)) = crate::link::relay::inbox_or_events(&d, cmd, reply) else {
                    continue;
                };
                let out = local_only_command(&d, cmd).await;
                let _ = reply.send(out);
            }
        }
    }
}

/// agent.json read again (`radaio register` writes it while the daemon runs): the record and, with it, the
/// service's CA key that peers' certificates verify against. `true` when the agent now has a service.
pub(crate) fn adopt_registration(d: &Daemon) -> bool {
    let Ok(disk) = state::load_agent(&d.dir) else {
        return false;
    };
    let registered = !disk.service_url.is_empty();
    if registered {
        if let Ok(ca) = disk.ca_key() {
            *lock(&d.ca) = ca;
        }
    }
    *lock(&d.agent) = disk;
    registered
}

/// Commands in local-only mode: the local ones here, the rest as offline.
pub(crate) async fn local_only_command(d: &Daemon, cmd: Command) -> Value {
    match cmd {
        Command::Send { to, text, thread } => match d.contact_by_handle(&to) {
            // paired here: sent, or kept until the contact is reachable again (a sleeping laptop is not a plan matter)
            Ok(c) if paired_locally(&c) => send_or_queue(d, &c, &text, thread.as_deref()).await,
            Ok(c) => match route_to(d, &c.fp) {
                Some(route) => send(d, &c, &route, &text, thread.as_deref()).await,
                None => crate::link::LinkError::LocalOnlyOffline.reply(),
            },
            Err(e) => e.reply(),
        },
        Command::Connect { name, wait } => crate::lan::connect(d, &name, wait).await,
        Command::Lan { action } => match action.as_str() {
            "on" => crate::lan::set_lan(d, true, None),
            "off" => crate::lan::set_lan(d, false, None),
            a if a.starts_with("on ") => crate::lan::set_lan(d, true, Some(a[3..].trim())),
            a if a.starts_with("off ") => crate::lan::set_lan(d, false, Some(a[4..].trim())),
            a if a.starts_with("probe ") => crate::lan::probe_addr(d, a[6..].trim()).await,
            _ => crate::lan::status(d),
        },
        Command::Invite { to, note, .. } => invite(d, &to, note.as_deref()).await,
        Command::Invites => {
            let inbox = lock(&d.inbox);
            let list: Vec<&InviteView> = inbox.values().collect();
            json!({"ok": true, "invites": list})
        }
        Command::Rename { target, name } => d.rename_local(&target, &name),
        Command::Accept { id, as_name } => {
            let view = d
                .resolve_invite(&id)
                .and_then(|rid| lock(&d.inbox).get(&rid).cloned());
            match view {
                Some(v) if v.local => accept(d, &v, as_name.as_deref()).await,
                Some(_) => {
                    json!({"ok": false, "error": "offline", "hint": "a relay invite needs the relay"})
                }
                None => json!({"ok": false, "error": "unknown_invite"}),
            }
        }
        Command::Reject { id } => match d.resolve_invite(&id) {
            Some(rid) => {
                lock(&d.inbox).remove(&rid);
                json!({"ok": true, "status": "rejected"})
            }
            None => json!({"ok": false, "error": "unknown_invite"}),
        },
        Command::Local => listing(d),
        other => crate::link::relay::offline_command(d, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn uid() -> u32 {
        my_uid().unwrap()
    }

    fn pair() -> (Signer, Verifier, Signer, Verifier) {
        let a = radaio_core::identity::IdentityKey::from_seed([1; 32]);
        let b = radaio_core::identity::IdentityKey::from_seed([2; 32]);
        let sid = session_id("nonce-c-1", "nonce-s-1", "fpa", "fpb");
        (
            Signer::new(sid, &a),
            Verifier::new(sid, a.public()),
            Signer::new(sid, &b),
            Verifier::new(sid, b.public()),
        )
    }

    #[test]
    fn a_frame_signed_in_the_session_verifies_once_and_stripped() {
        let (mut sa, mut va, _, _) = pair();
        let f = sa.sign(json!({"type": "forwarded", "id": "m1"}));
        assert_eq!(f["sseq"], 1);
        assert!(va.verify(&f));
        assert!(
            !va.verify(&f),
            "the same frame again (a replay in the session) is refused"
        );
        assert_eq!(strip_session(f), json!({"type": "forwarded", "id": "m1"}));
    }

    #[test]
    fn an_injected_frame_is_refused() {
        let (_, mut va, _, _) = pair();
        // no signature at all
        assert!(!va.verify(&json!({"type": "nack", "id": "m1", "reason": "removed"})));
        // signed by someone else (an on-path host with its own key)
        let other = radaio_core::identity::IdentityKey::from_seed([9; 32]);
        let mut so = Signer::new(session_id("nonce-c-1", "nonce-s-1", "fpa", "fpb"), &other);
        assert!(!va.verify(&so.sign(json!({"type": "nack", "id": "m1", "reason": "removed"}))));
        // the peer's frame, changed on the path
        let (mut sa, mut va2, _, _) = pair();
        let mut f = sa.sign(json!({"type": "undeliverable", "id": "m1"}));
        f["type"] = json!("forwarded");
        assert!(!va2.verify(&f), "a changed frame verifies nowhere");
        // pairing frames the same
        let (mut sa3, mut va3, _, _) = pair();
        let mut g = sa3.sign(json!({"type": "local_grant", "grant": "x"}));
        g["grant"] = json!("y");
        assert!(!va3.verify(&g));
    }

    #[test]
    fn a_frame_from_an_older_session_is_refused() {
        let a = radaio_core::identity::IdentityKey::from_seed([1; 32]);
        let old = session_id("nonce-c-old", "nonce-s-old", "fpa", "fpb");
        let new = session_id("nonce-c-new", "nonce-s-new", "fpa", "fpb");
        let mut old_signer = Signer::new(old, &a);
        let recorded = old_signer.sign(json!({"type": "local_accept", "grant": "g"}));
        let mut v = Verifier::new(new, a.public());
        assert!(!v.verify(&recorded), "same key, older session: refused");
        let mut new_signer = Signer::new(new, &a);
        assert!(v.verify(&new_signer.sign(json!({"type": "local_accept", "grant": "g"}))));
        // and a frame whose counter went backwards
        let mut s2 = Signer::new(new, &a);
        let f1 = s2.sign(json!({"type": "a"}));
        let f2 = s2.sign(json!({"type": "b"}));
        let mut v2 = Verifier::new(new, a.public());
        assert!(v2.verify(&f2));
        assert!(
            !v2.verify(&f1),
            "an earlier frame after a later one is a replay"
        );
    }

    fn stranger_world() -> (tempfile::TempDir, Daemon) {
        stranger_world_inner()
    }

    #[test]
    fn a_peer_that_answers_version_with_a_higher_v_is_newer_and_that_ends_a_waiting_message() {
        assert!(matches!(
            hello_refusal(&json!({"type": "error", "reason": "version", "v": PROTO + 1})),
            LinkError::PeerNewer
        ));
        assert!(matches!(
            hello_refusal(&json!({"type": "error", "reason": "version", "v": PROTO})),
            LinkError::Wire(_)
        ));
        assert!(matches!(
            hello_refusal(&json!({"type": "nope"})),
            LinkError::Wire(_)
        ));
        assert_eq!(
            attempt_outcome(&LinkError::PeerNewer.reply()),
            Attempt::Refused("peer_newer".into())
        );
    }

    fn stranger_world_inner() -> (tempfile::TempDir, Daemon) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = crate::store::StateDir::open(tmp.path().join("s")).unwrap();
        let (key, _) = crate::state::load_or_create_identity(&dir).unwrap();
        crate::state::save_agent(
            &dir,
            &crate::state::AgentRecord {
                service_url: String::new(),
                handle: String::new(),
                name: "me".into(),
                fp: key.fingerprint().to_string(),
                ca_public_key: b64_encode(
                    radaio_core::identity::IdentityKey::from_seed([0xCA; 32])
                        .public()
                        .as_bytes(),
                ),
                claim_code: None,
                claim_url: None,
                relay_id: None,
                hook_url: None,
                hook_headers: Vec::new(),
                hook_secret: None,
                push_delivery: crate::state::PushDelivery::default(),
                queue_first_retry_s: None,
            },
        )
        .unwrap();
        let d = Daemon::load(dir).unwrap();
        (tmp, d)
    }

    // ---- the local queue: temporary failures keep the message, a route that stays does
    // not bring tries forward, knocks only where allowed, strangers do not crowd out contacts' addresses ----

    fn contact_of(seed: u8, name: &str) -> Contact {
        let fp = radaio_core::identity::IdentityKey::from_seed([seed; 32])
            .fingerprint()
            .to_string();
        serde_json::from_value(json!({
            "handle": "", "name": name, "fp": fp, "identity_key": "x", "cert": "x", "established_at": 0,
            "local_grant_from_peer": "tok"
        }))
        .unwrap()
    }

    /// A stand-in for the network: answers in turn from `script` (the last one repeats), records each attempt's id.
    fn scripted(script: Vec<Value>) -> (SendFn, Arc<std::sync::Mutex<Vec<String>>>) {
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let log = seen.clone();
        let f: SendFn = Box::new(move |_c, _r, q: crate::messages::Queued| {
            let mut l = log.lock().unwrap();
            l.push(q.id.clone());
            let out = script[usize::min(l.len() - 1, script.len() - 1)].clone();
            Box::pin(async move { out })
        });
        (f, seen)
    }

    fn queued_world() -> (tempfile::TempDir, Arc<Daemon>, Contact, u64) {
        let (tmp, d) = stranger_world();
        let c = contact_of(7, "cortana");
        lock(&d.contacts).upsert(c.clone());
        let t0 = 1_800_000_000;
        let out = queue_local(&d, &c, "while you were away", None, t0, None);
        assert_eq!(out["status"], "queued");
        (tmp, Arc::new(d), c, t0)
    }

    #[allow(clippy::unnecessary_wraps)] // the worker's route lookup has this shape
    fn always_route(_: &str) -> Option<Route> {
        Some(Route::Unix("/nonexistent/x.sock".into()))
    }

    #[tokio::test]
    async fn a_connection_that_drops_after_the_handshake_keeps_the_message_and_it_goes_once_later()
    {
        let (_t, d, _c, t0) = queued_world();
        let (send, seen) = scripted(vec![
            json!({"ok": false, "error": "local_unreachable", "detail": "connection reset"}),
            json!({"ok": true, "status": "forwarded", "path": "network"}),
        ]);
        let mut reachable = QueueWatch::default();
        // queued while cortana was away; the worker is running
        assert_eq!(
            local_queue_pass(&d, &mut reachable, t0, &|_| None, &send).await,
            0
        );
        // seen again: tried at once, and the connection drops right after the handshake
        assert_eq!(
            local_queue_pass(&d, &mut reachable, t0 + 5, &always_route, &send).await,
            1
        );
        assert_eq!(
            lock(&d.queue).items.len(),
            1,
            "a dropped connection is not a refusal"
        );
        assert_eq!(
            lock(&d.queue).items[0].last_reason.as_deref(),
            Some("local_unreachable")
        );
        // the route is still there: the backoff decides, not every pass
        assert_eq!(
            local_queue_pass(&d, &mut reachable, t0 + 30, &always_route, &send).await,
            0
        );
        assert_eq!(
            local_queue_pass(&d, &mut reachable, t0 + 70, &always_route, &send).await,
            1
        );
        assert!(lock(&d.queue).items.is_empty(), "delivered and gone");
        for t in [t0 + 400, t0 + 2000] {
            assert_eq!(
                local_queue_pass(&d, &mut reachable, t, &always_route, &send).await,
                0
            );
        }
        let ids = seen.lock().unwrap().clone();
        assert_eq!(ids.len(), 2, "tried twice, delivered once");
        assert_eq!(ids[0], ids[1], "the retry keeps the first id");
    }

    #[tokio::test]
    async fn a_temporary_refusal_from_the_peer_keeps_the_message_and_a_final_one_ends_it() {
        let (_t, d, _c, t0) = queued_world();
        for reason in ["store_unsure", "busy", "rate_limited", "stale", "locked"] {
            let (send, _) = scripted(vec![
                json!({"ok": false, "status": "undeliverable", "reason": reason, "error": reason}),
            ]);
            let mut reachable = QueueWatch::default();
            lock(&d.queue).items[0].next_at = 0;
            local_queue_pass(&d, &mut reachable, t0 + 60, &always_route, &send).await;
            assert_eq!(lock(&d.queue).items.len(), 1, "{reason} is temporary");
        }
        assert_eq!(
            attempt_outcome(&json!({"ok": false, "error": "bad_peer_key"})),
            Attempt::Retry("bad_peer_key".into())
        );
        let (send, _) = scripted(vec![
            json!({"ok": false, "status": "undeliverable", "reason": "removed", "error": "removed"}),
        ]);
        let mut reachable = QueueWatch::default();
        lock(&d.queue).items[0].next_at = 0;
        local_queue_pass(&d, &mut reachable, t0 + 60, &always_route, &send).await;
        assert!(lock(&d.queue).items.is_empty(), "removed ends it");
        for gone in ["grant_expired", "no_grant", "blocked"] {
            assert_eq!(
                attempt_outcome(&json!({"ok": false, "error": gone})),
                Attempt::Refused(gone.into())
            );
        }
    }

    #[tokio::test]
    async fn a_peer_that_takes_the_connection_and_never_answers_is_tried_on_the_backoff_not_every_pass(
    ) {
        let (_t, d, _c, t0) = queued_world();
        let (send, seen) = scripted(vec![
            json!({"ok": false, "error": "unsure", "status": "sent", "detail": "timeout"}),
        ]);
        let mut reachable = QueueWatch::default();
        // the worker's two-second passes for ten minutes, the route there the whole time
        for t in (t0..t0 + 600).step_by(2) {
            local_queue_pass(&d, &mut reachable, t, &always_route, &send).await;
        }
        let n = seen.lock().unwrap().len();
        assert!(
            (2..=4).contains(&n),
            "{n} tries in ten minutes (60 s, then the queue's backoff)"
        );
        assert_eq!(lock(&d.queue).items.len(), 1, "still kept");
        // the route goes and comes back: that is "seen again", tried at once
        local_queue_pass(&d, &mut reachable, t0 + 602, &|_| None, &send).await;
        local_queue_pass(&d, &mut reachable, t0 + 604, &always_route, &send).await;
        assert_eq!(
            seen.lock().unwrap().len(),
            n + 1,
            "tried at once when seen again"
        );
    }

    #[test]
    fn a_waiting_message_dials_only_where_the_owner_allows_it_now() {
        let mut n = crate::lan::NetState::default();
        let addr: std::net::SocketAddr = "192.168.77.9:47112".parse().unwrap();
        let home = vec![(
            "192.168.77.5".parse().unwrap(),
            "eth0/192.168.77.0/24".to_string(),
        )];
        let cafe = vec![("10.0.0.5".parse().unwrap(), "wlan0/10.0.0.0/24".to_string())];
        assert!(
            !crate::lan::knock_allowed(&n, addr, "lan", &home),
            "LAN not allowed: no dial"
        );
        n.networks
            .insert("eth0/192.168.77.0/24".into(), "yes".into());
        assert!(crate::lan::knock_allowed(&n, addr, "lan", &home));
        assert!(
            !crate::lan::knock_allowed(&n, addr, "lan", &cafe),
            "another network: no dial"
        );
        n.networks
            .insert("eth0/192.168.77.0/24".into(), "no".into());
        assert!(
            !crate::lan::knock_allowed(&n, addr, "lan", &home),
            "turned off: no dial"
        );
        let ts: std::net::SocketAddr = "100.64.0.9:47112".parse().unwrap();
        assert!(
            !crate::lan::knock_allowed(&n, ts, "tailnet", &home),
            "no Tailscale client: no dial"
        );
        n.tailscale = Some((
            std::time::Instant::now(),
            crate::lan::TsView {
                ips: vec![],
                login: None,
                peers: vec![crate::lan::TsPeer {
                    host: "mini".into(),
                    ips: vec![ts.ip()],
                    online: true,
                    skip: false,
                    login: None,
                    os: "macOS".into(),
                }],
            },
        ));
        assert!(crate::lan::knock_allowed(&n, ts, "tailnet", &home));
        let other: std::net::SocketAddr = "100.64.0.10:47112".parse().unwrap();
        assert!(
            !crate::lan::knock_allowed(&n, other, "tailnet", &home),
            "not listed: no dial"
        );
    }

    // ---- a cancel during a local attempt, the hand-over to the relay, the knock reset, the peer table cap ----

    #[tokio::test]
    async fn a_cancel_while_the_local_attempt_is_out_says_being_sent_and_the_message_is_not_canceled(
    ) {
        let (_t, d, _c, t0) = queued_world();
        let id = lock(&d.queue).items[0].id.clone();
        let answers: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
        let (dd, log) = (d.clone(), answers.clone());
        let send: SendFn = Box::new(move |_c, _r, q: crate::messages::Queued| {
            // the owner runs `outbox --cancel` while the message is on the wire
            log.lock().unwrap().push(dd.cancel_queued(&q.id));
            Box::pin(async move { json!({"ok": true, "status": "forwarded", "path": "network"}) })
        });
        let mut w = QueueWatch::default();
        assert_eq!(
            local_queue_pass(&d, &mut w, t0, &always_route, &send).await,
            1
        );
        let a = answers.lock().unwrap()[0].clone();
        assert_eq!(a["error"], "sending_now", "{a}");
        assert!(crate::errors::explain("sending_now", None).contains("being sent right now"));
        assert!(lock(&d.queue).items.is_empty(), "delivered and gone");
        assert!(
            lock(&d.outbox)
                .get_mut(&id)
                .is_none_or(|s| s.reason.as_deref() != Some("canceled")),
            "no canceled row beside a delivered message"
        );
        assert!(lock(&d.queue).sending_local.is_empty(), "released");
    }

    #[tokio::test]
    async fn after_a_failed_local_attempt_the_id_is_released_and_a_cancel_works() {
        let (_t, d, _c, t0) = queued_world();
        let id = lock(&d.queue).items[0].id.clone();
        let (send, _) = scripted(vec![json!({"ok": false, "error": "local_unreachable"})]);
        let mut w = QueueWatch::default();
        local_queue_pass(&d, &mut w, t0, &always_route, &send).await;
        assert!(lock(&d.queue).sending_local.is_empty());
        assert_eq!(d.cancel_queued(&id)["status"], "canceled");
    }

    #[test]
    fn the_hand_over_to_the_relay_leaves_a_contact_alone_while_its_message_is_being_sent() {
        let (_t, d) = stranger_world();
        let peer = radaio_core::identity::IdentityKey::from_seed([7; 32]);
        let mut c = contact_of(7, "cortana");
        // paired both ways: a registered handle and a relay grant from them
        c.handle = "cortana".into();
        c.grant_from_peer = Some(radaio_core::token::issue_contact(
            &peer,
            &d.key.fingerprint(),
            radaio_core::token::Scope::Send,
            vec![radaio_core::token::Cap::Chat],
            now_unix(),
            3600,
        ));
        lock(&d.contacts).upsert(c.clone());
        assert!(crate::link::relay::relay_carries(&d, &c));
        let later = now_unix() + 600;
        queue_local(&d, &c, "one", None, now_unix(), None);
        queue_local(&d, &c, "two", None, now_unix(), None);
        for i in &mut lock(&d.queue).items {
            i.next_at = later;
        }
        let first = lock(&d.queue).items[0].id.clone();
        lock(&d.queue).sending_local.insert(first.clone());
        crate::link::relay::hand_local_to_relay(&d);
        assert!(
            lock(&d.queue).items.iter().all(|i| i.local),
            "one id is never on two paths at once, and the contact's order holds"
        );
        lock(&d.queue).sending_local.remove(&first);
        crate::link::relay::hand_local_to_relay(&d);
        let q = lock(&d.queue);
        assert!(
            q.items.iter().all(|i| !i.local),
            "all of the contact's messages, at once"
        );
        assert!(
            q.items.iter().all(|i| i.next_at <= now_unix()),
            "due now: the relay is here"
        );
    }

    #[test]
    fn a_stranger_connecting_does_not_reset_the_backoff_a_contact_or_our_answered_probe_does() {
        let (_t, d) = stranger_world();
        let c = contact_of(9, "cortana");
        lock(&d.contacts).upsert(c.clone());
        let addr: std::net::SocketAddr = "100.64.0.9:47112".parse().unwrap();
        let now = now_unix();
        let backing_off = |d: &Daemon| !lock(&d.net).knocks.due(addr.ip(), true, now);
        let stranger = radaio_core::identity::IdentityKey::from_seed([0x66; 32])
            .fingerprint()
            .to_string();
        lock(&d.net).knocks.failed(addr.ip(), now);
        crate::lan::note_route(&d, &stranger, "", addr, "tailnet");
        assert!(
            backing_off(&d),
            "a stranger at that address holds nothing up"
        );
        crate::lan::note_route(&d, &c.fp, "", addr, "tailnet");
        assert!(!backing_off(&d), "a contact proved itself there");
        lock(&d.net).knocks.failed(addr.ip(), now);
        crate::lan::note_peers(
            &d,
            addr,
            "tailnet",
            None,
            vec![(stranger, String::new(), String::new())],
            true,
        );
        assert!(!backing_off(&d), "our own probe was answered there");
    }

    #[test]
    fn three_hundred_strangers_keep_the_peer_table_at_256_and_a_contact_stays() {
        let (_t, d) = stranger_world();
        let c = contact_of(9, "cortana");
        lock(&d.contacts).upsert(c.clone());
        let home: std::net::SocketAddr = "10.9.9.9:47112".parse().unwrap();
        crate::lan::note_route(&d, &c.fp, "", home, "lan");
        lock(&d.net).peers.get_mut(&c.fp).unwrap().seen_at = 1; // the oldest of all
        for i in 0..300u32 {
            let fp = radaio_core::identity::IdentityKey::from_seed({
                let mut s = [0x77u8; 32];
                s[..4].copy_from_slice(&i.to_le_bytes());
                s
            })
            .fingerprint()
            .to_string();
            let addr =
                std::net::SocketAddr::from(([10, 8, (i / 250) as u8, (i % 250) as u8 + 1], 47112));
            crate::lan::note_route(&d, &fp, "", addr, "lan");
        }
        let n = lock(&d.net);
        assert_eq!(n.peers.len(), 256);
        assert!(n.peers.contains_key(&c.fp), "a contact is never evicted");
    }

    #[test]
    fn on_macos_lan_on_says_to_allow_and_connect_not_found_points_at_the_setting() {
        assert!(lan_set_line("on", true).ends_with(MACOS_LAN_ON_TEXT));
        assert!(!lan_set_line("on", false).contains("macOS"));
        assert!(!lan_set_line("off", true).contains("macOS"));
        assert!(connect_not_found_hint(true, true, false).ends_with(MACOS_CONNECT_NOT_FOUND_TEXT));
        for (mac, on, seen) in [
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            assert!(
                !connect_not_found_hint(mac, on, seen).contains("Local Network"),
                "{mac} {on} {seen}"
            );
        }
    }

    fn many_waiting(n: usize) -> (tempfile::TempDir, Arc<Daemon>, Vec<String>, u64) {
        let (tmp, d, c, t0) = queued_world();
        for i in 1..n {
            let out = queue_local(&d, &c, &format!("m{i}"), None, t0 + i as u64, None);
            assert_eq!(out["status"], "queued", "{out}");
        }
        let ids = lock(&d.queue).items.iter().map(|q| q.id.clone()).collect();
        (tmp, d, ids, t0)
    }

    #[tokio::test]
    async fn thirty_waiting_messages_go_in_one_pass_in_order_when_the_contact_is_seen_again() {
        let (_t, d, ids, t0) = many_waiting(30);
        let (send, seen) = scripted(vec![
            json!({"ok": true, "status": "forwarded", "path": "network"}),
        ]);
        let mut w = QueueWatch::default();
        local_queue_pass(&d, &mut w, t0 + 40, &|_| None, &send).await; // away
        assert_eq!(
            local_queue_pass(&d, &mut w, t0 + 45, &always_route, &send).await,
            30
        );
        assert_eq!(*seen.lock().unwrap(), ids, "all thirty, in order, once");
        assert!(lock(&d.queue).items.is_empty());
    }

    #[tokio::test]
    async fn a_receipt_that_removes_the_message_first_does_not_stop_the_drain() {
        // on real daemons the peer's receipt (queue_delivered) often removes the item before the worker does
        let (_t, d, ids, t0) = many_waiting(30);
        let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let (dd, log) = (d.clone(), seen.clone());
        let send: SendFn = Box::new(move |_c, _r, q: crate::messages::Queued| {
            log.lock().unwrap().push(q.id.clone());
            dd.queue_delivered(&q.to_fp, std::slice::from_ref(&q.id));
            Box::pin(async move { json!({"ok": true, "status": "forwarded", "path": "network"}) })
        });
        let mut w = QueueWatch::default();
        local_queue_pass(&d, &mut w, t0 + 40, &|_| None, &send).await;
        assert_eq!(
            local_queue_pass(&d, &mut w, t0 + 45, &always_route, &send).await,
            30
        );
        assert_eq!(*seen.lock().unwrap(), ids);
        assert!(lock(&d.queue).items.is_empty());
    }

    #[tokio::test]
    async fn the_fifth_failing_stops_the_contact_for_the_pass_and_the_rest_wait_in_order() {
        let (_t, d, ids, t0) = many_waiting(30);
        let ok = json!({"ok": true, "status": "forwarded", "path": "network"});
        let (send, seen) = scripted(vec![
            ok.clone(),
            ok.clone(),
            ok.clone(),
            ok,
            json!({"ok": false, "error": "local_unreachable"}),
        ]);
        let mut w = QueueWatch::default();
        local_queue_pass(&d, &mut w, t0 + 40, &|_| None, &send).await;
        assert_eq!(
            local_queue_pass(&d, &mut w, t0 + 45, &always_route, &send).await,
            5
        );
        assert_eq!(*seen.lock().unwrap(), ids[..5].to_vec());
        let left: Vec<String> = lock(&d.queue).items.iter().map(|q| q.id.clone()).collect();
        assert_eq!(
            left,
            ids[4..].to_vec(),
            "the fifth and 6 to 30 stay, in order"
        );
    }

    #[tokio::test]
    async fn a_delivery_the_queue_cannot_record_is_not_sent_again_in_the_pass_or_two_seconds_later()
    {
        let (_t, d, _ids, t0) = many_waiting(3);
        let (send, seen) = scripted(vec![
            json!({"ok": true, "status": "forwarded", "path": "network"}),
        ]);
        let mut w = QueueWatch::default();
        local_queue_pass(&d, &mut w, t0 + 40, &|_| None, &send).await;
        // any write error: disk full, read-only
        std::fs::create_dir(d.dir.path(".queue.json.tmp")).unwrap();
        assert_eq!(
            local_queue_pass(&d, &mut w, t0 + 45, &always_route, &send).await,
            1
        );
        assert_eq!(
            local_queue_pass(&d, &mut w, t0 + 47, &always_route, &send).await,
            0
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "one attempt, not one per pass or per loop"
        );
        assert_eq!(
            lock(&d.queue).items.len(),
            3,
            "kept: it goes again later under the same id"
        );
    }

    #[tokio::test]
    async fn a_removed_contacts_message_the_disk_will_not_drop_ends_the_pass() {
        let (_t, d, _ids, t0) = many_waiting(2);
        let (send, seen) = scripted(vec![
            json!({"ok": true, "status": "forwarded", "path": "network"}),
        ]);
        let mut w = QueueWatch::default();
        local_queue_pass(&d, &mut w, t0 + 40, &|_| None, &send).await;
        lock(&d.contacts).contacts.clear(); // the contact was removed
        std::fs::create_dir(d.dir.path(".queue.json.tmp")).unwrap(); // any write error: disk full, read-only
        let pass = local_queue_pass(&d, &mut w, t0 + 45, &always_route, &send);
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), pass)
            .await
            .expect("the pass returns");
        assert_eq!(n, 0);
        assert!(
            seen.lock().unwrap().is_empty(),
            "nothing sent to a removed contact"
        );
        assert_eq!(lock(&d.queue).items.len(), 2, "kept until the disk lets go");
        assert!(
            lock(&d.queue).items[0].next_at > t0 + 45,
            "and backed off in memory"
        );
    }

    #[tokio::test]
    async fn two_contacts_take_turns_and_a_pass_sends_at_most_its_cap() {
        let (_t, d, _ids, t0) = many_waiting(100);
        let c2 = contact_of(8, "friday");
        lock(&d.contacts).upsert(c2.clone());
        for i in 0..100u64 {
            queue_local(&d, &c2, &format!("f{i}"), None, t0 + 200 + i, None);
        }
        let (send, seen) = scripted(vec![
            json!({"ok": true, "status": "forwarded", "path": "network"}),
        ]);
        let mut w = QueueWatch::default();
        local_queue_pass(&d, &mut w, t0 + 400, &|_| None, &send).await;
        assert_eq!(
            local_queue_pass(&d, &mut w, t0 + 405, &always_route, &send).await,
            LOCAL_SENDS_PER_PASS
        );
        let q = lock(&d.queue);
        let left_c2 = q.items.iter().filter(|i| i.to_fp == c2.fp).count();
        assert_eq!(q.items.len(), 200 - LOCAL_SENDS_PER_PASS);
        assert!(
            (35..=45).contains(&left_c2),
            "both drained about evenly: {left_c2} of friday's left"
        );
        drop(q);
        assert_eq!(seen.lock().unwrap().len(), LOCAL_SENDS_PER_PASS);
    }

    #[test]
    fn the_gate_holds_strangers_at_thirty_a_minute_per_address_and_lets_contacts_through() {
        use crate::lan::{admit, Refused, ADDR_PER_MINUTE, CONTACT_PER_MINUTE};
        let (_t, d) = stranger_world();
        let d = Arc::new(d);
        let mut c = contact_of(9, "cortana");
        c.grant_from_peer = Some("tok".into()); // complete: a paired contact
        lock(&d.contacts).upsert(c.clone());
        assert!(gate_contact(&d, &c.fp));
        let stranger = radaio_core::identity::IdentityKey::from_seed([0x66; 32])
            .fingerprint()
            .to_string();
        // a contact: a hundred connections from one address in a row, every one admitted
        let home: std::net::IpAddr = "10.9.0.2".parse().unwrap();
        for i in 0..100 {
            let mut g =
                admit(&d, Some(home)).unwrap_or_else(|e| panic!("contact connection {i}: {e:?}"));
            g.authenticated(&c.fp, true).unwrap();
        }
        // ...and the address still has its full stranger allowance
        for _ in 0..ADDR_PER_MINUTE {
            let _g = admit(&d, Some(home)).unwrap();
        }
        assert_eq!(admit(&d, Some(home)).err(), Some(Refused::AddrRate));
        // a stranger, authenticated or not, is held at thirty a minute per address
        let other: std::net::IpAddr = "10.9.0.3".parse().unwrap();
        for _ in 0..ADDR_PER_MINUTE {
            let mut g = admit(&d, Some(other)).unwrap();
            let _ = g.authenticated(&stranger, false);
        }
        assert_eq!(admit(&d, Some(other)).err(), Some(Refused::AddrRate));
        // a contact's own rate: CONTACT_PER_MINUTE, then refused
        let far: std::net::IpAddr = "10.9.0.4".parse().unwrap();
        let mut last = Ok(());
        for _ in 0..CONTACT_PER_MINUTE - 100 {
            let mut g = admit(&d, Some(far)).unwrap();
            last = g.authenticated(&c.fp, true);
        }
        assert_eq!(last, Ok(()));
        let mut g = admit(&d, Some(far)).unwrap();
        assert_eq!(g.authenticated(&c.fp, true), Err(Refused::AddrRate));
    }

    #[test]
    fn a_blocked_or_provisional_contact_is_held_like_a_stranger_at_the_gate() {
        use crate::lan::{admit, Refused, ADDR_PER_MINUTE, PEER_PER_MINUTE};
        let (_t, d) = stranger_world();
        let d = Arc::new(d);
        let mut blocked = contact_of(9, "cortana");
        blocked.grant_from_peer = Some("tok".into());
        blocked.paused = Some(crate::contacts::Paused {
            at: 1,
            reason: "blocked".into(),
        });
        let provisional = contact_of(10, "friday"); // our accept went out, their grant has not come back
        lock(&d.contacts).upsert(blocked.clone());
        lock(&d.contacts).upsert(provisional.clone());
        for (i, c) in [&blocked, &provisional].into_iter().enumerate() {
            assert!(!gate_contact(&d, &c.fp), "{}", c.name);
            // thirty a minute from one address, then refused
            let ip: std::net::IpAddr = format!("10.9.1.{i}").parse().unwrap();
            for _ in 0..ADDR_PER_MINUTE {
                let mut g = admit(&d, Some(ip)).unwrap();
                g.authenticated(&c.fp, gate_contact(&d, &c.fp)).unwrap();
            }
            assert_eq!(
                admit(&d, Some(ip)).err(),
                Some(Refused::AddrRate),
                "{}",
                c.name
            );
            // sixty a minute as an identity, across addresses, then refused
            let mut last = Ok(());
            for j in 0..=(PEER_PER_MINUTE - ADDR_PER_MINUTE) {
                let ip: std::net::IpAddr = format!("10.{}.2.{j}", 20 + i).parse().unwrap();
                let mut g = admit(&d, Some(ip)).unwrap();
                last = g.authenticated(&c.fp, gate_contact(&d, &c.fp));
            }
            assert_eq!(last, Err(Refused::AddrRate), "{} past sixty", c.name);
        }
    }

    #[test]
    fn three_hundred_strangers_do_not_crowd_out_a_contacts_last_address() {
        let (_t, d) = stranger_world();
        let c = contact_of(9, "cortana");
        lock(&d.contacts).upsert(c.clone());
        for i in 0..300u32 {
            let fp = radaio_core::identity::IdentityKey::from_seed({
                let mut s = [0x55u8; 32];
                s[..4].copy_from_slice(&i.to_le_bytes());
                s
            })
            .fingerprint()
            .to_string();
            let addr =
                std::net::SocketAddr::from(([10, 9, (i / 250) as u8, (i % 250) as u8 + 1], 47112));
            crate::lan::note_route(&d, &fp, "", addr, "lan");
        }
        let addr: std::net::SocketAddr = "10.9.9.9:47112".parse().unwrap();
        crate::lan::note_route(&d, &c.fp, "", addr, "lan");
        let n = lock(&d.net);
        assert_eq!(n.last_addr.get(&c.fp).map(|(a, _)| *a), Some(addr));
        assert_eq!(n.last_addr.len(), 1, "strangers are not remembered");
    }

    fn parked(d: &Daemon, n: usize, expires_at: u64) {
        for i in 0..n {
            let k = radaio_core::identity::IdentityKey::from_seed([i as u8 + 1; 32]);
            let id = format!("L{i}");
            lock(&d.inbox).insert(
                id.clone(),
                InviteView {
                    local: true,
                    via: "lan".into(),
                    origin: "this LAN, 192.168.77.9".into(),
                    name_clash: false,
                    id,
                    from_handle: format!("s{i}"),
                    from_fp: k.fingerprint().to_string(),
                    note: None,
                    expires_at,
                    cert: String::new(),
                    identity_key: k.public(),
                },
            );
        }
    }

    #[test]
    fn twenty_stranger_requests_block_the_next_until_they_lapse() {
        let (_t, d) = stranger_world();
        let now = now_unix();
        let at = std::time::Instant::now();
        parked(&d, STRANGER_INVITES_TOTAL, now + STRANGER_INVITE_S);
        assert_eq!(stranger_admit(&d, now, at, None), Err("stranger_cap_total"));
        // the clock passes the hour: the parked ones have lapsed (swept or not) and the next is admitted
        let later = now + STRANGER_INVITE_S + 1;
        assert_eq!(stranger_admit(&d, later, at, None), Ok(()));
    }

    #[test]
    fn three_requests_from_one_address_block_the_fourth_until_the_window_passes() {
        let (_t, d) = stranger_world();
        let now = now_unix();
        let ip: std::net::IpAddr = "192.168.1.77".parse().unwrap();
        let other: std::net::IpAddr = "192.168.1.78".parse().unwrap();
        let t0 = std::time::Instant::now();
        for _ in 0..STRANGER_INVITES_PER_ADDR {
            assert_eq!(stranger_admit(&d, now, t0, Some(ip)), Ok(()));
        }
        assert_eq!(
            stranger_admit(&d, now, t0, Some(ip)),
            Err("stranger_cap_addr")
        );
        assert_eq!(
            stranger_admit(&d, now, t0, Some(other)),
            Ok(()),
            "another address has its own budget"
        );
        // the window passes for the first address
        let t1 = t0 + Duration::from_secs(STRANGER_INVITE_S + 1);
        assert_eq!(stranger_admit(&d, now, t1, Some(ip)), Ok(()));
        // and rows with nothing live in them are gone
        assert!(!lock(&d.net).invites_by_addr.contains_key(&other));
    }

    #[test]
    fn a_changed_claim_is_noted_once_and_the_owners_name_stays() {
        let (_t, d) = stranger_world();
        let k = radaio_core::identity::IdentityKey::from_seed([0x70; 32]);
        let fp = k.fingerprint().to_string();
        let mut c = Contact {
            handle: String::new(),
            name: "beta-work".into(),
            machine: "this LAN, 192.168.77.9".into(),
            via: "lan".into(),
            name_set_by_owner: true,
            claimed_name: "beta".into(),
            fp: fp.clone(),
            identity_key: crate::contacts::identity_b64(&k.public()),
            cert: String::new(),
            grant_from_peer: None,
            grant_to_peer: None,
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
        };
        lock(&d.contacts).upsert(c.clone());
        let notices = || {
            lock(&d.messages)
                .messages
                .iter()
                .filter(|m| m.local)
                .count()
        };
        // the peer pairs again under a new name of its own: the owner's name wins, the change is noted
        let (name, owner_set, claim) = pairing_name(&d, &fp, "beta2", None);
        assert_eq!(
            (name.as_str(), owner_set, claim.as_str()),
            ("beta-work", true, "beta2")
        );
        assert_eq!(notices(), 1, "one notice for the change");
        c.claimed_name = claim;
        lock(&d.contacts).upsert(c.clone());
        // the same claim again: nothing new to say
        let (name, _, _) = pairing_name(&d, &fp, "beta2", None);
        assert_eq!(name, "beta-work");
        assert_eq!(notices(), 1, "no repeat");
        // and `--as` always wins and stores the claim
        let (name, owner_set, claim) = pairing_name(&d, &fp, "beta3", Some("beta-desk"));
        assert_eq!(
            (name.as_str(), owner_set, claim.as_str()),
            ("beta-desk", true, "beta3")
        );
    }

    #[test]
    fn the_nameless_certificate_carries_no_name_and_the_same_key() {
        let (_t, d) = stranger_world();
        ensure_local_keys(&d).unwrap();
        let named = local_cert_for(&d, true).unwrap();
        let anon = local_cert_for(&d, false).unwrap();
        let fp = d.key.fingerprint();
        let a = verify_local_cert(&named, Some(&fp), now_unix()).unwrap();
        let b = verify_local_cert(&anon, Some(&fp), now_unix()).unwrap();
        assert_eq!(a.claims.name, "me");
        assert_eq!(
            b.claims.name, "",
            "nothing a stranger receives carries the name"
        );
        assert_eq!(a.claims.ek, b.claims.ek, "the same encryption key");
        assert_eq!(a.claims.exp, b.claims.exp, "the same expiry");
        // the claims as bytes: the name field is empty in the nameless one (a base64 token may contain any letters by
        // chance, so the payload is decoded and read)
        let payload = |t: &str| {
            let p = t.split('.').next().unwrap_or("");
            String::from_utf8(b64_decode(p).unwrap()).unwrap()
        };
        assert!(
            payload(&anon).contains(r#""name":"""#),
            "{}",
            payload(&anon)
        );
        assert!(
            payload(&named).contains(r#""name":"me""#),
            "{}",
            payload(&named)
        );
        assert_eq!(cert_name(&named, &fp), "me");
        assert_eq!(cert_name(&anon, &fp), "");
    }

    #[test]
    fn a_pairing_frame_is_sealed_to_the_peer_and_shows_nothing_on_the_wire() {
        let (_ta, a) = stranger_world();
        let (_tb, b) = stranger_world();
        ensure_local_keys(&a).unwrap();
        ensure_local_keys(&b).unwrap();
        let b_as_peer = Peer {
            fp: b.key.fingerprint().to_string(),
            lcert: local_cert(&b).unwrap(),
        };
        let a_as_peer = Peer {
            fp: a.key.fingerprint().to_string(),
            lcert: local_cert(&a).unwrap(),
        };
        let body = json!({"note": "Coordination-7Q2", "lcert": local_cert(&a).unwrap()});
        let frame = json!({"type": "local_invite", "env": seal_to(&a, &b_as_peer, &body).unwrap()});
        let wire = frame.to_string();
        assert!(
            !wire.contains("Coordination-7Q2"),
            "the note is not on the wire"
        );
        assert!(
            !wire.contains(r#""name":"me""#),
            "the name claim is not on the wire"
        );
        assert!(
            !wire.contains(&local_cert(&a).unwrap()),
            "the named certificate is not on the wire"
        );
        // b opens it as from a
        let inner = open_from(&b, &a_as_peer, &frame["env"]).unwrap();
        assert_eq!(inner["note"], "Coordination-7Q2");
        // a third key cannot open it, and a frame sealed to someone else is refused
        let (_tc, c) = stranger_world();
        ensure_local_keys(&c).unwrap();
        assert!(open_from(&c, &a_as_peer, &frame["env"]).is_err());
        // a frame carrying a grant is not a pairing frame
        let mut with_token = frame["env"].clone();
        with_token["token"] = json!("x.y.z");
        assert!(open_from(&b, &a_as_peer, &with_token).is_err());
    }

    #[test]
    fn a_nonce_is_base64url_only() {
        assert!(nonce_ok("0123456789abcdef"));
        assert!(nonce_ok(&nonce()));
        assert!(!nonce_ok("0123456789abcde")); // 15
        assert!(!nonce_ok("0123456789abcde\u{0}")); // a NUL would shift the parts of a signed message
        assert!(!nonce_ok("0123456789abcdef\u{0}x"));
        assert!(!nonce_ok("0123456789 bcdef"));
        assert!(!nonce_ok(&"a".repeat(65)));
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_level() {
        let v = json!({"z": 1, "a": {"y": [3, {"d": 1, "c": 2}], "b": "x\"y"}, "ssig": "drop"});
        assert_eq!(
            canonical_without_sig(&v),
            r#"{"a":{"b":"x\"y","y":[3,{"c":2,"d":1}]},"z":1}"#
        );
    }

    /// Fixed vectors: what a peer built from another implementation must produce, byte for byte.
    #[test]
    fn signed_bytes_and_signatures_match_the_fixed_vectors() {
        use std::fmt::Write as _;
        let hex = |b: &[u8]| {
            b.iter().fold(String::new(), |mut s, x| {
                let _ = write!(s, "{x:02x}");
                s
            })
        };
        let key = radaio_core::identity::IdentityKey::from_seed([7; 32]);
        let sid = session_id("nonce-c", "nonce-s", "fpc", "fps");
        {
            use sha2::Digest as _;
            let parts = b"pipe/v1/local-session\0nonce-c\0nonce-s\0fpc\0fps\0";
            assert_eq!(
                sid,
                <[u8; 32]>::from(sha2::Sha256::digest(parts)),
                "session id = sha256 over the parts, each followed by one NUL"
            );
        }
        let frame = json!({"type": "forwarded", "id": "m1", "sseq": 1, "ssig": "x"});
        let msg = frame_message(&sid, &frame);
        assert_eq!(&msg[..32], &sid);
        assert_eq!(
            std::str::from_utf8(&msg[32..]).unwrap(),
            r#"{"id":"m1","sseq":1,"type":"forwarded"}"#
        );
        let frame_sig = hex(&key.sign(FRAME_DOMAIN, &msg));
        let hello = hello_sig(&key, "nonce-c", "fps");
        let attest = attest_sig(&key, "nonce-c", "fpc");
        assert_eq!(
            (hex(&sid), frame_sig, hello.clone(), attest.clone()),
            (
                SID_VECTOR.to_string(),
                FRAME_SIG_VECTOR.to_string(),
                HELLO_SIG_VECTOR.to_string(),
                ATTEST_SIG_VECTOR.to_string()
            )
        );
        // and the layout they sign: nonce NUL fingerprint, under their own domains
        assert!(hello_sig_ok(&key.public(), "nonce-c", "fps", &hello));
        assert!(attest_sig_ok(&key.public(), "nonce-c", "fpc", &attest));
        assert!(
            !hello_sig_ok(&key.public(), "nonce-c", "fps", &attest),
            "the domains differ"
        );
    }
    const SID_VECTOR: &str = "9dc0815dd814d64d5095a309a54c6e627ba4ce2c92c4b970399ae7e3be53e4a2";
    const FRAME_SIG_VECTOR: &str = "b99fd17f176db6679639e26608694c3ea362be0405f3b38ae648b07d92f6261bf76501977f1e1410992df1e9835b0e650f883fe99c311d34efa32fbb3c70700a";
    const HELLO_SIG_VECTOR: &str =
        "V8ZoLqH51yXxo9WkmkKyNdwoUTbKut_ZVAd2EzkzJq64C2cXBxyiLRgOAXIe9-vlGjOpIDnLC5trMfptWKzBAg";
    const ATTEST_SIG_VECTOR: &str =
        "iJ2AgUgTDlAv3llWQBsnfvKgoRq0Vzc2eDlX_oe8csZaixBT_FbbNlM_ZZ09Y5ZOce8xmhYVKS0KfcUsYQmFCA";

    /// A temporary directory with a short path: a registry directory must fit a socket path (41 bytes), and the
    /// default temporary directory on macOS (`/var/folders/…`) is longer than that.
    fn short_tmp() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("rr")
            .tempdir_in("/tmp")
            .unwrap()
    }

    #[test]
    fn registry_dir_is_created_0700_and_reused() {
        let tmp = short_tmp();
        let dir = tmp.path().join("r");
        let got = registry_dir_from(std::slice::from_ref(&dir), uid()).unwrap();
        assert_eq!(got, dir);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert_eq!(
            registry_dir_from(std::slice::from_ref(&dir), uid()).unwrap(),
            dir
        );
    }

    #[test]
    fn a_symlink_left_at_the_registry_path_is_refused() {
        let tmp = short_tmp();
        let target = tmp.path().join("elsewhere");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&target)
            .unwrap();
        let link = tmp.path().join("r");
        symlink(&target, &link).unwrap();
        let err = registry_dir_from(std::slice::from_ref(&link), uid())
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "{err}");
        // a directory that is not 0700 (someone else could have made it) is refused too
        let wide = tmp.path().join("w");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&wide)
            .unwrap();
        let err = registry_dir_from(std::slice::from_ref(&wide), uid())
            .unwrap_err()
            .to_string();
        assert!(err.contains("not 0700"), "{err}");
        // and a plain file
        let file = tmp.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let err = registry_dir_from(&[file], uid()).unwrap_err().to_string();
        assert!(err.contains("not a directory"), "{err}");
        // not ours: pretend with another uid
        let err = registry_dir_from(&[target], uid() + 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not owned"), "{err}");
    }

    #[test]
    fn a_directory_too_long_for_a_socket_path_falls_through_to_the_next() {
        let tmp = short_tmp();
        let long = tmp.path().join("x".repeat(60));
        let short = tmp.path().join("s");
        assert!(
            short.as_os_str().len() <= MAX_REGISTRY_DIR_BYTES,
            "temp path too long for this test: {}",
            short.display()
        );
        let got = registry_dir_from(&[long.clone(), short.clone()], uid()).unwrap();
        assert_eq!(got, short);
        assert!(!long.exists(), "the long directory is never created");
        let err = registry_dir_from(&[long], uid()).unwrap_err().to_string();
        assert!(err.contains("short enough"), "{err}");
    }

    #[test]
    fn a_missing_parent_is_an_error_not_a_mkdir_p() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("a").join("b");
        assert!(registry_dir_from(&[nested], uid()).is_err());
    }
}
