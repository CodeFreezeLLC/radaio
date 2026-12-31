//! Local control API: JSON lines over loopback TCP with a per-install token (works the same on every OS; the Unix
//! socket variant is an optimization for later). The CLI, the MCP adapter and the webhook bridge all talk to the
//! running daemon through this.
//!
//! Request: one line `{"token":"…","cmd":"…", ...}`. Response: one JSON line. Bounded line length.

use crate::link::{Command, CommandReply};
use crate::store::StateDir;
use radaio_core::encoding::b64_encode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

pub(crate) const CONTROL_FILE: &str = "control.json";
const MAX_LINE: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
pub(crate) struct ControlInfo {
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

impl std::fmt::Debug for ControlInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ControlInfo(port {})", self.port)
    }
}

/// Bind, write `control.json`, and serve until the runtime stops.
pub(crate) async fn serve(
    dir: StateDir,
    tx: mpsc::Sender<(Command, CommandReply)>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let mut tok = [0u8; 32];
    radaio_core::rng::fill(&mut tok);
    let token = b64_encode(&tok);
    let info = ControlInfo {
        port,
        token: token.clone(),
        pid: std::process::id(),
    };
    dir.write(CONTROL_FILE, &serde_json::to_vec(&info)?)?;
    info!(event = "control", result = "listening", port);

    loop {
        let (sock, _) = listener.accept().await?;
        let tx = tx.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let (r, mut w) = sock.into_split();
            let mut line = String::new();
            let mut reader = TokioBufReader::new(r).take(MAX_LINE as u64);
            let resp = match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) => handle_line(&line, &token, &tx).await,
            };
            let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into());
            out.push('\n');
            let _ = w.write_all(out.as_bytes()).await;
            let _ = w.shutdown().await;
        });
    }
}

async fn handle_line(line: &str, token: &str, tx: &mpsc::Sender<(Command, CommandReply)>) -> Value {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return json!({"ok": false, "error": "bad_request"}),
    };
    let given = req.get("token").and_then(|t| t.as_str()).unwrap_or("");
    if !constant_time_eq(given.as_bytes(), token.as_bytes()) {
        warn!(event = "control", result = "bad_token");
        return json!({"ok": false, "error": "unauthorized"});
    }
    let Some(cmd) = Command::parse(&req) else {
        return json!({"ok": false, "error": "unknown_command"});
    };
    if cmd.newer_address_target() {
        return json!({"ok": false, "error": "newer_address"});
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    if tx.send((cmd, reply_tx)).await.is_err() {
        return json!({"ok": false, "error": "daemon_stopping"});
    }
    match tokio::time::timeout(REPLY_TIMEOUT, reply_rx).await {
        Ok(Ok(v)) => v,
        Ok(Err(_)) => json!({"ok": false, "error": "no_reply"}),
        Err(_) => json!({"ok": false, "error": "timeout"}),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// The daemon's pid, written as soon as `radaio run` owns a state directory (before registration and before the
/// control port exist), removed on exit.
pub(crate) const PID_FILE: &str = "daemon.pid";

/// Is a daemon actually alive for this state directory? Either its control port answers, or it holds the pid file
/// and that process exists (a daemon still waiting for registration has no control port yet). A `control.json` or
/// `daemon.pid` left behind by a daemon that died counts as nothing.
pub(crate) fn daemon_live(dir: &StateDir) -> bool {
    if let Ok(Some(b)) = dir.read(CONTROL_FILE) {
        if let Ok(info) = serde_json::from_slice::<ControlInfo>(&b) {
            if TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], info.port)),
                Duration::from_millis(500),
            )
            .is_ok()
            {
                return true;
            }
        }
    }
    match dir.read(PID_FILE) {
        Ok(Some(b)) => String::from_utf8_lossy(&b)
            .trim()
            .parse::<u32>()
            .is_ok_and(|pid| pid != std::process::id() && process_alive(pid)),
        _ => false,
    }
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    // `kill -0`: exists and we may signal it (same user), without touching it
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(unix))]
fn process_alive(_pid: u32) -> bool {
    false
}

/// How long the control server waits for the daemon's answer to one command before answering `timeout` itself.
pub(crate) const REPLY_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a caller waits for the control server's answer: longer than [`REPLY_TIMEOUT`], so the server always
/// answers first.
pub(crate) const CALL_READ_TIMEOUT: Duration = Duration::from_secs(25);
const _: () = assert!(REPLY_TIMEOUT.as_secs() < CALL_READ_TIMEOUT.as_secs());

/// CLI side: send one command to the running daemon.
pub(crate) fn call(dir: &StateDir, mut req: Value) -> anyhow::Result<Value> {
    let info: ControlInfo = match dir.read(CONTROL_FILE)? {
        Some(b) => serde_json::from_slice(&b)?,
        None => anyhow::bail!("daemon not running (start it with `radaio run`)"),
    };
    let mut stream = TcpStream::connect(("127.0.0.1", info.port))
        .map_err(|_| anyhow::anyhow!("daemon not running (start it with `radaio run`)"))?;
    stream.set_read_timeout(Some(CALL_READ_TIMEOUT))?;
    req["token"] = Value::String(info.token);
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    let mut reader = BufReader::new(stream);
    let mut resp = String::new();
    reader.read_line(&mut resp)?;
    Ok(serde_json::from_str(&resp)?)
}
