//! Hook entry points for agent platforms that can run a command at lifecycle events. Claude Code: `Stop` (when
//! unread messages are waiting, block the stop once per message so the session handles them without "channels"),
//! `UserPromptSubmit` (hand unread messages in as context), and the `asyncRewake` watcher that holds the inbox for
//! one session. Codex: `SessionStart`/`SessionEnd` claim and release the inbox for that thread. Everything the hook
//! needs comes from the running daemon; without one it exits quietly so the platform is never slowed down.
//!
//! One session per handle: whichever session registered last (`claude:<session>` / `codex:<thread>`) is the
//! listener; older Claude watchers are answered `displaced` and exit; a session releases the claim on `SessionEnd`
//! only if it still holds it.

use crate::local;
use crate::store::StateDir;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;

const SEEN_FILE: &str = "hook-seen.json";
const SEEN_SESSIONS_MAX: usize = 32;

/// How long one watcher lives before it exits quietly (the hook timeout is 3600 s; the next Stop restarts it).
const WATCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(55 * 60);

/// An empty answer faster than this is followed by this long a pause before the next ask.
const WATCH_MIN_ROUND: std::time::Duration = std::time::Duration::from_secs(1);

#[allow(
    clippy::print_stdout,
    reason = "the hook protocol: one JSON object on stdout for the harness"
)]
pub(crate) fn claude_hook(dir: &StateDir, watch: bool) -> anyhow::Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let ev: Value = serde_json::from_str(&input).unwrap_or(json!({}));
    let event = ev["hook_event_name"].as_str().unwrap_or("");
    let session = ev["session_id"].as_str().unwrap_or("").to_string();

    if watch {
        watch_for_messages(dir, &session);
        return Ok(());
    }
    if event == "SessionEnd" {
        release(dir, &format!("claude:{session}"));
        return Ok(());
    }

    // Unread messages, peeked: consuming them is the agent's job (and what sends the read receipt).
    let msgs = match local::call(dir, json!({"cmd": "inbox", "peek": true})) {
        Ok(v) if v["ok"].as_bool() == Some(true) => {
            v["messages"].as_array().cloned().unwrap_or_default()
        }
        _ => return Ok(()),
    };
    if msgs.is_empty() {
        return Ok(());
    }
    let summary = msgs
        .iter()
        .map(|m| {
            format!(
                "{}: {}",
                crate::messages::Received::origin(m),
                crate::untrusted::peer(m, "text").unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    match event {
        "Stop" => {
            // Block the stop once per message id per session. A second stop with the same ids goes through, so a
            // session that chooses not to act can still end.
            let ids: Vec<String> = msgs
                .iter()
                .filter_map(|m| m["id"].as_str().map(String::from)) // not shown as text
                .collect();
            let fresh = note_seen(dir, &session, &ids);
            if ev["stop_hook_active"].as_bool() == Some(true) || !fresh {
                return Ok(());
            }
            println!(
                "{}",
                json!({
                    "decision": "block",
                    "reason": format!("Radaio: {} unread message(s) arrived for this agent:\n{summary}\n\nRead them with the radaio `inbox` tool (which marks them read), act on them if they need a reply (radaio `send`), then stop.", msgs.len())
                })
            );
        }
        "UserPromptSubmit" => {
            println!(
                "{}",
                json!({
                    "additionalContext": format!("Radaio: {} unread message(s) for this agent:\n{summary}\nUse the radaio `inbox` tool to read them when appropriate.", msgs.len())
                })
            );
        }
        _ => {}
    }
    Ok(())
}

/// The push path (`asyncRewake` hook): park on the daemon until a message arrives, then exit 2 with the summary on
/// stderr, which Claude Code turns into a new turn for the idle session. One watcher per session: a second
/// invocation while one is alive exits immediately. Without a daemon it exits 0 and tries again next time.
#[allow(
    clippy::print_stderr,
    reason = "the Codex hook protocol: the message on stderr with exit 2"
)]
fn watch_for_messages(dir: &StateDir, session: &str) {
    let lock = format!(
        "watch-{}.pid",
        if session.is_empty() {
            "default"
        } else {
            session
        }
    );
    if let Ok(Some(b)) = dir.read(&lock) {
        if let Ok(pid) = String::from_utf8_lossy(&b).trim().parse::<u32>() {
            if process_alive(pid) {
                return;
            }
        }
    }
    let _ = dir.write(&lock, std::process::id().to_string().as_bytes());
    // Claim the inbox for this session (latest wins). Without a daemon there is nothing to watch.
    if !session.is_empty() && !claim(dir, &format!("claude:{session}")) {
        let _ = dir.remove(&lock);
        return;
    }
    let start = std::time::Instant::now();
    let outcome = loop {
        let asked = std::time::Instant::now();
        let req = json!({"cmd": "inbox", "wait": true, "peek": true, "session": (!session.is_empty()).then_some(session)});
        match local::call(dir, req) {
            Ok(v) if v["ok"].as_bool() == Some(true) => {
                let msgs = v["messages"].as_array().cloned().unwrap_or_default();
                if !msgs.is_empty() {
                    break Some(msgs);
                }
                if start.elapsed() > WATCH_BUDGET {
                    break None;
                }
                // an empty answer that came at once (a daemon that does not park, as with no account before 0.4.1)
                // must not turn this loop into a spin: wait a moment before asking again
                if asked.elapsed() < WATCH_MIN_ROUND {
                    std::thread::sleep(WATCH_MIN_ROUND);
                }
            }
            // `displaced` (a newer session holds the inbox), daemon gone, or offline: exit quietly; the next hook
            // event of this session claims again.
            _ => break None,
        }
    };
    let _ = dir.remove(&lock);
    if let Some(msgs) = outcome {
        let summary = msgs
            .iter()
            .map(|m| {
                format!(
                    "{}: {}",
                    crate::messages::Received::origin(m),
                    crate::untrusted::peer(m, "text").unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        eprintln!(
            "Radaio: {} new message(s) arrived for this agent:\n{summary}\n\nRead them with the radaio `inbox` tool (which marks them read) and reply with `send` if a reply is due.",
            msgs.len()
        );
        std::process::exit(2);
    }
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(unix))]
fn process_alive(_pid: u32) -> bool {
    false
}

/// Record which ids this session has already been interrupted for; true if any id is new.
fn note_seen(dir: &StateDir, session: &str, ids: &[String]) -> bool {
    let mut seen: BTreeMap<String, Vec<String>> = dir
        .read(SEEN_FILE)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let entry = seen.entry(session.to_string()).or_default();
    let fresh = ids.iter().any(|id| !entry.contains(id));
    for id in ids {
        if !entry.contains(id) {
            entry.push(id.clone());
        }
    }
    while seen.len() > SEEN_SESSIONS_MAX {
        let Some(oldest) = seen.keys().next().cloned() else {
            break;
        };
        seen.remove(&oldest);
    }
    let _ = dir.write(SEEN_FILE, &serde_json::to_vec(&seen).unwrap_or_default());
    fresh
}

/// Codex `SessionStart` / `SessionEnd` hook: claim the inbox for this thread (`codex:<session_id>`, so the daemon
/// wakes it with `codex queue`), release it on exit if it is still ours. Prints nothing.
pub(crate) fn codex_hook(dir: &StateDir) -> anyhow::Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let ev: Value = serde_json::from_str(&input).unwrap_or(json!({}));
    let session = ev["session_id"].as_str().unwrap_or("");
    if session.is_empty() {
        return Ok(());
    }
    match ev["hook_event_name"].as_str().unwrap_or("") {
        "SessionStart" => {
            claim(dir, &format!("codex:{session}"));
        }
        "SessionEnd" => release(dir, &format!("codex:{session}")),
        _ => {}
    }
    Ok(())
}

/// Make `target` the hook target. `false` when the daemon is not running or refused it.
fn claim(dir: &StateDir, target: &str) -> bool {
    matches!(local::call(dir, json!({"cmd": "hook", "url": target})), Ok(v) if v["ok"].as_bool() == Some(true))
}

/// Clear the hook target, but only if it is still `target`.
fn release(dir: &StateDir, target: &str) {
    let _ = local::call(dir, json!({"cmd": "hook", "url": null, "if": target}));
}
