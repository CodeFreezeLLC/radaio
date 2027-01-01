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
pub(crate) fn claude_hook(dir: &StateDir, watch: bool) {
    let ev = HookInput::read();
    let event = ev.hook_event_name.as_str();
    let session = ev.session_id.clone();
    let started = radaio_core::time::now_unix();

    if watch {
        watch_for_messages(dir, &session);
        return;
    }
    // What this session was shown by an earlier hook (read before anything else: a watcher of this session that
    // shows something while this hook runs is not counted as seen yet)
    let shown_before = seen_ids(dir, &session);
    let msgs = match local::call(dir, json!({"cmd": "inbox", "peek": true})) {
        Ok(v) if v["ok"].as_bool() == Some(true) => {
            v["messages"].as_array().cloned().unwrap_or_default()
        }
        _ => return,
    };
    let mine = format!("claude:{session}");
    if event == "SessionEnd" {
        // a session closed right after a push has not acted on anything: what it was handed (by a hook, or by the
        // channel) is unread again for the next session; ending is not evidence of reading
        let _ = local::call(dir, json!({"cmd": "pushed_release", "by": mine}));
        // and what this session's own Claude Code took through the channel (never another session's)
        for by in channel_owners() {
            let _ = local::call(dir, json!({"cmd": "pushed_release", "by": by}));
        }
        release(dir, &mine);
        return;
    }
    // A Stop or a prompt of this session, so the turn that carried those messages has ended or the session is
    // taking its next prompt: what an earlier hook showed it in full, and what the channel pushed to it (into a
    // Claude Code started with the channel on) before this hook began, it got; they count as read now (with the
    // read receipt)
    // the channel holds that are this session's: made by the Claude Code this hook runs under (another session's
    // channel push is that session's evidence, not this one's)
    let own_channel = channel_owners();
    let got: Vec<String> = msgs
        .iter()
        .filter(|m| {
            let id = m["id"].as_str().unwrap_or(""); // not shown as text
            shown_before.iter().any(|s| s == id)
                || (m["pushed"]["by"]
                    .as_str()
                    .is_some_and(|by| own_channel.iter().any(|o| o == by))
                    && m["pushed"]["at"].as_u64().is_some_and(|at| at < started))
        })
        .filter_map(|m| m["id"].as_str().map(String::from)) // not shown as text
        .collect();
    if !got.is_empty() {
        let _ = local::call(dir, json!({"cmd": "inbox", "ids": got}));
    }
    // what this session has not been shown and no push path holds for it: unheld, or held by the channel of another
    // Claude Code (that session's evidence, not this one's; and a Claude Code that died without its SessionEnd leaves
    // such a hold behind): shown here too, twice at worst, never not at all
    let fresh: Vec<Value> = msgs
        .into_iter()
        .filter(|m| match m["pushed"]["by"].as_str() {
            None => true,
            Some(by) => {
                by.starts_with(crate::link::CHANNEL_HOLD_PREFIX)
                    && !own_channel.iter().any(|o| o == by)
            }
        })
        .filter(|m| {
            !m["id"] // not shown as text
                .as_str()
                .is_some_and(|id| shown_before.iter().any(|s| s == id))
        })
        .collect();
    if fresh.is_empty() {
        return;
    }
    let summary = summary(&fresh);
    let ids = ids_of(&fresh);

    match event {
        "Stop" => {
            // a stop that follows a block goes through, so a session that chooses not to act can still end
            if ev.stop_hook_active {
                return;
            }
            hand_over(dir, &session, &ids);
            println!(
                "{}",
                json!({
                    "decision": "block",
                    "reason": format!("Radaio: {} message(s) arrived for this agent:\n{summary}\n\nReply with the radaio `send` tool if a reply is due, then stop.", fresh.len())
                })
            );
        }
        "UserPromptSubmit" => {
            hand_over(dir, &session, &ids);
            println!(
                "{}",
                json!({
                    "additionalContext": format!("Radaio: {} message(s) for this agent:\n{summary}\nReply with the radaio `send` tool if a reply is due.", fresh.len())
                })
            );
        }
        _ => {}
    }
}

/// The fields a hook reads from what Claude Code hands it on stdin: the event, the session and whether a stop follows
/// a block. Nothing else is kept (the prompt, the transcript's path and the rest are skipped while parsing, never
/// stored, never read).
#[derive(serde::Deserialize, Default)]
struct HookInput {
    #[serde(default)]
    hook_event_name: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    stop_hook_active: bool,
}

impl HookInput {
    fn read() -> Self {
        serde_json::from_reader(std::io::stdin().lock()).unwrap_or_default()
    }
}

/// The channel hold owners this hook may speak for: `channel:<pid>` for each process above it (Claude Code runs the
/// hook through a shell, and its MCP servers are its children, so the pid the server recorded is an ancestor here).
fn channel_owners() -> Vec<String> {
    ancestors()
        .into_iter()
        .map(|p| format!("{}{p}", crate::link::CHANNEL_HOLD_PREFIX))
        .collect()
}

/// This process's ancestors, nearest first, up to 16 (Linux /proc, elsewhere `ps -o ppid=`).
fn ancestors() -> Vec<u32> {
    let mut out = Vec::new();
    let mut pid = std::os::unix::process::parent_id();
    while pid > 1 && out.len() < 16 {
        out.push(pid);
        let next = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| {
                // pid (comm) state ppid …: comm may hold spaces and parentheses, so read after the last ')'
                s.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().nth(1)?.parse::<u32>().ok())
            })
            .or_else(|| {
                std::process::Command::new("ps")
                    .args(["-o", "ppid=", "-p", &pid.to_string()])
                    .output()
                    .ok()
                    .and_then(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .trim()
                            .parse::<u32>()
                            .ok()
                    })
            });
        match next {
            Some(p) if p != pid => pid = p,
            _ => break,
        }
    }
    out
}

/// How long a message handed to a Claude session is held for it: longer than a turn, since its next hook confirms
/// it; its `SessionEnd`, or another session taking the inbox, ends the hold sooner.
const HOOK_HOLD_S: u64 = 3600;

/// "sender: text" per message, the whole text (a pushed message is not read again from the inbox).
fn summary(msgs: &[Value]) -> String {
    msgs.iter()
        .map(|m| {
            format!(
                "{}: {}",
                crate::messages::Received::origin(m),
                crate::untrusted::peer(m, "text").unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn ids_of(msgs: &[Value]) -> Vec<String> {
    msgs.iter()
        .filter_map(|m| m["id"].as_str().map(String::from)) // not shown as text
        .collect()
}

/// These messages are about to be shown to this session in full: remembered as shown to it (its next hook
/// confirms them) and held for it, so no other push path repeats them meanwhile.
fn hand_over(dir: &StateDir, session: &str, ids: &[String]) {
    // held first, then recorded as shown: a hook that dies between the two leaves a message held (shown again once
    // the hold ends), never one recorded as shown that the session did not get (which its next hook would confirm)
    let _ = local::call(
        dir,
        json!({"cmd": "pushed", "ids": ids, "by": format!("claude:{session}"), "hold_s": HOOK_HOLD_S}),
    );
    note_seen(dir, session, ids);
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
    let mine = format!("claude:{session}");
    let outcome = loop {
        let asked = std::time::Instant::now();
        let req = json!({"cmd": "inbox", "wait": true, "peek": true, "session": (!session.is_empty()).then_some(session)});
        match local::call(dir, req) {
            Ok(v) if v["ok"].as_bool() == Some(true) => {
                let msgs = v["messages"].as_array().cloned().unwrap_or_default();
                let shown = seen_ids(dir, session);
                // held by a push path (this session's, or the MCP channel's): not this watcher's to show
                let (unheld, _): (Vec<Value>, Vec<Value>) =
                    msgs.into_iter().partition(|m| m.get("pushed").is_none());
                let (again, fresh): (Vec<Value>, Vec<Value>) = unheld.into_iter().partition(|m| {
                    m["id"] // not shown as text
                        .as_str()
                        .is_some_and(|id| shown.iter().any(|s| s == id))
                });
                if !fresh.is_empty() {
                    break Some(fresh);
                }
                // shown to this session already and its hold ran out before a hook confirmed it: held for it
                // again (its next hook confirms it), so the daemon parks this watcher instead of answering at once
                if !again.is_empty() {
                    let _ = local::call(
                        dir,
                        json!({"cmd": "pushed", "ids": ids_of(&again), "by": mine, "hold_s": HOOK_HOLD_S}),
                    );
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
        hand_over(dir, session, &ids_of(&msgs));
        eprintln!(
            "Radaio: {} new message(s) arrived for this agent:\n{}\n\nReply with the radaio `send` tool if a reply is due.",
            msgs.len(),
            summary(&msgs)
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

/// The ids a hook has shown this session in full.
fn seen_ids(dir: &StateDir, session: &str) -> Vec<String> {
    read_seen(dir)
        .remove(session)
        .map(|e| e.ids)
        .unwrap_or_default()
}

/// Per session: the ids a hook showed it in full, and when it last did (so the oldest session is the one dropped).
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct SeenEntry {
    at: u64,
    ids: Vec<String>,
}

/// The seen file; one written by 0.4.2 or earlier (ids only, no time) reads as empty, which at worst shows a message
/// once more.
fn read_seen(dir: &StateDir) -> BTreeMap<String, SeenEntry> {
    dir.read(SEEN_FILE)
        .ok()
        .flatten()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Record which ids this session has been shown; true if any id is new.
fn note_seen(dir: &StateDir, session: &str, ids: &[String]) -> bool {
    let mut seen = read_seen(dir);
    let entry = seen.entry(session.to_string()).or_default();
    entry.at = radaio_core::time::now_unix();
    let fresh = ids.iter().any(|id| !entry.ids.contains(id));
    for id in ids {
        if !entry.ids.contains(id) {
            entry.ids.push(id.clone());
        }
    }
    // keep the sessions shown something most recently (before 0.4.3 the lexically first key went, which could be a
    // live session, whose messages were then shown again)
    while seen.len() > SEEN_SESSIONS_MAX {
        let Some(oldest) = seen
            .iter()
            .min_by_key(|(_, e)| e.at)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        seen.remove(&oldest);
    }
    let _ = dir.write(SEEN_FILE, &serde_json::to_vec(&seen).unwrap_or_default());
    fresh
}

/// Codex `SessionStart` / `SessionEnd` hook: claim the inbox for this thread (`codex:<session_id>`, so the daemon
/// wakes it with `codex queue`), release it on exit if it is still ours. Prints nothing.
pub(crate) fn codex_hook(dir: &StateDir) {
    let ev = HookInput::read();
    let session = ev.session_id.as_str();
    if session.is_empty() {
        return;
    }
    match ev.hook_event_name.as_str() {
        "SessionStart" => {
            claim(dir, &format!("codex:{session}"));
        }
        "SessionEnd" => release(dir, &format!("codex:{session}")),
        _ => {}
    }
}

/// Make `target` the hook target. `false` when the daemon is not running or refused it.
fn claim(dir: &StateDir, target: &str) -> bool {
    matches!(local::call(dir, json!({"cmd": "hook", "url": target})), Ok(v) if v["ok"].as_bool() == Some(true))
}

/// Clear the hook target, but only if it is still `target`.
fn release(dir: &StateDir, target: &str) {
    let _ = local::call(dir, json!({"cmd": "hook", "url": null, "if": target}));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With more sessions than the file keeps, the one shown something longest ago goes, not the lexically first.
    #[test]
    fn the_seen_file_drops_the_session_shown_something_longest_ago() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = StateDir::open(tmp.path().join("s")).unwrap();
        // "aaa" is the lexically first key and the most recent: it stays
        let mut seen = BTreeMap::new();
        for i in 0..SEEN_SESSIONS_MAX {
            seen.insert(
                format!("s{i:03}"),
                SeenEntry {
                    at: 100 + i as u64,
                    ids: vec![format!("m{i}")],
                },
            );
        }
        dir.write(SEEN_FILE, &serde_json::to_vec(&seen).unwrap())
            .unwrap();
        assert!(note_seen(&dir, "aaa", &["x".into()]));
        let after = read_seen(&dir);
        assert_eq!(after.len(), SEEN_SESSIONS_MAX);
        assert!(after.contains_key("aaa"));
        assert!(!after.contains_key("s000"), "the oldest went");
        assert_eq!(seen_ids(&dir, "aaa"), vec!["x".to_string()]);
        // a file from 0.4.2 (ids only) reads as empty
        dir.write(SEEN_FILE, br#"{"s1":["m1"]}"#).unwrap();
        assert_eq!(seen_ids(&dir, "s1"), [] as [String; 0]);
    }
}
