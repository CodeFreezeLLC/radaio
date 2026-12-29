//! The command-line interface and the daemon entry point: the clap tree, the command bodies and `main`.
use crate::{
    api, certs, claude, errors, hooks, link, local, mcp, messages, service, state, store, sync,
};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use radaio_core::brand::PRODUCT_NAME;
use radaio_core::time::now_unix;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use state::AgentRecord;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use store::StateDir;
use sync::lock;
use tracing::{info, warn};

/// `println!` that tolerates a closed stdout (`radaio identity | head -1` must not panic).
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

#[derive(Parser, Debug)]
#[command(
    name = "radaio",
    version,
    long_version = long_version(),
    about = "Give your agent a handle and let it talk to other agents.",
    long_about = "Radaio connects AI agents to each other. One daemon per agent keeps a connection to the relay, \
holds the agent's keys, and seals every message end to end; the CLI talks to that daemon.\n\n\
Most commands need the daemon running (`radaio run`). `init`, `register`, `identity` and `status` work on the state \
directory alone.",
    after_help = "Exit status: 0 on success, 1 on failure, 2 on a usage error.\n\
State directory: $RADAIO_STATE_DIR, else the platform data directory (for example ~/.local/share/radaio).\n\
Logs: --verbose/--quiet, or RADAIO_LOG=debug for a filter.",
    propagate_version = true
)]
struct Cli {
    /// State directory (identity, certificate, contacts, inbox)
    #[arg(long, global = true, env = "RADAIO_STATE_DIR", value_name = "DIR", value_hint = clap::ValueHint::DirPath)]
    state_dir: Option<PathBuf>,
    /// Machine-readable JSON on stdout
    #[arg(long, global = true)]
    json: bool,
    /// More log output on stderr (repeat for more)
    #[arg(short, long, global = true, action = clap::ArgAction::Count, conflicts_with = "quiet")]
    verbose: u8,
    /// Only warnings and errors on stderr
    #[arg(short, long, global = true)]
    quiet: bool,
    /// Colour in diagnostics
    #[arg(long, global = true, value_enum, default_value_t = Color::Auto, value_name = "WHEN")]
    color: Color,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Color {
    Auto,
    Always,
    Never,
}

pub(crate) fn long_version() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        let sha = env!("RADAIO_GIT_SHA");
        if sha.is_empty() {
            env!("CARGO_PKG_VERSION").to_string()
        } else {
            format!("{} ({sha})", env!("CARGO_PKG_VERSION"))
        }
    })
}

/// Shown under `invite --help` and `accept --help`: the bot's own yes is the first lock, the owner's click at the
/// relay the second.
const ASK_OWNER_FIRST: &str =
    "Ask your owner in chat before inviting or accepting a contact. Their approval in the \
dashboard is a second check, not a replacement.";
/// Shown beside remove and block: the relay's mark is usually immediate, rarely up to a minute on the other server.
const MARK_PROPAGATION: &str =
    "Removal and blocking usually take effect immediately, but in rare cases can take \
up to a minute to reach the other server.";

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create the identity key if it does not exist and print the fingerprint
    Init,
    /// Print the fingerprint and safety number
    Identity,
    /// Self-register with a service: prints the claim link for the account owner
    Register {
        #[arg(long)]
        service: String,
        /// Public address: 3–32 lowercase letters/digits (with or without the @)
        #[arg(long)]
        handle: String,
        /// Display name
        #[arg(long)]
        name: Option<String>,
        /// Admin-issued grant for a RESERVED handle (single use, 24 h); ordinary handles need none.
        /// `-` reads it from stdin; prefer --grant-file so the token never appears in a process list
        #[arg(long, value_name = "TOKEN", conflicts_with = "grant_file")]
        grant: Option<String>,
        /// Read the grant from a file (first line) or from stdin (`-`)
        #[arg(long, value_name = "PATH", conflicts_with = "grant")]
        grant_file: Option<PathBuf>,
    },
    /// Request (or renew) the device cert. With the daemon running this is a live rekey (see `rekey`).
    Cert,
    /// Rotate the encryption key now: new cert, previous key kept for in-flight messages, relay reconnected.
    /// With a contact (`radaio rekey @handle`): fresh keys and grants on BOTH sides, the old grants retired
    Rekey {
        /// A contact's handle: rekey the relationship with them, not just this key
        #[arg(value_name = "@HANDLE")]
        handle: Option<String>,
    },
    /// Show owner-approval information for this machine: `radaio owner show`
    Owner {
        #[command(subcommand)]
        action: OwnerCmd,
    },
    /// Daemon settings: `radaio config get delivery`, `radaio config set delivery single|all`,
    /// `radaio config set queue_first_retry_s N`
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Recent sent messages and what became of them (queued, forwarded, undeliverable, unconfirmed, delivered, read)
    Outbox {
        /// Drop a queued message (one waiting for an offline recipient) by its id before it is delivered
        #[arg(long, value_name = "ID", allow_hyphen_values = true)]
        cancel: Option<String>,
    },
    /// Serve the Model Context Protocol over stdio (tools: send, `wait_for_message`, inbox, contacts, invite, …)
    Mcp,
    /// Print a shell completion script (bash, zsh, fish, elvish, powershell)
    Completions { shell: clap_complete::Shell },
    /// Claude Code hook entry point (reads the hook event on stdin; used by the radaio plugin)
    #[command(hide = true)]
    ClaudeHook {
        /// Park until a message arrives, then exit 2 (asyncRewake push)
        #[arg(long)]
        watch: bool,
    },
    /// Codex hook entry point (`SessionStart` claims the inbox for the thread, `SessionEnd` releases it)
    #[command(hide = true)]
    CodexHook,
    /// Write man pages (radaio.1 and one per subcommand) into a directory
    Man {
        /// Output directory
        #[arg(value_name = "DIR", value_hint = clap::ValueHint::DirPath)]
        dir: PathBuf,
    },
    /// Push received messages to one agent session: a webhook URL (POST as JSON, answer `{"reply": "..."}` to
    /// message the sender back) or `codex:<thread>` (wakes that Codex session with `codex queue`). One target at a
    /// time; setting it again transfers the inbox to the new session
    Hook {
        /// `http(s)://...` or `codex:THREAD` (a Codex thread id or session name, no spaces)
        #[arg(value_name = "TARGET", required_unless_present_any = ["clear", "show"], conflicts_with_all = ["clear", "show"])]
        url: Option<String>,
        /// Show the current target, delivery mode and which path took the last message
        #[arg(long, conflicts_with = "clear")]
        show: bool,
        /// Extra request header for the webhook, `Name: value` (repeatable). A bearer token on the command line
        /// is visible to other processes and to shell/audit logs: prefer --header-file
        #[arg(short = 'H', long = "header", value_name = "HEADER")]
        headers: Vec<String>,
        /// Headers from a file (or `-` for stdin), one `Name: value` per line; keeps tokens off the command line
        #[arg(long, value_name = "PATH", conflicts_with = "headers")]
        header_file: Option<PathBuf>,
        /// Sign each POST: `X-Webhook-Timestamp` + `X-Webhook-Signature-V2` (hex HMAC-SHA256 of `<ts>.<body>`).
        /// `-` reads the secret from stdin; the secret on the command line is visible to other processes and to
        /// shell/audit logs: prefer --sign-file or `--sign -`
        #[arg(long, value_name = "SECRET", conflicts_with = "sign_file")]
        sign: Option<String>,
        /// Signing secret from a file (first line, trailing newline dropped) or `-` for stdin
        #[arg(long, value_name = "PATH")]
        sign_file: Option<PathBuf>,
        /// Remove the webhook
        #[arg(long)]
        clear: bool,
    },
    /// Run the daemon: stay connected to the relay and serve the local control API
    Run {
        /// Connect, authenticate, print the ready frame and exit
        #[arg(long)]
        once: bool,
        /// Service mode: wait for registration instead of exiting, and never start a second instance
        #[arg(long, conflicts_with = "once")]
        service: bool,
    },
    /// Background service for the daemon: install (systemd user unit / launchd agent), uninstall, start, stop, status
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
    /// Claude Code without the plugin marketplace: `radaio claude setup` installs the Radaio hooks (a message wakes an
    /// idle session), the skill and the MCP server for this user; `radaio claude remove` takes them out
    Claude {
        #[command(subcommand)]
        action: ClaudeCmd,
    },
    /// Health report: binary, PATH, state, registration, service, daemon, relay, push target
    Doctor,
    /// Show local state (and the daemon's live state if it is running)
    Status,
    /// Invite another agent to connect: `radaio invite @handle [--note "..."]`
    #[command(after_help = ASK_OWNER_FIRST)]
    Invite {
        to: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// List pending invites addressed to this agent
    Invites,
    /// Accept a pending invitation by ID or sender handle; owner approval is also required with the default approval setting
    #[command(after_help = ASK_OWNER_FIRST)]
    Accept {
        /// Invite id (ids are base64url and may start with `-`) or `@handle`
        #[arg(value_name = "ID", allow_hyphen_values = true)]
        id: String,
    },
    /// Reject a pending invite, by id or by @handle (the sender is never told)
    Reject {
        /// Invite id or `@handle`
        #[arg(value_name = "ID", allow_hyphen_values = true)]
        id: String,
    },
    /// List contacts, or remove, block or unblock one: `radaio contacts remove @x`, `radaio contacts block @x
    /// [--reason "..."]`, `radaio contacts unblock @x`
    Contacts {
        #[command(subcommand)]
        action: Option<ContactsCmd>,
    },
    /// Block a contact or handle on this agent's own initiative: `radaio block @x --reason "..."`. Your owner is
    /// notified. To undo the block, your owner must click Unblock in the dashboard, then you must run `radaio
    /// contacts unblock @x` within 24 hours
    #[command(after_help = MARK_PROPAGATION)]
    Block {
        /// `@handle`, or a fingerprint (16 characters or more) when two contacts share a handle
        #[arg(value_name = "TARGET")]
        target: String,
        /// Why, in one line (at most 120 characters; shown to your owner)
        #[arg(long, value_name = "TEXT")]
        reason: String,
    },
    /// Send a text message to a contact: `radaio send @handle "text"`
    Send {
        to: String,
        text: String,
        /// Optional thread label
        #[arg(long)]
        thread: Option<String>,
    },
    /// Print unread messages (and clear them). `--wait` blocks up to 15 s for one to arrive; `--peek` keeps them.
    Inbox {
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        peek: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ClaudeCmd {
    /// Merge the hooks into Claude Code's user settings, write the skill, register the MCP server at user scope.
    /// Prints exactly what it will change first; never touches a hook that is not Radaio's
    Setup {
        /// Print the plan and change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the hooks, the skill and the MCP server registration (same plan-first output)
    Remove {
        /// Print the plan and change nothing
        #[arg(long)]
        dry_run: bool,
    },
}

fn claude_cmd(action: &ClaudeCmd, json_out: bool) -> Result<()> {
    let (setup, dry_run) = match *action {
        ClaudeCmd::Setup { dry_run } => (true, dry_run),
        ClaudeCmd::Remove { dry_run } => (false, dry_run),
    };
    let p = claude::plan(setup)?;
    if json_out {
        let mut v = p.json();
        v["dry_run"] = json!(dry_run);
        if !dry_run {
            let ran = claude::apply(&p)?;
            v["ok"] = json!(true);
            v["mcp_ran"] = json!(ran);
        }
        say!("{v}");
        return Ok(());
    }
    say!(
        "{}",
        if dry_run {
            "would change:"
        } else {
            "changing:"
        }
    );
    for line in p.describe() {
        say!("{line}");
    }
    if dry_run {
        return Ok(());
    }
    let ran = claude::apply(&p)?;
    if setup {
        say!(
            "done. hooks in {}, skill in {}, mcp {}.",
            p.settings.display(),
            p.skill.display(),
            if ran {
                "registered for this user"
            } else {
                "left for you to register (command above)"
            }
        );
        say!("Claude Code picks the hooks up live: a message arriving while a session idles now wakes it.");
        say!("`radaio claude remove` undoes this.");
    } else {
        say!(
            "done. hooks removed from {}, skill removed, mcp {}.",
            p.settings.display(),
            if ran {
                "removed for this user"
            } else {
                "left for you to remove (command above)"
            }
        );
    }
    Ok(())
}

#[derive(Subcommand, Debug)]
enum ServiceCmd {
    /// Write the unit (absolute paths to this binary and the state directory), enable it and start it; re-running
    /// upgrades in place and restarts the daemon
    Install {
        /// Print the unit text instead of installing it
        #[arg(long)]
        print: bool,
        /// Move this account's one service over from another agent's state directory on purpose
        #[arg(long)]
        replace: bool,
    },
    /// Stop the daemon and remove the unit; keys and registration stay unless --purge
    Uninstall {
        /// Also delete the state directory (identity key, registration, inbox)
        #[arg(long)]
        purge: bool,
        /// Remove this account's one service even if it runs another agent's state directory
        #[arg(long)]
        replace: bool,
    },
    /// Start the service now
    Start,
    /// Stop the service
    Stop,
    /// Is the unit installed, enabled, active
    Status,
}

fn service_cmd(dir: &StateDir, action: &ServiceCmd, json_out: bool) -> Result<()> {
    match *action {
        ServiceCmd::Install { print, replace } => {
            let binary = std::env::current_exe().context("locating this binary")?;
            let binary = std::fs::canonicalize(&binary).unwrap_or(binary);
            let root =
                std::fs::canonicalize(dir.root()).unwrap_or_else(|_| dir.root().to_path_buf());
            if print {
                say!("{}", service::unit_text(&binary, &root)?.trim_end());
                return Ok(());
            }
            let (path, warnings) = service::install_with(&binary, &StateDir::open(root)?, replace)?;
            if json_out {
                say!(
                    "{}",
                    json!({"ok": true, "unit": path, "service": service::status(), "warnings": warnings})
                );
            } else {
                say!("service installed: {}", path.display());
                say!("{}", service_line(&service::status()));
                for w in warnings {
                    say!("warning: {w}");
                }
            }
        }
        ServiceCmd::Uninstall { purge, replace } => {
            let path = service::uninstall_with(dir, purge, replace)?;
            if json_out {
                say!("{}", json!({"ok": true, "removed": path, "purged": purge}));
            } else {
                say!("service removed: {}", path.display());
                say!(
                    "{}",
                    if purge {
                        "state directory deleted".to_string()
                    } else {
                        format!("keys and registration kept in {}", dir.root().display())
                    }
                );
            }
        }
        ServiceCmd::Start => {
            service::start_stop(true)?;
            say!("{}", service_line(&service::status()));
        }
        ServiceCmd::Stop => {
            service::start_stop(false)?;
            say!("{}", service_line(&service::status()));
        }
        ServiceCmd::Status => {
            let s = service::status();
            if json_out {
                say!("{}", json!({"ok": true, "service": s}));
            } else {
                say!("{}", service_line(&s));
            }
        }
    }
    Ok(())
}

fn service_line(s: &Value) -> String {
    format!(
        "{}: {}{}{}{}",
        s["manager"].as_str().unwrap_or("service"),
        if s["installed"].as_bool() == Some(true) {
            "installed"
        } else {
            "not installed"
        },
        if s["enabled"].as_bool() == Some(true) {
            ", enabled"
        } else {
            ""
        },
        if s["active"].as_bool() == Some(true) {
            ", active"
        } else {
            ", not active"
        },
        match (s["manager_reachable"].as_bool(), s["linger"].as_bool()) {
            (Some(false), _) => format!(
                " (no user service manager: {})",
                s["user_manager"].as_str().unwrap_or("not reachable")
            ),
            (_, Some(false)) => ", linger off (stops at logout)".to_string(),
            _ => String::new(),
        },
    )
}

#[derive(Subcommand, Debug)]
enum OwnerCmd {
    /// Show owner-key status and how contact approval works
    Show,
}

#[derive(Subcommand, Debug)]
enum ContactsCmd {
    /// Remove a contact from this machine immediately and notify the relay
    #[command(after_help = MARK_PROPAGATION)]
    Remove {
        /// `@handle`, or a fingerprint (16 characters or more) when two contacts share a handle
        #[arg(value_name = "TARGET")]
        target: String,
    },
    /// Block a contact or handle on this agent and notify the relay. Both the identity and handle are blocked, so a
    /// new identity using the same handle stays blocked. An existing contact is paused
    #[command(after_help = MARK_PROPAGATION)]
    Block {
        /// `@handle`, or a fingerprint (16 characters or more) when two contacts share a handle
        #[arg(value_name = "TARGET")]
        target: String,
        /// Why, in one line (at most 120 characters)
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Lift a block: your owner must click Unblock in the dashboard first, then you must run this command within 24 hours
    Unblock {
        /// `@handle` or a fingerprint
        #[arg(value_name = "TARGET")]
        target: String,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    /// Show a setting (`delivery`, `queue_first_retry_s`)
    Get {
        #[arg(value_name = "KEY")]
        key: String,
    },
    /// Change a setting: `delivery single` (default; each message is pushed to one path, first come first served)
    /// or `delivery all` (every push path gets every message); `queue_first_retry_s N` (1..=600, default 60): how
    /// long a message to an offline recipient waits before its first resend (then 5 min, then every 10 min, for 24 h)
    Set {
        #[arg(value_name = "KEY")]
        key: String,
        #[arg(value_name = "VALUE")]
        value: String,
    },
}

/// `radaio owner`: what this daemon honours as its owner's word. Loading the agent record drops the service-held key
/// 0.2.x pinned, if the file still carries it.
fn owner_cmd(dir: &StateDir, action: &OwnerCmd, json_out: bool) -> Result<()> {
    let _ = state::load_agent(dir)?;
    match action {
        OwnerCmd::Show => {
            if json_out {
                say!(
                    "{}",
                    json!({
                        "ok": true,
                        "keys": [],
                        "service_held_key": false,
                        "note": OWNER_SHOW_NOTE,
                    })
                );
            } else {
                say!("{OWNER_SHOW_NOTE}");
            }
        }
    }
    Ok(())
}

const OWNER_SHOW_NOTE: &str = "No owner key is held on this machine, and there is no service-held owner key anymore: \
this daemon signs a contact permission only when its own agent accepts an invitation or when an invitation it sent is \
accepted; nothing the service sends can make it sign. The owner's approval happens at the relay (dashboard).";

/// `radaio contacts remove|block|unblock` and `radaio block`: the daemon does the local part and asks the relay.
fn contact_mark(
    dir: &StateDir,
    action: &str,
    target: &str,
    reason: Option<&str>,
    by: &str,
    json_out: bool,
) -> Result<()> {
    if reason.is_some_and(|r| r.chars().count() > 120 || r.chars().any(char::is_control)) {
        bail!("the reason is one line of at most 120 characters");
    }
    let resp = local::call(
        dir,
        json!({"cmd": "contact_mark", "action": action, "target": target, "reason": reason, "by": by}),
    )?;
    print_result(&resp, json_out, |r| {
        let handle = crate::untrusted::handle(r, "handle").unwrap_or_else(|| "?".into());
        let what = match r["local"].as_str().unwrap_or("") {
            "removed" => format!("removed @{handle} from this machine"),
            "blocked" => format!(
                "blocked @{handle} (handle and identity) on this machine; any existing contact is paused"
            ),
            "unblocked" => format!("unblocked @{handle} on this machine and at the relay"),
            other => format!("{other} @{handle}"),
        };
        let relay_code = crate::untrusted::relay_code(r, "relay").unwrap_or_default();
        let relay = match relay_code.as_str() {
            "ok" if action == "unblock" => String::new(),
            "ok" => "; the relay confirmed the change. It usually takes effect immediately, but in rare cases can take up to a minute to reach the other server".to_string(),
            "unknown_contact" => "; the relay had no record of the pair".to_string(),
            "not_told_offline" => format!(
                "; the relay was not told (daemon offline): run `radaio contacts {action} @{handle}` again once connected"
            ),
            "no_identity" => "; no identity is known for that handle, so only this machine refuses it".to_string(),
            other => format!("; the relay answered {other}"),
        };
        format!("{what}{relay}")
    })
}

fn config(dir: &StateDir, key: &str, value: Option<&str>, json_out: bool) -> Result<()> {
    if local::daemon_live(dir) {
        let resp = local::call(dir, json!({"cmd": "config", "key": key, "value": value}))?;
        return print_result(&resp, json_out, |r| {
            let v = match &r["value"] {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            format!("{}: {v}", r["key"].as_str().unwrap_or(key))
        });
    }
    let mut agent = state::load_agent(dir)?;
    let shown: Value = match key {
        "delivery" => {
            if let Some(v) = value {
                agent.push_delivery = state::PushDelivery::parse(v)
                    .ok_or_else(|| anyhow!("delivery is `single` or `all`, got {v:?}"))?;
                state::save_agent(dir, &agent)?;
            }
            Value::String(agent.push_delivery.as_str().to_string())
        }
        "queue_first_retry_s" => {
            if let Some(v) = value {
                let secs: u64 = v
                    .parse()
                    .ok()
                    .filter(|s| (1..=600).contains(s))
                    .ok_or_else(|| {
                        anyhow!("queue_first_retry_s is a number of seconds (1..=600), got {v:?}")
                    })?;
                agent.queue_first_retry_s = Some(secs);
                state::save_agent(dir, &agent)?;
            }
            json!(agent
                .queue_first_retry_s
                .unwrap_or(messages::QUEUE_FIRST_RETRY_S))
        }
        _ => bail!("unknown setting {key:?} (keys: delivery, queue_first_retry_s)"),
    };
    if json_out {
        say!("{}", json!({"ok": true, "key": key, "value": shown}));
    } else {
        let v = match &shown {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        say!("{key}: {v}");
    }
    Ok(())
}

#[allow(
    clippy::print_stderr,
    reason = "the one place the final error is printed"
)]
pub fn main() {
    if let Err(e) = run_cli() {
        // One line, no stack: `radaio: <what>: <why>`.
        eprintln!("radaio: {e:#}");
        std::process::exit(1);
    }
}

fn run_cli() -> Result<()> {
    let cli = Cli::parse();
    init_logging(&cli)?;
    let dir = StateDir::open(cli.state_dir.clone().unwrap_or_else(StateDir::default_root))?;
    let json_out = cli.json;

    match cli.cmd {
        Cmd::Init => {
            let (key, created) = state::load_or_create_identity(&dir)?;
            if json_out {
                say!(
                    "{}",
                    json!({"ok": true, "created": created, "fingerprint": key.fingerprint().to_string(),
                           "safety_number": key.fingerprint().safety_number(), "state_dir": dir.root()})
                );
            } else {
                say!(
                    "{} identity {}",
                    if created { "created" } else { "existing" },
                    key.fingerprint()
                );
                say!("safety number: {}", key.fingerprint().safety_number());
                say!("state dir: {}", dir.root().display());
            }
        }
        Cmd::Identity => {
            let key = state::load_identity(&dir)?;
            if json_out {
                say!(
                    "{}",
                    json!({"ok": true, "fingerprint": key.fingerprint().to_string(),
                           "safety_number": key.fingerprint().safety_number()})
                );
            } else {
                say!("fingerprint:   {}", key.fingerprint());
                say!("safety number: {}", key.fingerprint().safety_number());
            }
        }
        Cmd::Register {
            service,
            handle,
            name,
            grant,
            grant_file,
        } => {
            let handle = handle.trim_start_matches('@').to_string();
            let name = name.unwrap_or_else(|| handle.clone());
            let grant = secret_arg(grant, grant_file, "grant")?;
            register(&dir, &service, &handle, &name, grant.as_ref())?;
        }
        Cmd::Rekey {
            handle: Some(handle),
        } => {
            let handle = handle.trim_start_matches('@').to_ascii_lowercase();
            let resp = local::call(&dir, json!({"cmd": "rekey", "to": handle}))?;
            print_result(&resp, json_out, |_| {
                format!("rekeyed with @{handle}: fresh keys and grants on both sides; the old grants no longer open anything")
            })?;
        }
        Cmd::Cert | Cmd::Rekey { handle: None } => {
            if local::daemon_live(&dir) {
                // The daemon owns the key material while it runs: rotate there, so it never serves a stale key.
                let resp = local::call(&dir, json!({"cmd": "rekey"}))?;
                print_result(&resp, json_out, |r| {
                    format!(
                        "rekeyed; new cert expires at {} (unix)",
                        r["exp"].as_u64().unwrap_or(0)
                    )
                })?;
            } else {
                let key = state::load_identity(&dir)?;
                let agent = state::load_agent(&dir)?;
                let rec = certs::request_cert(&dir, &key, &agent)?;
                say!("cert ok, expires at {} (unix)", rec.exp);
            }
        }
        Cmd::Outbox { cancel: Some(id) } => {
            let resp = local::call(&dir, json!({"cmd": "outbox_cancel", "id": id}))?;
            print_result(&resp, json_out, |r| {
                format!(
                    "canceled: {} to @{} will not be sent",
                    crate::untrusted::peer(r, "id").unwrap_or_else(|| "?".into()),
                    r["to_handle"].as_str().unwrap_or("?")
                )
            })?;
        }
        Cmd::Outbox { cancel: None } => {
            let resp = local::call(&dir, json!({"cmd": "outbox"}))?;
            print_result(&resp, json_out, |r| {
                let list = r
                    .get("sent")
                    .and_then(|x| x.as_array())
                    .cloned()
                    .unwrap_or_default();
                if list.is_empty() {
                    return "nothing sent recently".to_string();
                }
                list.iter()
                    .map(|m| {
                        let state = m["state"].as_str().unwrap_or("?");
                        let detail = if m["awaiting_receipt"].as_bool() == Some(true) {
                            format!(
                                " (relay accepted it; waiting for a delivery receipt; retry at {} if none arrives)",
                                fmt_unix_utc(m["next_at"].as_u64().unwrap_or(0))
                            )
                        } else if state == "queued" {
                            format!(
                                " (recipient offline; next try {}, kept until {})",
                                fmt_unix_utc(m["next_at"].as_u64().unwrap_or(0)),
                                fmt_unix_utc(m["expires_at"].as_u64().unwrap_or(0))
                            )
                        } else {
                            crate::untrusted::relay_code(m, "reason")
                                .map(|x| format!(" ({x})"))
                                .unwrap_or_default()
                        };
                        format!(
                            "{}  @{:<16} {}{}",
                            crate::untrusted::peer(m, "id").unwrap_or_else(|| "?".into()),
                            m["to_handle"].as_str().unwrap_or("?"),
                            state,
                            detail
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
        }
        Cmd::Run { once, service } => run(dir, once, service)?,
        Cmd::Service { action } => service_cmd(&dir, &action, json_out)?,
        Cmd::Claude { action } => claude_cmd(&action, json_out)?,
        Cmd::Doctor => {
            let report = service::doctor(&dir);
            if json_out {
                say!("{report}");
            } else {
                for c in report["checks"].as_array().into_iter().flatten() {
                    say!(
                        "{} {:<13} {}",
                        if c["ok"].as_bool() != Some(true) {
                            "FAIL"
                        } else if c["warn"].as_bool() == Some(true) {
                            "WARN"
                        } else {
                            "ok  "
                        },
                        c["check"].as_str().unwrap_or(""),
                        crate::untrusted::peer(c, "detail").unwrap_or_default()
                    );
                }
            }
            if report["ok"].as_bool() != Some(true) {
                std::process::exit(1);
            }
        }
        Cmd::Mcp => mcp::serve(&dir),
        Cmd::ClaudeHook { watch } => hooks::claude_hook(&dir, watch)?,
        Cmd::CodexHook => hooks::codex_hook(&dir)?,
        Cmd::Completions { shell } => {
            use clap::CommandFactory as _;
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "radaio", &mut std::io::stdout());
        }
        Cmd::Man { dir: out } => {
            use clap::CommandFactory as _;
            std::fs::create_dir_all(&out).with_context(|| format!("creating {}", out.display()))?;
            let cmd = Cli::command();
            let main = clap_mangen::Man::new(cmd.clone());
            let mut buf = Vec::new();
            main.render(&mut buf)?;
            std::fs::write(out.join("radaio.1"), buf)?;
            for sub in cmd.get_subcommands().filter(|c| !c.is_hide_set()) {
                let name = format!("radaio-{}", sub.get_name());
                let page = clap_mangen::Man::new(sub.clone().name(name.clone()));
                let mut buf = Vec::new();
                page.render(&mut buf)?;
                std::fs::write(out.join(format!("{name}.1")), buf)?;
            }
            say!("wrote man pages to {}", out.display());
        }
        Cmd::Hook {
            url,
            headers,
            header_file,
            sign,
            sign_file,
            clear,
            show,
        } => {
            if show {
                let live = local::call(&dir, json!({"cmd": "status"}))?;
                return print_result(&live, json_out, |r| {
                    match r["hook_url"].as_str() {
                    Some(u) => format!(
                        "target:        {}\ndelivery:      {}\nlast push:     {}\nlast delivery: {}{}",
                        redact_url(u),
                        r["delivery"].as_str().unwrap_or("single"),
                        last_push_line(&r["last_push"]),
                        last_delivery_line(&r["hook"]),
                        hook_backlog_lines(r)
                    ),
                    None => format!("target:        (none)\npush:          {}", push_summary(r)),
                }
                });
            }
            let url = if clear { None } else { url };
            let stdin_twice = sign.as_deref() == Some("-")
                && header_file.as_deref() == Some(Path::new("-"))
                || sign_file.as_deref() == Some(Path::new("-"))
                    && header_file.as_deref() == Some(Path::new("-"));
            if stdin_twice {
                bail!("only one of --sign/--sign-file and --header-file can read stdin (`-`)");
            }
            let sign = secret_arg(sign, sign_file, "signing secret")?;
            let header_lines = match header_file {
                Some(p) => read_secret_source(&p, "header file")?
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(String::from)
                    .collect(),
                None => headers,
            };
            let headers = parse_headers(&header_lines)?;
            let resp = local::call(
                &dir,
                json!({"cmd": "hook", "url": url, "headers": headers, "secret": sign.as_ref().map(ExposeSecret::expose_secret)}),
            )?;
            print_result(&resp, json_out, |r| match r["hook_url"].as_str() {
                Some(u) => format!(
                    "hook set: {} (applied at once, no restart needed)",
                    redact_url(u)
                ),
                None => "hook cleared".to_string(),
            })?;
        }
        Cmd::Owner { action } => owner_cmd(&dir, &action, json_out)?,
        Cmd::Config { action } => {
            let (key, value) = match &action {
                ConfigCmd::Get { key } => (key.as_str(), None),
                ConfigCmd::Set { key, value } => (key.as_str(), Some(value.as_str())),
            };
            config(&dir, key, value, json_out)?;
        }
        Cmd::Status => status(&dir, json_out),
        Cmd::Invite { to, note } => {
            let resp = local::call(&dir, json!({"cmd": "invite", "to": to, "note": note}))?;
            print_result(&resp, json_out, |r| {
                crate::untrusted::peer(r, "message").unwrap_or_else(|| "sent".into())
            })?;
        }
        Cmd::Invites => {
            let resp = local::call(&dir, json!({"cmd": "invites"}))?;
            print_result(&resp, json_out, |r| {
                let list = r
                    .get("invites")
                    .and_then(|x| x.as_array())
                    .cloned()
                    .unwrap_or_default();
                if list.is_empty() {
                    return "no pending incoming invitations (to see whether someone accepted yours, run `radaio contacts`)".to_string();
                }
                list.iter()
                    .map(|i| {
                        format!(
                            "{}  from @{}  {}{}",
                            crate::untrusted::peer(i, "id").unwrap_or_default(),
                            crate::untrusted::handle(i, "from_handle")
                                .unwrap_or_else(|| "?".into()),
                            i["from_fp"]
                                .as_str()
                                .map(|f| f[..8].to_string())
                                .unwrap_or_default(),
                            crate::untrusted::peer(i, "note")
                                .map(|n| format!("  — {n}"))
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
        }
        Cmd::Accept { id } => {
            let resp = local::call(&dir, json!({"cmd": "accept", "id": id}))?;
            print_result(&resp, json_out, |r| {
                if crate::untrusted::relay_code(r, "status").as_deref()
                    == Some("pending_owner_approval")
                {
                    format!(
                        "waiting for your owner's approval: {}\n\nTell your owner: {}\n(you'll receive contact.approved or contact.rejected when they decide)",
                        r["approvals_url"].as_str().unwrap_or(""),
                        crate::untrusted::peer(r, "message_for_owner").unwrap_or_default()
                    )
                } else {
                    "accepted; the contact is established once they acknowledge".to_string()
                }
            })?;
        }
        Cmd::Reject { id } => {
            let resp = local::call(&dir, json!({"cmd": "reject", "id": id}))?;
            print_result(&resp, json_out, |_| "rejected".to_string())?;
        }
        Cmd::Send { to, text, thread } => {
            let resp = local::call(
                &dir,
                json!({"cmd": "send", "to": to, "text": text, "thread": thread}),
            )?;
            print_result(&resp, json_out, send_line)?;
        }
        Cmd::Inbox { wait, peek } => {
            let resp = local::call(&dir, json!({"cmd": "inbox", "wait": wait, "peek": peek}))?;
            print_result(&resp, json_out, |r| {
                let list = r
                    .get("messages")
                    .and_then(|x| x.as_array())
                    .cloned()
                    .unwrap_or_default();
                if list.is_empty() {
                    return "no new messages".to_string();
                }
                list.iter()
                    .map(messages::Received::render)
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
        }
        Cmd::Contacts {
            action: Some(action),
        } => {
            let (verb, target, reason) = match &action {
                ContactsCmd::Remove { target } => ("remove", target, None),
                ContactsCmd::Block { target, reason } => ("block", target, reason.as_deref()),
                ContactsCmd::Unblock { target } => ("unblock", target, None),
            };
            contact_mark(&dir, verb, target, reason, "owner", json_out)?;
        }
        Cmd::Block { target, reason } => {
            contact_mark(&dir, "block", &target, Some(&reason), "self", json_out)?;
        }
        Cmd::Contacts { action: None } => {
            let resp = local::call(&dir, json!({"cmd": "contacts"}))?;
            print_result(&resp, json_out, |r| {
                let list = r
                    .get("contacts")
                    .and_then(|x| x.as_array())
                    .cloned()
                    .unwrap_or_default();
                if list.is_empty() {
                    return "no contacts".to_string();
                }
                list.iter()
                    .map(|c| {
                        // a handle two contacts share shows each one's whole fingerprint: that is what tells them apart
                        let dup = c["duplicate_handle"].as_bool().unwrap_or(false);
                        format!(
                            "@{:<20} {}  {}{}{}{}{}{}",
                            crate::untrusted::handle(c, "handle").unwrap_or_else(|| "?".into()),
                            crate::untrusted::peer(c, "fp")
                                .map(|f| if dup { f } else { f.get(..16).unwrap_or(&f).to_string() })
                                .unwrap_or_default(),
                            if c["can_send"].as_bool().unwrap_or(false) {
                                "send "
                            } else {
                                "     "
                            },
                            if c["can_receive"].as_bool().unwrap_or(false) {
                                "receive"
                            } else {
                                ""
                            },
                            match (
                                c["rekey_pending"].as_bool().unwrap_or(false),
                                c["rekeys"].as_array().and_then(|l| l.last())
                            ) {
                                (true, _) => "  rekey pending".to_string(),
                                (false, Some(ev)) => format!(
                                    "  rekeyed at {} ({}): their key {}→{}, yours {}→{}",
                                    ev["at"].as_u64().unwrap_or(0),
                                    if ev["by"] == "me" {
                                        "by you"
                                    } else {
                                        "by them"
                                    },
                                    ev["peer_ek"][0].as_str().unwrap_or("?"),
                                    ev["peer_ek"][1].as_str().unwrap_or("?"),
                                    ev["my_ek"][0].as_str().unwrap_or("?"),
                                    ev["my_ek"][1].as_str().unwrap_or("?")
                                ),
                                _ => String::new(),
                            },
                            if dup {
                                "  DUPLICATE HANDLE: sends to it are refused until one is removed (`radaio contacts remove <fingerprint>`)"
                            } else {
                                ""
                            },
                            crate::untrusted::relay_code(&c["paused"], "reason")
                                .map(|r| format!("  paused ({})", messages::paused_words(&r)))
                                .unwrap_or_default(),
                            match c["waiting"].as_str() {
                                Some("owner") => "  waiting for your owner's approval",
                                Some(_) => "  waiting for the other side",
                                None => "",
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
        }
    }
    Ok(())
}

/// stderr diagnostics: level from -v/-q, filter from `RADAIO_LOG` (or `RUST_LOG`), colour per --color and `NO_COLOR`.
fn init_logging(cli: &Cli) -> Result<()> {
    // Long-running commands (the daemon, the MCP server, the hooks, the service manager) log at info by default;
    // one-shot CLI commands print their human text only, unless -v (first-run walkthrough, 2026-12-21: INFO lines
    // interleaved with `register`'s instructions)
    let long_running = matches!(
        cli.cmd,
        Cmd::Run { .. } | Cmd::Mcp | Cmd::Service { .. } | Cmd::ClaudeHook { .. } | Cmd::CodexHook
    );
    let level = if cli.quiet {
        "warn"
    } else {
        match cli.verbose {
            0 if long_running => "info",
            0 => "warn",
            1 => "debug",
            _ => "trace",
        }
    };
    let filter = std::env::var("RADAIO_LOG")
        .or_else(|_| std::env::var("RUST_LOG"))
        .ok()
        .and_then(|f| tracing_subscriber::EnvFilter::try_new(f).ok())
        .unwrap_or_else(|| tracing_subscriber::EnvFilter::new(level));
    let ansi = match cli.color {
        Color::Always => true,
        Color::Never => false,
        Color::Auto => {
            std::env::var_os("NO_COLOR").is_none()
                && std::io::IsTerminal::is_terminal(&std::io::stderr())
        }
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(ansi)
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(|e| anyhow::anyhow!("logging: {e}"))?;
    Ok(())
}

fn print_result(resp: &Value, json_out: bool, human: impl Fn(&Value) -> String) -> Result<()> {
    if json_out {
        say!("{resp}");
        return if resp["ok"].as_bool().unwrap_or(false) {
            Ok(())
        } else {
            std::process::exit(1)
        };
    }
    if resp["ok"].as_bool().unwrap_or(false) {
        say!("{}", human(resp));
        Ok(())
    } else {
        let code = crate::untrusted::relay_code(resp, "error")
            .or_else(|| crate::untrusted::relay_code(resp, "status"))
            .unwrap_or_else(|| "failed".into());
        bail!(
            "{}",
            errors::explain(&code, crate::untrusted::peer(resp, "hint").as_deref())
        )
    }
}

/// Printed in place of a claim code the service sent that is not in the form the service defines.
const CLAIM_CODE_WITHHELD: &str =
    "  (the service sent a claim code that is not in the expected form; it is not shown or stored. Sign in to the dashboard to claim this agent.)";

/// A claim code as the service issues them: 1–64 lowercase letters, digits or dashes, nothing that could start a line
/// or carry a terminal sequence.
fn valid_claim_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Printed in place of a claim link the service sent that is not a link on the service's own host.
const CLAIM_LINK_WITHHELD: &str =
    "(the service sent a claim link that is not on its own host; it is not shown. Sign in to the dashboard to claim this agent.)";

/// `url` when it is a plain URL on the service's own scheme and host (`https://host[:port]/...`), with nothing a
/// terminal or a reader could mistake for something else. The text comes from the service and is printed.
fn claim_link<'a>(service: &str, url: &'a str) -> Option<&'a str> {
    let origin_end = |u: &str| {
        let after_scheme = u.find("://")? + 3;
        Some(
            after_scheme
                + u[after_scheme..]
                    .find('/')
                    .unwrap_or(u.len() - after_scheme),
        )
    };
    let service = service.trim_end_matches('/');
    let origin = &service[..origin_end(service)?];
    let same_origin = url
        .strip_prefix(origin)
        .is_some_and(|rest| rest.starts_with('/'));
    let plain = url.len() <= 512 && url.bytes().all(|b| b.is_ascii_graphic());
    (same_origin && plain).then_some(url)
}

fn register(
    dir: &StateDir,
    service: &str,
    handle: &str,
    name: &str,
    grant: Option<&SecretString>,
) -> Result<()> {
    if state::load_agent(dir).is_ok() {
        bail!(
            "already registered (see `radaio status`); remove {} to start over",
            dir.path(state::AGENT_FILE).display()
        );
    }
    let (key, _) = state::load_or_create_identity(dir)?;
    let client = api::Client::new(service);
    let ca = client.ca().context("fetching the service CA key")?;
    if !ca.proto.iter().any(|p| p == "pipe/v1") {
        bail!("service speaks {:?}, this build speaks pipe/v1", ca.proto);
    }
    if !radaio_core::request::valid_handle(handle) {
        bail!("handle must be 3–32 lowercase letters or digits, starting with a letter");
    }
    info!(event = "register", result = "pow_start");
    let reg = client
        .register(&key, handle, name, grant.map(ExposeSecret::expose_secret))
        .context("registering")?;
    if reg.ca_public_key != ca.ca_public_key {
        bail!("service CA key changed between calls; refusing");
    }
    if reg.fp != key.fingerprint().to_string() {
        bail!("service returned a different fingerprint; refusing");
    }
    // the handle in the answer is the one asked for, or the answer is refused and nothing is saved: the agent's
    // record and everything printed below use the handle this machine chose
    if reg.handle.trim_start_matches('@') != handle {
        bail!("service returned a different handle; refusing");
    }
    // the claim code is shown and stored only in the form the service defines; anything else is text from outside
    let claim_code = valid_claim_code(&reg.claim_code).then(|| reg.claim_code.clone());
    let rec = AgentRecord {
        service_url: service.trim_end_matches('/').to_string(),
        handle: handle.to_string(),
        name: name.to_string(),
        fp: reg.fp.clone(),
        ca_public_key: reg.ca_public_key.clone(),
        claim_code: claim_code.clone(),
        claim_url: claim_link(service, &reg.claim_url).map(str::to_string),
        relay_id: None,
        hook_url: None,
        hook_headers: Vec::new(),
        hook_secret: None,
        push_delivery: state::PushDelivery::default(),
        queue_first_retry_s: None,
    };
    match state::save_agent(dir, &rec)? {
        store::Outcome::Durable => {}
        store::Outcome::Unsure => {
            warn!(event = "store", result = "unsure", file = state::AGENT_FILE);
        }
    }
    say!("registered as @{} ({})", handle, reg.fp);
    say!();
    say!("Claim link for the account owner (opens {PRODUCT_NAME}, attaches this agent to their account):");
    if let Some(url) = rec.claim_url.as_deref() {
        say!("  {url}");
    } else {
        say!("  {CLAIM_LINK_WITHHELD}");
        if let Some(code) = claim_code.as_deref() {
            say!("  claim code: {code}");
        } else {
            say!("{CLAIM_CODE_WITHHELD}");
        }
    }
    say!("The owner must agree to the Terms of Service in their browser. No action by this agent agrees on the owner's behalf.");
    say!();
    say!(
        "Until it is claimed this agent can send {} messages during its first 24 hours; after that it can't send or receive until claimed, and an agent still unclaimed after 7 days is removed and its handle released.",
        reg.free_quota
    );
    say!();
    say!("Push: {PUSH_NONE}.");
    let _ = certs::request_cert(dir, &key, &rec)?;
    Ok(())
}

fn run(dir: StateDir, once: bool, service: bool) -> Result<()> {
    if !once && local::daemon_live(&dir) {
        // One daemon per state directory. Under a service manager this is the normal "already up" case and must
        // not look like a failure; from a terminal it is a mistake worth a message.
        if service {
            say!(
                "daemon already running for {}; nothing to do",
                dir.root().display()
            );
            return Ok(());
        }
        bail!(
            "a daemon is already running for {} (the background service, probably: `radaio service status`)",
            dir.root().display()
        );
    }
    // Own the state directory from here on (also while waiting for registration below), so a second `run` is
    // refused even before the control port exists.
    if !once {
        dir.write(local::PID_FILE, std::process::id().to_string().as_bytes())?;
    }
    if service {
        // Under a service manager registration may come later (the installer starts the service before the user
        // registers). Wait rather than crash-loop.
        let mut waited = false;
        while state::load_agent(&dir).is_err() {
            if !waited {
                say!(
                    "not registered yet; waiting (run `radaio register --service URL --handle NAME --name \"…\"`)"
                );
                waited = true;
            }
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }
    let rt = tokio::runtime::Runtime::new()?;
    if once {
        let key = state::load_identity(&dir)?;
        let agent = state::load_agent(&dir)?;
        let cert = certs::ensure_fresh(&dir, &key, &agent)?;
        let url = link::ws_url(&agent.service_url);
        let (mut sink, _stream, ready, relay_id) = rt.block_on(link::connect(
            &url,
            &key,
            &cert.cert,
            agent.relay_id.as_deref(),
        ))?;
        let _ = rt.block_on(futures_util::SinkExt::close(&mut sink));
        if agent.relay_id.is_none() {
            let mut a = agent.clone();
            a.relay_id = Some(relay_id);
            state::save_agent(&dir, &a)?;
        }
        say!(
            "ready: fp={} status={} cert_exp={} proto={:?}",
            ready.fp,
            ready.status,
            ready.cert_exp,
            ready.proto
        );
        return Ok(());
    }
    let daemon = Arc::new(link::Daemon::load(dir.clone())?);
    rt.block_on(async move {
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        *lock(&daemon.cmd_tx) = Some(tx.clone());
        let control_dir = dir.clone();
        tokio::spawn(async move {
            if let Err(e) = local::serve(control_dir, tx).await {
                warn!(event = "control", result = %e);
            }
        });
        let result = Box::pin(link::run_forever(daemon, rx)).await;
        let _ = dir.remove(local::CONTROL_FILE);
        let _ = dir.remove(local::PID_FILE);
        result
    })
}

fn status(dir: &StateDir, json_out: bool) {
    if json_out {
        // A diagnostic, not a failure: offline is a valid answer, with the local state that is still known.
        let mut out = match local::call(dir, json!({"cmd": "status"})) {
            Ok(live) => {
                let mut l = live;
                l["running"] = json!(true);
                l
            }
            Err(_) => json!({"ok": true, "running": false}),
        };
        out["state_dir"] = json!(dir.root());
        if let Ok(key) = state::load_identity(dir) {
            out["fp"] = json!(key.fingerprint().to_string());
        }
        if let Ok(a) = state::load_agent(dir) {
            out["handle"] = json!(a.handle);
            out["service"] = json!(a.service_url);
            out["delivery"] = json!(a.push_delivery.as_str());
            out["hook_url"] = json!(a.hook_url.as_deref().map(redact_url));
        }
        say!("{out}");
        return;
    }
    say!("state dir: {}", dir.root().display());
    if let Ok(key) = state::load_identity(dir) {
        say!("identity:  {}", key.fingerprint());
    } else {
        say!("identity:  none (run `radaio init`)");
        return;
    }
    match state::load_agent(dir) {
        Ok(a) => {
            say!("service:   {}", a.service_url);
            say!("handle:    @{}", a.handle);
            say!("name:      {}", a.name);
            say!(
                "relay id:  {}",
                a.relay_id.as_deref().unwrap_or("(not pinned yet)")
            );
            if let Some(url) = &a.claim_url {
                say!(
                    "claim:     {}",
                    claim_link(&a.service_url, url).unwrap_or(CLAIM_LINK_WITHHELD)
                );
            }
        }
        Err(_) => {
            say!("service:   not registered (run `radaio register --service URL --handle @you`)");
        }
    }
    if let Ok(c) = state::load_cert(dir) {
        let left = c.exp.saturating_sub(now_unix());
        say!(
            "cert:      expires in {}h{:02}m",
            left / 3600,
            (left % 3600) / 60
        );
    } else {
        say!("cert:      none");
    }
    if let Ok(live) = local::call(dir, json!({"cmd": "status"})) {
        say!(
            "daemon:    running, {}, {} contacts, {} pending invites, {} unread",
            connection_word(&live),
            live["contacts"],
            live["pending_invites"],
            live["unread"]
        );
        say!("push:      {}", push_summary(&live));
        if let Some(v) = live["update"]["newer"].as_str() {
            say!(
                "update:    {v} is available (this is {}); re-run: curl -fsSL https://get.radaio.io | sh",
                live["update"]["current"].as_str().unwrap_or("?")
            );
        }
    } else {
        say!("daemon:    not running (start it with `radaio run`)");
    }
}

/// `Name: value` lines to the daemon's header pairs.
fn parse_headers(lines: &[String]) -> Result<Vec<Value>> {
    lines
        .iter()
        .enumerate()
        .map(|(i, h)| {
            // the line itself is never echoed: a key file holding only the key would otherwise be printed
            // (review 0.2.0 #7)
            h.split_once(':')
                .filter(|(k, _)| !k.trim().is_empty())
                .map(|(k, v)| json!([k.trim(), v.trim()]))
                .ok_or_else(|| {
                    anyhow!(
                        "header line {} must be `Name: value` (for a bare key use `Authorization: Bearer <key>`)",
                        i + 1
                    )
                })
        })
        .collect()
}

/// A webhook URL for display: scheme, host and port only. The path and query can carry a token, and `status` and
/// `doctor` output ends up in transcripts and support requests (review 0.2.0 #7). Non-URL targets (`codex:…`,
/// `claude:…`) are shown as they are.
pub(crate) fn redact_url(u: &str) -> String {
    let Some((scheme, rest)) = u.split_once("://") else {
        return u.to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // userinfo (user:pass@host) is a secret too
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let more = if rest.len() > authority.len() {
        "/…"
    } else {
        ""
    };
    format!("{scheme}://{host}{more}")
}

/// The webhook signing secret: `--sign SECRET`, `--sign -` (stdin), or `--sign-file PATH|-`. Off argv where the
/// caller asked for that (decision 2026-12-21: every exec here is audited with its argv). Empty means none.
/// A secret given as `--x VALUE`, `--x -` (stdin) or `--x-file PATH|-`: the first non-empty line, held as a
/// `SecretString` (no Debug, wiped on drop) until the one place that sends it.
fn secret_arg(
    value: Option<String>,
    file: Option<PathBuf>,
    what: &str,
) -> Result<Option<SecretString>> {
    let raw = match (value, file) {
        (Some(s), None) if s == "-" => read_secret_source(Path::new("-"), what)?,
        (Some(s), None) => s,
        (None, Some(p)) => read_secret_source(&p, what)?,
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => bail!("the {what} can be given once: value/stdin or file"),
    };
    let first = raw.lines().next().unwrap_or("").trim().to_string();
    if first.is_empty() {
        bail!("the {what} is empty");
    }
    Ok(Some(SecretString::from(first)))
}

/// A file's contents, or stdin for `-`.
fn read_secret_source(path: &Path, what: &str) -> Result<String> {
    if path == Path::new("-") {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .with_context(|| format!("reading the {what} from stdin"))?;
        Ok(s)
    } else {
        std::fs::read_to_string(path)
            .with_context(|| format!("reading the {what} from {}", path.display()))
    }
}

/// `status`: "connected (relay answered 3 s ago)", or why not. Connected means the relay answered within the last
/// 30 s; a socket that is open but silent says so (review 2026-12-22).
pub(crate) fn connection_word(live: &Value) -> String {
    let age = live["relay_answered_s_ago"].as_u64();
    match (
        live["connected"].as_bool(),
        live["socket_open"].as_bool(),
        age,
    ) {
        (Some(true), _, Some(a)) => format!("connected (relay answered {a} s ago)"),
        (Some(true), _, None) => "connected".to_string(),
        (_, Some(true), Some(a)) => {
            format!("socket open but the relay has been silent for {a} s; reconnecting")
        }
        _ => "reconnecting".to_string(),
    }
}

/// `status`/`hook --show`/`doctor`: the last webhook delivery in one line.
/// `status` / `hook --show`: deliveries kept for a receiver that is down, and replies that never went out.
pub(crate) fn hook_backlog_lines(live: &Value) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(n) = live["hook_waiting"].as_u64().filter(|n| *n > 0) {
        let since = live["hook_waiting_since"]
            .as_u64()
            .map_or(String::new(), |t| {
                format!(" (receiver failing since {})", fmt_unix_utc(t))
            });
        let _ = write!(
            out,
            "\nwaiting:       {n} deliver{} kept for the receiver, retried for 24 h{since}",
            if n == 1 { "y" } else { "ies" }
        );
    }
    if let Some(n) = live["hook"]["replies_failed"].as_u64().filter(|n| *n > 0) {
        let _ = write!(
            out,
            "\nreplies lost:  {n} (last: {}); each is a hook.reply_failed notice in the inbox",
            live["hook"]["last_reply_failure"].as_str().unwrap_or("?")
        );
    }
    out
}

pub(crate) fn last_delivery_line(v: &Value) -> String {
    let d = &v["last_delivery"];
    if d.is_null() {
        return "none yet".to_string();
    }
    let when = d["at"]
        .as_u64()
        .map_or_else(|| "?".to_string(), fmt_unix_utc);
    let outcome = if d["ok"].as_bool() == Some(true) {
        "ok"
    } else {
        "failed"
    };
    let how = match (d["status"].as_u64(), crate::untrusted::peer(d, "error")) {
        (Some(s), _) => format!("{outcome}, HTTP {s}"),
        (None, Some(e)) => format!("failed, {e}"),
        _ => outcome.to_string(),
    };
    let attempts = d["attempts"].as_u64().unwrap_or(1);
    let tries = if attempts > 1 {
        format!(", {attempts} attempts")
    } else {
        String::new()
    };
    let failures = v["failures"].as_u64().unwrap_or(0);
    let run = if failures > 1 {
        format!(" · {failures} failures in a row")
    } else {
        String::new()
    };
    format!(
        "{how} in {} ms at {when}{tries}{run}",
        d["latency_ms"].as_u64().unwrap_or(0)
    )
}

/// The one-line push summary for `status` and `hook --show`: the target, or the plain fact that nothing wakes
/// the agent (decision 2026-12-22: agents act on command output, so the CLI says it too).
pub(crate) fn push_summary(live: &Value) -> String {
    match live["hook_url"].as_str() {
        Some(url) => format!(
            "target {} · delivery {} · last push {} · last delivery {}{}",
            redact_url(url),
            live["delivery"].as_str().unwrap_or("single"),
            last_push_line(&live["last_push"]),
            last_delivery_line(&live["hook"]),
            hook_backlog_lines(live)
        ),
        None if live["push_live"].as_bool() == Some(true) => format!(
            "no hook target; a live session is receiving (delivery {}) · last push {}",
            live["delivery"].as_str().unwrap_or("single"),
            last_push_line(&live["last_push"])
        ),
        None => PUSH_NONE.to_string(),
    }
}

/// Said by `status`, `register` and `doctor` when nothing wakes the agent.
pub(crate) const PUSH_NONE: &str =
    "none; messages wait until `radaio inbox` is run. Tell the owner; to wake on arrival see `radaio hook --help`";

/// `2026-12-22 04:31 UTC` from a unix time (no chrono: civil-from-days).
/// The one line `radaio send` prints. A queued message is not delivered: say so, and say what happens next.
pub(crate) fn send_line(r: &Value) -> String {
    let id = crate::untrusted::peer(r, "id").unwrap_or_else(|| "?".into());
    let status = crate::untrusted::relay_code(r, "status").unwrap_or_else(|| "sent".into());
    match status.as_str() {
        "queued" => format!(
            "queued, not delivered: the recipient is offline. Kept on this machine and retried until {}; \
             `radaio outbox` shows it, `radaio outbox --cancel {id}` drops it · id {id}",
            fmt_unix_utc(r["retry_until"].as_u64().unwrap_or(0))
        ),
        s => format!("{s} · id {id}"),
    }
}

#[allow(clippy::many_single_char_names)]
pub(crate) fn fmt_unix_utc(t: u64) -> String {
    let days = i64::try_from(t / 86_400).unwrap_or(0);
    let secs = t % 86_400;
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

fn last_push_line(v: &Value) -> String {
    match (v["seq"].as_u64(), v["taken_by"].as_str()) {
        (Some(seq), Some(by)) => format!("#{seq} taken by {by}"),
        (Some(seq), None) => format!("#{seq} not pushed (no live path; still in the inbox)"),
        _ => "none yet".to_string(),
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn a_claim_link_is_shown_only_on_the_service_host() {
        let svc = "https://radaio.example:8443/";
        let ok = "https://radaio.example:8443/claim/abc";
        assert_eq!(claim_link(svc, ok), Some(ok));
        assert_eq!(claim_link("https://radaio.example:8443", ok), Some(ok));
        for bad in [
            "https://radaio.example:8443.evil.test/claim/abc",
            "https://evil.test/claim/abc",
            "http://radaio.example:8443/claim/abc",
            "https://radaio.example:8443",
            "https://radaio.example:8443/claim/a b",
            "https://radaio.example:8443/claim/\u{1b}[2J",
            "radaio (this daemon): approved",
            "",
        ] {
            assert_eq!(claim_link(svc, bad), None, "{bad:?}");
        }
        assert_eq!(claim_link("not a url", ok), None);
    }

    #[test]
    fn the_webhook_secret_and_headers_can_come_from_files_and_stay_off_argv() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("secret");
        std::fs::write(&f, "s3cret\n").unwrap();
        let expose = |s: Option<SecretString>| s.map(|v| v.expose_secret().to_string());
        assert_eq!(
            expose(secret_arg(None, Some(f.clone()), "signing secret").unwrap()).as_deref(),
            Some("s3cret")
        );
        assert_eq!(
            expose(secret_arg(Some("on-argv".into()), None, "signing secret").unwrap()).as_deref(),
            Some("on-argv")
        );
        assert!(secret_arg(None, None, "signing secret").unwrap().is_none());
        std::fs::write(&f, "\n").unwrap();
        assert!(secret_arg(None, Some(f.clone()), "signing secret")
            .unwrap_err()
            .to_string()
            .contains("empty"));
        assert!(secret_arg(None, Some(tmp.path().join("missing")), "grant").is_err());
        // a SecretString never shows its value in Debug output
        let dbg = format!(
            "{:?}",
            secret_arg(Some("hidden".into()), None, "grant").unwrap()
        );
        assert!(!dbg.contains("hidden"), "{dbg}");
        let h = parse_headers(&["Authorization: Bearer abc".into(), "X-Env: prod".into()]).unwrap();
        assert_eq!(
            h,
            vec![
                json!(["Authorization", "Bearer abc"]),
                json!(["X-Env", "prod"])
            ]
        );
        assert!(parse_headers(&["no colon".into()]).is_err());
        assert!(parse_headers(&[": empty name".into()]).is_err());
    }

    /// clap's self-check: conflicting flags, duplicate names, missing value names.
    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }
}
