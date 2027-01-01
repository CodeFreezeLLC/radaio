//! Per-user background service for the daemon (`radaio service …`) and the health report (`radaio doctor`).
//!
//! Service managers start with a minimal environment (no login-shell `PATH`), so the unit always names the binary
//! and the state directory by absolute path. Installing is idempotent: the unit file is rewritten in place, the
//! manager reloads, and a running daemon is restarted rather than duplicated. Uninstalling removes the unit and
//! stops the daemon; the state directory (keys, registration) stays unless the caller asks for `--purge`.
//!
//! Linux: a systemd user unit (`~/.config/systemd/user/radaio.service`). macOS: a launchd agent
//! (`~/Library/LaunchAgents/io.radaio.daemon.plist`). Windows: not yet (the command says so).

use crate::local;
use crate::state;
use crate::store::StateDir;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) const UNIT_NAME: &str = "radaio.service";
pub(crate) const LAUNCHD_LABEL: &str = "io.radaio.daemon";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Manager {
    Systemd,
    Launchd,
    None,
}

pub(crate) fn manager() -> Manager {
    match std::env::consts::OS {
        "linux" => Manager::Systemd,
        "macos" => Manager::Launchd,
        _ => Manager::None,
    }
}

/// The agent a state directory belongs to when it is one of `<data dir>/agents/NAME` (`radaio --agent NAME`);
/// `None` for the default agent, whose unit keeps the 0.3.0 names so an installed service upgrades untouched.
pub(crate) fn agent_of(dir: &Path) -> Option<String> {
    let parent = dir.parent()?;
    if parent.file_name()?.to_str()? != "agents" {
        return None;
    }
    let name = dir.file_name()?.to_str()?;
    Some(unit_word(name))
}

/// A name as it may appear in a unit name or a launchd label: lowercase letters, digits and `-`, nothing else,
/// at most 32 characters.
pub(crate) fn unit_word(name: &str) -> String {
    let w: String = name
        .chars()
        .flat_map(char::to_lowercase)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(32)
        .collect();
    let w = w.trim_matches('-').to_string();
    if w.is_empty() {
        "agent".into()
    } else {
        w
    }
}

/// The systemd unit name and the launchd label for the agent in `dir`: `radaio.service` / `io.radaio.daemon` for
/// the default agent, `radaio-NAME.service` / `io.radaio.NAME` for `--agent NAME`, so each agent has its own unit
/// and all of them run after a reboot.
pub(crate) fn unit_names(dir: &Path) -> (String, String) {
    match agent_of(dir) {
        Some(a) => (format!("radaio-{a}.service"), format!("io.radaio.{a}")),
        None => (UNIT_NAME.to_string(), LAUNCHD_LABEL.to_string()),
    }
}

/// Where the unit lives for this user.
pub(crate) fn unit_path(dir: &Path) -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| anyhow!("no home directory"))?;
    let (unit, label) = unit_names(dir);
    Ok(match manager() {
        Manager::Systemd => dirs::config_dir()
            .unwrap_or_else(|| home.join(".config"))
            .join("systemd")
            .join("user")
            .join(unit),
        Manager::Launchd => home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{label}.plist")),
        Manager::None => bail!("background service is not supported on this platform yet"),
    })
}

/// A systemd unit-file word: double-quoted, with `\` and `"` escaped (inside quotes systemd honours C-style
/// escapes) and `%` doubled (systemd expands `%` specifiers in both `ExecStart=` and `Environment=`, so a bare `%h`
/// in a path would silently become the home directory). Newlines and other control characters cannot be
/// represented in a unit line at all, so they are refused.
pub(crate) fn systemd_quote(s: &str) -> Result<String> {
    if s.chars().any(char::is_control) {
        bail!("a path with control characters cannot be written into a systemd unit: {s:?}");
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// Text inside a plist `<string>`: XML character data, so `& < > "` are escaped and nothing else is special.
pub(crate) fn xml_escape(s: &str) -> Result<String> {
    if s.chars().any(char::is_control) {
        bail!("a path with control characters cannot be written into a launchd plist: {s:?}");
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// The unit text for `binary` and `state_dir` (absolute paths; nothing from the environment is assumed). Paths
/// are quoted for the format they land in (see `systemd_quote`, `xml_escape`): spaces, `%`, quotes and
/// backslashes survive the round trip into the daemon's real environment.
pub(crate) fn unit_text(binary: &Path, state_dir: &Path) -> Result<String> {
    let bin = binary
        .to_str()
        .ok_or_else(|| anyhow!("binary path is not UTF-8"))?;
    let (_, label) = unit_names(state_dir);
    let which = agent_of(state_dir)
        .map(|a| format!(" ({a})"))
        .unwrap_or_default();
    let dir = state_dir
        .to_str()
        .ok_or_else(|| anyhow!("state directory path is not UTF-8"))?;
    Ok(match manager() {
        Manager::Systemd => {
            let exec = systemd_quote(bin)?;
            let env = systemd_quote(&format!("RADAIO_STATE_DIR={dir}"))?;
            format!(
                "[Unit]\nDescription=Radaio agent daemon{which}\nDocumentation=https://radaio.io\nAfter=network-online.target\n\
                 Wants=network-online.target\n\n[Service]\nType=simple\nExecStart={exec} run --service\n\
                 Environment={env}\nRestart=on-failure\nRestartSec=5\nKillSignal=SIGINT\n\
                 TimeoutStopSec=15\n\n[Install]\nWantedBy=default.target\n"
            )
        }
        Manager::Launchd => {
            let bin = xml_escape(bin)?;
            let dir = xml_escape(dir)?;
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
                 \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\
                 \t<key>Label</key><string>{label}</string>\n\
                 \t<key>ProgramArguments</key><array><string>{bin}</string><string>run</string><string>--service</string></array>\n\
                 \t<key>EnvironmentVariables</key><dict><key>RADAIO_STATE_DIR</key><string>{dir}</string></dict>\n\
                 \t<key>RunAtLoad</key><true/>\n\t<key>KeepAlive</key><true/>\n\
                 \t<key>StandardOutPath</key><string>{dir}/service.log</string>\n\
                 \t<key>StandardErrorPath</key><string>{dir}/service.log</string>\n</dict>\n</plist>\n"
            )
        }
        Manager::None => bail!("background service is not supported on this platform yet"),
    })
}

fn sh(cmd: &str, args: &[&str]) -> Result<(bool, String)> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("running {cmd}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.success(), text.trim().to_string()))
}

fn uid() -> String {
    sh("id", &["-u"]).map(|(_, s)| s).unwrap_or_default()
}

fn whoami() -> String {
    std::env::var("USER")
        .ok()
        .filter(|u| !u.is_empty())
        .or_else(|| sh("id", &["-un"]).ok().map(|(_, s)| s))
        .unwrap_or_else(|| "<user>".into())
}

/// The user's runtime directory: `$XDG_RUNTIME_DIR`, or `/run/user/<uid>` when it exists (an SSH session with
/// lingering enabled has the directory and the bus but not the variable, and `systemctl --user` fails without it).
fn runtime_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    let d = PathBuf::from(format!("/run/user/{}", uid()));
    d.is_dir().then_some(d)
}

/// `systemctl --user …` with the user bus located for it (see `runtime_dir`).
fn systemctl(args: &[&str]) -> Result<(bool, String)> {
    let mut cmd = Command::new("systemctl");
    cmd.arg("--user").args(args);
    if let Some(dir) = runtime_dir() {
        if dir.join("bus").exists() {
            cmd.env("XDG_RUNTIME_DIR", &dir);
            if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
                cmd.env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    format!("unix:path={}/bus", dir.display()),
                );
            }
        }
    }
    let out = cmd.output().context("running systemctl")?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.success(), text.trim().to_string()))
}

/// What `systemctl --user is-system-running` tells us. The exit status alone is useless (`degraded` exits 1 while
/// the manager is fully usable; `offline` exits 1 when there is no manager at all), so the word decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UserManager {
    /// the user manager answers (`running`, `degraded`, `starting`, `initializing`, `maintenance`)
    Up(String),
    /// systemd is PID 1 but this account has no user manager (`offline`, or no bus to connect to)
    Down(String),
    /// no systemd at all: a container, WSL without systemd, or another init
    NoSystemd(String),
}

pub(crate) fn parse_system_state(text: &str) -> UserManager {
    let word = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string();
    match word.as_str() {
        "running" | "degraded" | "starting" | "initializing" | "maintenance" => {
            UserManager::Up(word)
        }
        _ if word.starts_with("Failed to connect to bus") => {
            UserManager::Down("no user bus".into())
        }
        "" => UserManager::Down("no answer".into()),
        _ => UserManager::Down(word),
    }
}

/// Is systemd running this machine at all? Containers and WSL distributions usually have `systemctl` on disk and
/// nothing behind it.
fn systemd_is_init() -> bool {
    std::fs::read_to_string("/proc/1/comm").is_ok_and(|c| c.trim() == "systemd")
}

fn in_container() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::fs::read_to_string("/proc/1/cgroup")
            .is_ok_and(|c| c.contains("docker") || c.contains("lxc") || c.contains("containerd"))
}

fn in_wsl() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .is_ok_and(|r| r.to_lowercase().contains("microsoft") || r.contains("WSL"))
}

/// Where this daemon should live when there is no systemd to hold it.
fn no_systemd_hint() -> String {
    if in_container() {
        "this is a container without systemd: start the daemon from the entrypoint or under the container's own \
         supervisor with `radaio run`"
            .into()
    } else if in_wsl() {
        "this is WSL without systemd: either enable it (in /etc/wsl.conf add `[boot]` and `systemd=true`, then \
         `wsl --shutdown` from Windows and reopen) and run `radaio service install` again, or run `radaio run` \
         under your own supervisor"
            .into()
    } else {
        "systemd is not running here, so there is no user service to install; run `radaio run` under whatever \
         supervises processes on this system"
            .into()
    }
}

pub(crate) fn user_manager() -> UserManager {
    if !systemd_is_init() {
        return UserManager::NoSystemd(no_systemd_hint());
    }
    match systemctl(&["is-system-running"]) {
        Ok((_, text)) => parse_system_state(&text),
        Err(_) => UserManager::NoSystemd(no_systemd_hint()),
    }
}

/// Does this account keep a user manager (and so the daemon) running after the last login session ends?
/// `Some(false)` is the headless-box trap: everything works over SSH and dies on logout.
pub(crate) fn linger() -> Option<bool> {
    if manager() != Manager::Systemd {
        return None;
    }
    let user = whoami();
    match sh("loginctl", &["show-user", &user, "-p", "Linger", "--value"]) {
        Ok((true, v)) if v == "yes" => Some(true),
        Ok((true, v)) if v == "no" => Some(false),
        // logind does not know the user (no session yet) or is absent: the linger file is the source of truth
        _ => {
            if Path::new("/var/lib/systemd/linger").is_dir() {
                Some(Path::new("/var/lib/systemd/linger").join(&user).exists())
            } else {
                None
            }
        }
    }
}

pub(crate) fn linger_hint() -> String {
    format!(
        "lingering is off for {user}, so the user manager and the radaio daemon stop when the last session logs \
         out. For an always-on agent run `loginctl enable-linger {user}` once (as root or with sudo); the \
         service survives logouts and reboots after that",
        user = whoami()
    )
}

/// Is a user service manager reachable? systemd needs the user's manager and bus (a login session or
/// `loginctl enable-linger`); without them nothing is written and the error names the fix.
pub(crate) fn manager_available() -> Result<()> {
    match manager() {
        Manager::Systemd => match user_manager() {
            UserManager::Up(_) => Ok(()),
            UserManager::NoSystemd(hint) => bail!("{hint}"),
            UserManager::Down(why) => {
                let user = whoami();
                let uid = uid();
                match linger() {
                    Some(false) => bail!(
                        "no systemd user manager for {user} ({why}). This is a headless or SSH session: enable \
                         lingering once with `loginctl enable-linger {user}` (as root or with sudo), log out and \
                         back in, then run `radaio service install` again"
                    ),
                    Some(true) => bail!(
                        "no systemd user manager for {user} ({why}) although lingering is on. Start it with \
                         `systemctl start user@{uid}` as root (or log in once), then run `radaio service install` \
                         again"
                    ),
                    None => bail!(
                        "no systemd user manager for {user} ({why}). Log in to a session for this user, or enable \
                         lingering with `loginctl enable-linger {user}` (as root or with sudo), then run `radaio \
                         service install` again"
                    ),
                }
            }
        },
        Manager::Launchd => Ok(()),
        Manager::None => bail!("background service is not supported on this platform yet"),
    }
}

/// Install (or re-install) the unit for `binary` and `dir`, and start it. Returns the unit path.
/// systemd refuses an executable whose path contains a quote or a backslash ("Executable name contains special
/// characters"), and it does so only after the unit is written and enabled (review finding, df9c99c). Spaces and `%` are
/// fine once quoted. Checked before anything is written.
pub(crate) fn executable_path_ok(binary: &Path) -> Result<()> {
    let text = binary.to_str().ok_or_else(|| {
        anyhow!("the binary path is not valid UTF-8; install radaio under a plain path")
    })?;
    if manager() == Manager::Systemd
        && text
            .chars()
            .any(|c| c == '"' || c == '\\' || c.is_control())
    {
        bail!(
            "systemd cannot run an executable whose path contains a quote, a backslash or a control character \
             ({text:?}). Move or reinstall radaio under a plain path such as ~/.local/bin/radaio and run \
             `radaio service install` again; nothing was written"
        );
    }
    Ok(())
}

/// The state directory a unit we wrote points at (systemd `Environment=`, launchd `EnvironmentVariables`), or None
/// for a file that is not ours.
pub(crate) fn state_dir_of_unit(text: &str) -> Option<PathBuf> {
    // every Environment= line, not only the first (a unit with another variable first still names its directory)
    for line in text.lines().filter(|l| l.starts_with("Environment=")) {
        let v = line.trim_start_matches("Environment=").trim();
        let v = v
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(v);
        if let Some(d) = v.strip_prefix("RADAIO_STATE_DIR=") {
            return Some(PathBuf::from(d.replace("\\\"", "\"").replace("\\\\", "\\")));
        }
    }
    let marker = "<key>RADAIO_STATE_DIR</key><string>";
    let start = text.find(marker)? + marker.len();
    let end = text[start..].find("</string>")? + start;
    let raw = &text[start..end];
    let dir = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    Some(PathBuf::from(dir))
}

/// `replace`: take the one unit this OS user has over from another agent's state directory on purpose
/// (`radaio service install --replace`). Without it, repointing the service is refused: a second agent on the
/// same account runs `radaio run` with its own `RADAIO_STATE_DIR`, or under a second OS user.
pub(crate) fn install_with(
    binary: &Path,
    dir: &StateDir,
    replace: bool,
) -> Result<(PathBuf, Vec<String>)> {
    // nothing is written unless the manager can take it and the paths will work: a half-installed unit is worse
    // than a clear refusal
    manager_available()?;
    executable_path_ok(binary)?;
    let mut warnings = Vec::new();
    if linger() == Some(false) {
        warnings.push(linger_hint());
    }
    let path = unit_path(dir.root())?;
    let (unit, label) = unit_names(dir.root());
    let text = unit_text(binary, dir.root())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let existing = std::fs::read_to_string(&path).ok();
    if !replace {
        unit_belongs_to(dir).map_err(|e| {
            anyhow!(
                "{e}. Run this agent with `radaio run` in its own terminal (RADAIO_STATE_DIR={}) or use a second OS user",
                dir.root().display()
            )
        })?;
    }
    if existing.as_deref() != Some(text.as_str()) {
        std::fs::write(&path, &text).with_context(|| format!("writing {}", path.display()))?;
    }
    match manager() {
        Manager::Systemd => {
            check(systemctl(&["daemon-reload"])?)?;
            check(systemctl(&["enable", "--now", &unit])?)?;
            // re-running after an upgrade: the unit is enabled already, so make the running daemon pick up the
            // new binary (a restart, never a second instance)
            let (active, _) = systemctl(&["is-active", &unit])?;
            if active {
                check(systemctl(&["restart", &unit])?)?;
            }
        }
        Manager::Launchd => {
            let domain = format!("gui/{}", uid());
            let p = path.to_string_lossy().to_string();
            // bootout is a no-op error when nothing is loaded; bootstrap loads and starts
            let _ = sh("launchctl", &["bootout", &format!("{domain}/{label}")]);
            check(sh("launchctl", &["bootstrap", &domain, &p])?)?;
        }
        Manager::None => unreachable!(),
    }
    // the manager starts the agent asynchronously; give it a moment so the status we print is the real one
    for _ in 0..20 {
        if status(dir.root())["active"].as_bool() == Some(true) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Ok((path, warnings))
}

/// Stop and remove the unit. Keys and registration stay unless `purge`.
/// Is the installed unit this agent's? `Ok(())` when there is no unit, or it points at `dir` (or is not ours to
/// read); an error naming the other state directory otherwise. Both install and uninstall ask before touching the
/// one unit an OS user has (2026-12-21: a verifier's cleanup `uninstall --purge` with a throwaway state dir took
/// down another agent's service on the same account).
pub(crate) fn unit_belongs_to(dir: &StateDir) -> Result<()> {
    let path = unit_path(dir.root())?;
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(());
    };
    let Some(other) = state_dir_of_unit(&text) else {
        return Ok(());
    };
    // both sides canonical; when either cannot be resolved (a path that is gone) they count as DIFFERENT: on doubt
    // the guard refuses, so a missing directory never lets one agent take over another's unit
    let same = match (
        std::fs::canonicalize(&other),
        std::fs::canonicalize(dir.root()),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same {
        Ok(())
    } else {
        let (unit, _) = unit_names(dir.root());
        bail!(
            "the unit {unit} runs the agent in {}, not {}; one unit per agent. Use that agent's state directory \
             (its --agent name or RADAIO_STATE_DIR), or pass --replace to take the unit over on purpose",
            other.display(),
            dir.root().display()
        )
    }
}

/// `replace`: remove the unit even when it points at another agent's state directory (`--replace`); the purge, if
/// any, only ever touches `dir`.
pub(crate) fn uninstall_with(dir: &StateDir, purge: bool, replace: bool) -> Result<PathBuf> {
    if !replace {
        unit_belongs_to(dir)?;
    }
    let (unit, label) = unit_names(dir.root());
    let path = unit_path(dir.root())?;
    match manager() {
        Manager::Systemd => {
            if manager_available().is_ok() {
                let _ = systemctl(&["disable", "--now", &unit]);
            }
            if path.exists() {
                std::fs::remove_file(&path)
                    .with_context(|| format!("removing {}", path.display()))?;
            }
            if manager_available().is_ok() {
                let _ = systemctl(&["daemon-reload"]);
            }
        }
        Manager::Launchd => {
            let _ = sh("launchctl", &["bootout", &format!("gui/{}/{label}", uid())]);
            if path.exists() {
                std::fs::remove_file(&path)
                    .with_context(|| format!("removing {}", path.display()))?;
            }
        }
        Manager::None => unreachable!(),
    }
    if purge {
        std::fs::remove_dir_all(dir.root())
            .with_context(|| format!("removing {}", dir.root().display()))?;
    }
    Ok(path)
}

pub(crate) fn start_stop(dir: &Path, start: bool) -> Result<()> {
    let (unit, label) = unit_names(dir);
    match manager() {
        Manager::Systemd => {
            manager_available()?;
            check(systemctl(&[if start { "start" } else { "stop" }, &unit])?)
        }
        Manager::Launchd => {
            // KeepAlive brings a killed job back within seconds, so a stop is a bootout (the job stays out until
            // `service start` or the next login) and a start is a bootstrap of the plist, then a kickstart in
            // case it was loaded already
            let domain = format!("gui/{}", uid());
            let target = format!("{domain}/{label}");
            if start {
                let plist = unit_path(dir)?;
                let p = plist.to_string_lossy().to_string();
                let _ = sh("launchctl", &["bootstrap", &domain, &p]);
                check(sh("launchctl", &["kickstart", "-k", &target])?)
            } else {
                check(sh("launchctl", &["bootout", &target])?)
            }
        }
        Manager::None => bail!("background service is not supported on this platform yet"),
    }
}

/// `installed`, `enabled`, `active` as the manager reports them (all false when no manager is reachable), plus
/// `manager_reachable` (the user manager really answers), `user_manager` (its state word) and `linger`.
pub(crate) fn status(dir: &Path) -> Value {
    let (unit, label) = unit_names(dir);
    let path = unit_path(dir).ok();
    let installed = path.as_ref().is_some_and(|p| p.exists());
    let um = match manager() {
        Manager::Systemd => Some(user_manager()),
        _ => None,
    };
    let reachable = matches!(
        (&um, manager()),
        (Some(UserManager::Up(_)), _) | (_, Manager::Launchd)
    );
    let (enabled, active) = match manager() {
        Manager::Systemd if reachable => (
            systemctl(&["is-enabled", &unit]).is_ok_and(|(ok, _)| ok),
            systemctl(&["is-active", &unit]).is_ok_and(|(ok, _)| ok),
        ),
        Manager::Launchd => {
            let (ok, text) = sh("launchctl", &["print", &format!("gui/{}/{label}", uid())])
                .unwrap_or((false, String::new()));
            (ok, ok && text.contains("state = running"))
        }
        _ => (false, false),
    };
    // the unit file names the state directory it runs; a unit that runs another agent is not this one's service,
    // whatever the manager says of it (the default unit name is shared by every plain RADAIO_STATE_DIR)
    // a unit that names no state directory (or cannot be read) counts as this agent's, as the install and uninstall
    // guard (unit_belongs_to) already takes it: the two answers never disagree about the same unit
    let ours = installed
        && path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| state_dir_of_unit(&t))
            .is_none_or(|other| {
                matches!(
                    (std::fs::canonicalize(&other), std::fs::canonicalize(dir)),
                    (Ok(a), Ok(b)) if a == b
                )
            });
    json!({
        "manager": match manager() { Manager::Systemd => "systemd", Manager::Launchd => "launchd", Manager::None => "none" },
        "unit": path.map(|p| p.display().to_string()),
        "installed": installed,
        "ours": ours,
        "enabled": enabled,
        "active": active,
        "manager_reachable": reachable,
        "user_manager": um.as_ref().map(|u| match u {
            UserManager::Up(w) => w.clone(),
            UserManager::Down(w) => format!("down ({w})"),
            UserManager::NoSystemd(_) => "no systemd".to_string(),
        }),
        "linger": linger(),
    })
}

fn check((ok, text): (bool, String)) -> Result<()> {
    if ok {
        Ok(())
    } else {
        bail!(
            "{}",
            if text.is_empty() {
                "service manager refused".to_string()
            } else {
                text
            }
        )
    }
}

/// `radaio doctor`: everything a support conversation starts with, as pass/fail lines. Exit status 1 when a
/// check fails (the JSON carries `ok` per check).
pub(crate) fn doctor(dir: &StateDir) -> Value {
    let mut checks: Vec<Value> = Vec::new();
    let mut push = |name: &str, ok: bool, detail: String| {
        checks.push(json!({"check": name, "ok": ok, "detail": detail}));
    };

    let exe = std::env::current_exe().ok();
    push(
        "binary",
        exe.is_some(),
        format!(
            "{} ({})",
            exe.as_ref()
                .map_or("unknown".into(), |p| p.display().to_string()),
            crate::cli::long_version()
        ),
    );
    let on_path = exe.as_ref().and_then(|p| p.parent()).is_some_and(|d| {
        std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|x| x == d))
    });
    push(
        "path",
        on_path,
        if on_path {
            "the binary's directory is on PATH".into()
        } else {
            "the binary's directory is not on PATH (fine for the service; the shell needs it)"
                .into()
        },
    );
    let root = dir.root();
    push("state_dir", root.exists(), root.display().to_string());
    match state::load_identity(dir) {
        Ok(k) => push("identity", true, k.fingerprint().to_string()),
        Err(_) => push(
            "identity",
            false,
            "no identity key in the state directory yet (created by `radaio register`, or `radaio init`)".into(),
        ),
    }
    match state::load_agent(dir) {
        Ok(a) if a.service_url.is_empty() => push(
            "registration",
            true,
            format!(
                "none: set up as {:?} with no account (this computer, your tailnet, local networks you turned on) · delivery {}",
                a.name,
                a.push_delivery.as_str()
            ),
        ),
        Ok(a) => push(
            "registration",
            true,
            format!(
                "@{} at {} · delivery {}",
                a.handle,
                a.service_url,
                a.push_delivery.as_str()
            ),
        ),
        Err(_) => push(
            "registration",
            false,
            "not registered: radaio register --service URL --handle NAME --name \"Display name\""
                .into(),
        ),
    }
    let svc = status(dir.root());
    // A daemon running without a unit (a container, `radaio run` under the user's own supervisor) is a working
    // setup, not a failure: an agent reads FAIL as broken (first-run walkthrough, 2026-12-21)
    let running_without_unit =
        svc["installed"].as_bool() != Some(true) && crate::local::daemon_live(dir);
    push(
        "service",
        (svc["installed"].as_bool() == Some(true) && svc["active"].as_bool() == Some(true))
            || running_without_unit,
        if running_without_unit {
            "no unit, and none needed right now: the daemon is running without one (foreground or your own supervisor); `radaio service install` makes it a service where a user manager exists".into()
        } else if svc["installed"].as_bool() == Some(true) {
            format!(
                "{} unit installed, {}{}",
                svc["manager"].as_str().unwrap_or("?"),
                if svc["active"].as_bool() == Some(true) {
                    "active"
                } else {
                    "not active"
                },
                if svc["manager_reachable"].as_bool() == Some(true) {
                    String::new()
                } else {
                    format!(
                        " (no user service manager: {})",
                        svc["user_manager"].as_str().unwrap_or("not reachable")
                    )
                }
            )
        } else if svc["manager_reachable"].as_bool() == Some(true) {
            format!(
                "no {} unit (run `radaio service install`)",
                svc["manager"].as_str().unwrap_or("service")
            )
        } else {
            match manager_available() {
                Ok(()) => "no unit (run `radaio service install`)".into(),
                Err(e) => format!("no unit, and `radaio service install` cannot run here: {e}"),
            }
        },
    );
    if manager() == Manager::Systemd {
        match linger() {
            Some(true) => push(
                "linger",
                true,
                "lingering is on: the daemon survives logouts and starts at boot".into(),
            ),
            Some(false) => push("linger", false, linger_hint()),
            None => push(
                "linger",
                true,
                "lingering state unknown (no logind); irrelevant unless the service is used".into(),
            ),
        }
    }
    match local::call(dir, json!({"cmd": "status"})) {
        Ok(live) => {
            let connected = live["connected"].as_bool() == Some(true);
            let held = live["plan_hold"].is_object();
            let local_only = live["local_only"].as_bool() == Some(true);
            push(
                "daemon",
                true,
                format!(
                    "running, {} · {} contacts · {} unread",
                    if local_only {
                        "local only (no account)"
                    } else if connected {
                        "connected to the relay"
                    } else if held {
                        "on your network only"
                    } else {
                        "reconnecting"
                    },
                    live["contacts"],
                    live["unread"]
                ),
            );
            // an agent with no account uses no relay: that is the setup, all ok
            if local_only {
                push(
                    "relay",
                    true,
                    "not used (no account): messages stay on this computer, your tailnet and the local networks you turned on".into(),
                );
            } else if held {
                checks.push(json!({
                    "check": "relay",
                    "ok": true,
                    "warn": true,
                    "detail": crate::cli::plan_hold_line(&live).unwrap_or_default(),
                }));
            } else {
                push(
                    "relay",
                    connected,
                    if connected {
                        "connected".into()
                    } else {
                        "not connected (reconnecting)".into()
                    },
                );
            }
            // push is never a FAIL (polling is a working setup) but it is a WARN when nothing wakes the agent or
            // the last webhook delivery was rejected or failed (review 2026-12-22)
            let last = &live["hook"]["last_delivery"];
            let delivery_failed = !last.is_null() && last["ok"].as_bool() != Some(true);
            let warn = (live["hook_url"].is_null() && live["push_live"].as_bool() != Some(true))
                || delivery_failed;
            checks.push(json!({
                "check": "push",
                "ok": true,
                "warn": warn,
                "detail": if delivery_failed {
                    format!(
                        "{} · the last webhook delivery did not succeed: {}",
                        crate::cli::push_summary(&live),
                        crate::cli::last_delivery_line(&live["hook"])
                    )
                } else {
                    crate::cli::push_summary(&live)
                }
            }));
        }
        Err(_) => push(
            "daemon",
            false,
            if local::daemon_live(dir) {
                "control port answers but the daemon refused the command".into()
            } else {
                "not running (radaio service install, or radaio run in a terminal)".into()
            },
        ),
    }
    let all_ok = checks.iter().all(|c| c["ok"].as_bool() == Some(true));
    json!({"ok": all_ok, "checks": checks})
}

#[cfg(test)]
mod tests {

    /// The unit's state directory is found on any Environment= line, not only the first; a unit naming none says
    /// nothing (and then counts as this agent's, as the install guard takes it).
    #[test]
    fn the_state_directory_is_read_from_any_environment_line() {
        let text = "[Service]\nEnvironment=PATH=/usr/bin\nEnvironment=\"RADAIO_STATE_DIR=/home/u/other\"\nExecStart=/x run\n";
        assert_eq!(
            state_dir_of_unit(text),
            Some(PathBuf::from("/home/u/other"))
        );
        assert_eq!(
            state_dir_of_unit("[Service]\nEnvironment=PATH=/usr/bin\nExecStart=/x run\n"),
            None
        );
        assert_eq!(state_dir_of_unit("[Service]\nExecStart=/x run\n"), None);
    }

    use super::*;

    #[test]
    fn systemd_quoting_escapes_everything_systemd_would_rewrite() {
        // `/home/tester/state with spaces` once became `/home/tester/state`; the writer quotes the path now
        // generally: quote, escape \ and ", double % (specifier expansion in Environment= and ExecStart=).
        assert_eq!(systemd_quote("/plain").unwrap(), "\"/plain\"");
        assert_eq!(systemd_quote("/a b/c").unwrap(), "\"/a b/c\"");
        assert_eq!(
            systemd_quote(r#"/tmp/ra dio %h "q"\x"#).unwrap(),
            r#""/tmp/ra dio %%h \"q\"\\x""#
        );
        assert!(systemd_quote("/a\nb").is_err());
        assert!(systemd_quote("/a\tb").is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn executable_paths_systemd_rejects_are_refused_before_anything_is_written() {
        assert!(executable_path_ok(Path::new("/opt/ra dio %h/radaio")).is_ok());
        assert!(executable_path_ok(Path::new("/home/u/.local/bin/radaio")).is_ok());
        for bad in [
            "/opt/\"quoted\"/radaio",
            "/opt/back\\slash/radaio",
            "/opt/tab\there/radaio",
        ] {
            let err = executable_path_ok(Path::new(bad)).unwrap_err().to_string();
            assert!(
                err.contains("plain path") && err.contains("nothing was written"),
                "{err}"
            );
        }
    }

    #[test]
    fn xml_escaping_touches_only_markup_characters() {
        assert_eq!(xml_escape("/a b/%h").unwrap(), "/a b/%h");
        assert_eq!(
            xml_escape(r#"/x&y<z>"q"\w"#).unwrap(),
            "/x&amp;y&lt;z&gt;&quot;q&quot;\\w"
        );
        assert!(xml_escape("/a\nb").is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_state_dir_is_read_back_from_both_unit_shapes_and_foreign_files_are_ignored() {
        let systemd = "[Service]\nExecStart=\"/opt/radaio\" run --service\nEnvironment=\"RADAIO_STATE_DIR=/home/pat/.radaio two\"\n";
        assert_eq!(
            state_dir_of_unit(systemd),
            Some(PathBuf::from("/home/pat/.radaio two"))
        );
        let launchd = "<dict><key>EnvironmentVariables</key><dict><key>RADAIO_STATE_DIR</key><string>/Users/pat/a&amp;b</string></dict></dict>";
        assert_eq!(
            state_dir_of_unit(launchd),
            Some(PathBuf::from("/Users/pat/a&b"))
        );
        assert_eq!(state_dir_of_unit("[Service]\nExecStart=/bin/other\n"), None);
        assert_eq!(state_dir_of_unit(""), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unit_text_quotes_exec_and_environment() {
        let t = unit_text(
            Path::new("/opt/ra dio/radaio"),
            Path::new(r#"/tmp/ra dio %h "q"\x"#),
        )
        .unwrap();
        assert!(
            t.contains("ExecStart=\"/opt/ra dio/radaio\" run --service\n"),
            "{t}"
        );
        assert!(
            t.contains(r#"Environment="RADAIO_STATE_DIR=/tmp/ra dio %%h \"q\"\\x""#),
            "{t}"
        );
    }

    // launchd reads a plist: the path is XML character data, so spaces, `%` and backslashes are literal and only
    // `& < > "` are escaped; one `<string>` per argument keeps a path with spaces as one argument
    #[cfg(target_os = "macos")]
    #[test]
    fn plist_text_escapes_exec_and_environment() {
        let t = unit_text(
            Path::new("/opt/ra dio/radaio"),
            Path::new(r#"/tmp/ra dio %h "q"\x <&>"#),
        )
        .unwrap();
        assert!(
            t.contains("<array><string>/opt/ra dio/radaio</string><string>run</string><string>--service</string></array>"),
            "{t}"
        );
        assert!(
            t.contains(r"<key>RADAIO_STATE_DIR</key><string>/tmp/ra dio %h &quot;q&quot;\x &lt;&amp;&gt;</string>"),
            "{t}"
        );
        assert!(
            t.contains(r"<key>StandardOutPath</key><string>/tmp/ra dio %h &quot;q&quot;\x &lt;&amp;&gt;/service.log</string>"),
            "{t}"
        );
        assert!(
            unit_text(Path::new("/opt/radaio"), Path::new("/tmp/a\u{7}b")).is_err(),
            "control characters refused"
        );
    }

    #[test]
    fn is_system_running_words_decide_not_the_exit_status() {
        // a sandbox without a user manager (seen in containers): `offline`, exit 1, no bus error text; a host over SSH: `degraded`, exit 1,
        // manager fully usable. Both exit 1; only the word tells them apart.
        assert_eq!(
            parse_system_state("degraded"),
            UserManager::Up("degraded".into())
        );
        assert_eq!(
            parse_system_state("running\n"),
            UserManager::Up("running".into())
        );
        assert_eq!(
            parse_system_state("starting"),
            UserManager::Up("starting".into())
        );
        assert_eq!(
            parse_system_state("offline"),
            UserManager::Down("offline".into())
        );
        assert_eq!(
            parse_system_state("unknown"),
            UserManager::Down("unknown".into())
        );
        assert_eq!(
            parse_system_state(""),
            UserManager::Down("no answer".into())
        );
        assert_eq!(
            parse_system_state(
                "Failed to connect to bus: $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined"
            ),
            UserManager::Down("no user bus".into())
        );
        // stderr first, then the word: still the word
        assert!(matches!(
            parse_system_state("  \nrunning"),
            UserManager::Up(_)
        ));
    }
}
