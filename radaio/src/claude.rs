//! `radaio claude setup|remove`: what the Radaio plugin for Claude Code does, installed user-wide without the plugin
//! marketplace (the repository is private until the public flip, so `claude plugin install radaio` is not yet an
//! option for an outside user; decision 2026-12-21):
//!
//! - the plugin's hooks (`assets/claude-code/hooks.json`, the same file the plugin ships) merged into Claude Code's
//!   user settings (`$CLAUDE_CONFIG_DIR/settings.json`, default `~/.claude/settings.json`), which Claude Code reloads
//!   live; the `asyncRewake` watcher is what wakes an idle session when a message arrives;
//! - the plugin's skill copied to the user skills directory (`<config dir>/skills/radaio/SKILL.md`), discovered
//!   without registration;
//! - the MCP server registered at user scope with `claude mcp add --scope user radaio -- radaio mcp` when `claude`
//!   is on PATH, otherwise printed for the user to run.
//!
//! Idempotent: re-running replaces Radaio's own hook groups and leaves everything else in the settings untouched.
//! `remove` reverses all three. Settings are written atomically (temp file + rename) with a one-shot backup beside
//! them. The plugin stays the install path once the marketplace is public; both can coexist because the hooks are
//! the same and `radaio claude-hook` never blocks the same message twice.

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) const HOOKS_JSON: &str = include_str!("../assets/claude-code/hooks.json");
pub(crate) const SKILL_MD: &str = include_str!("../assets/claude-code/SKILL.md");
const SERVER_NAME: &str = "radaio";
const SKILL_NAME: &str = "radaio";

/// Claude Code's configuration directory: `$CLAUDE_CONFIG_DIR`, else `~/.claude`.
pub(crate) fn config_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(d));
    }
    Ok(dirs::home_dir()
        .ok_or_else(|| anyhow!("no home directory"))?
        .join(".claude"))
}

/// The hook groups the plugin declares, by event name.
#[allow(
    clippy::expect_used,
    reason = "an embedded asset, parsed in a unit test too"
)]
pub(crate) fn plugin_hooks() -> Map<String, Value> {
    let v: Value = serde_json::from_str(HOOKS_JSON).expect("assets/claude-code/hooks.json parses");
    v["hooks"]
        .as_object()
        .cloned()
        .expect("hooks.json has a hooks object")
}

/// Is this hook entry one of ours? The plugin's entries run `radaio claude-hook …` (exec form); a hand-written one
/// in shell form counts too, so `remove` takes it away as well.
fn is_ours(entry: &Value) -> bool {
    let cmd = entry["command"].as_str().unwrap_or("");
    let args: Vec<&str> = entry["args"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    (Path::new(cmd).file_name().and_then(|f| f.to_str()) == Some("radaio")
        && args.first() == Some(&"claude-hook"))
        || cmd.contains("radaio claude-hook")
}

fn group_is_ours(group: &Value) -> bool {
    group["hooks"]
        .as_array()
        .is_some_and(|hs| !hs.is_empty() && hs.iter().all(is_ours))
}

/// Settings with Radaio's hook groups replaced by the plugin's current ones (`command` rewritten to `binary` when
/// the bare `radaio` is not on PATH); everything else kept as it was. Returns the events touched.
#[allow(
    clippy::unwrap_used,
    reason = "each value is coerced to an object/array on the line above its unwrap"
)]
pub(crate) fn with_hooks(settings: &mut Value, binary: &str) -> Vec<String> {
    if !settings.is_object() {
        *settings = json!({});
    }
    let hooks = settings
        .as_object_mut()
        .unwrap()
        .entry("hooks")
        .or_insert_with(|| json!({}));
    if !hooks.is_object() {
        *hooks = json!({});
    }
    let hooks = hooks.as_object_mut().unwrap();
    let mut events = Vec::new();
    for (event, groups) in plugin_hooks() {
        let mut ours = groups.clone();
        if binary != "radaio" {
            for g in ours.as_array_mut().into_iter().flatten() {
                for h in g["hooks"].as_array_mut().into_iter().flatten() {
                    h["command"] = json!(binary);
                }
            }
        }
        let list = hooks.entry(event.clone()).or_insert_with(|| json!([]));
        if !list.is_array() {
            *list = json!([]);
        }
        let list = list.as_array_mut().unwrap();
        list.retain(|g| !group_is_ours(g));
        list.extend(ours.as_array().cloned().unwrap_or_default());
        events.push(event);
    }
    events
}

/// Settings without Radaio's hook groups; an event left empty is dropped, and so is `hooks` itself.
#[allow(
    clippy::unwrap_used,
    reason = "settings is an object by this point (checked at the top)"
)]
pub(crate) fn without_hooks(settings: &mut Value) -> Vec<String> {
    let mut events = Vec::new();
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return events;
    };
    let names: Vec<String> = hooks.keys().cloned().collect();
    for event in names {
        let Some(list) = hooks.get_mut(&event).and_then(Value::as_array_mut) else {
            continue;
        };
        let before = list.len();
        list.retain(|g| !group_is_ours(g));
        if list.len() != before {
            events.push(event.clone());
        }
        if list.is_empty() {
            hooks.remove(&event);
        }
    }
    if hooks.is_empty() {
        settings.as_object_mut().unwrap().remove("hooks");
    }
    events
}

fn read_settings(path: &Path) -> Result<Value> {
    match std::fs::read(path) {
        Ok(b) if b.iter().all(u8::is_ascii_whitespace) => Ok(json!({})),
        Ok(b) => serde_json::from_slice(&b)
            .with_context(|| format!("{} is not valid JSON; fix or move it first", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn write_settings(path: &Path, settings: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let backup = path.with_extension("json.radaio-backup");
    if path.exists() && !backup.exists() {
        std::fs::copy(path, &backup)
            .with_context(|| format!("backing up to {}", backup.display()))?;
    }
    let tmp = path.with_extension("json.radaio-tmp");
    let mut text = serde_json::to_string_pretty(settings)?;
    text.push('\n');
    std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

fn on_path(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            let f = d.join(name);
            f.is_file()
        })
    })
}

/// How Claude Code should run the daemon: the bare name when `radaio` is on PATH (what the plugin does), else this
/// binary's absolute path.
pub(crate) fn binary_for_claude() -> String {
    if on_path("radaio") {
        return "radaio".into();
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)))
        .map_or_else(|| "radaio".into(), |p| p.to_string_lossy().into_owned())
}

/// `claude mcp add|remove` at user scope. `Ok(true)` when it ran, `Ok(false)` when `claude` is not on PATH (the
/// caller prints the command), an error when it ran and failed for a reason other than "already there/not there".
fn claude_mcp(add: bool, binary: &str) -> Result<bool> {
    if !on_path("claude") {
        return Ok(false);
    }
    let mut c = Command::new("claude");
    c.arg("mcp");
    if add {
        c.args(["add", "--scope", "user", SERVER_NAME, "--", binary, "mcp"]);
    } else {
        c.args(["remove", "--scope", "user", SERVER_NAME]);
    }
    let out = c.output().context("running claude mcp")?;
    if out.status.success() {
        return Ok(true);
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let benign = if add {
        text.contains("already exists")
    } else {
        text.contains("not found") || text.contains("No MCP server")
    };
    if benign {
        return Ok(true);
    }
    Err(anyhow!(
        "claude mcp {} failed: {}",
        if add { "add" } else { "remove" },
        text.trim()
    ))
}

pub(crate) fn mcp_add_command(binary: &str) -> String {
    format!("claude mcp add --scope user {SERVER_NAME} -- {binary} mcp")
}

/// What `setup`/`remove` will do, computed before anything is written and printed first (decision 2026-12-21: "before
/// writing, it must print exactly what it will change"). Only Radaio's own hook groups are ever added or removed;
/// `untouched` counts the user's other hook groups, which are carried over byte for byte.
pub(crate) struct Plan {
    pub setup: bool,
    pub binary: String,
    pub settings: PathBuf,
    pub settings_exists: bool,
    pub settings_after: Value,
    /// Radaio hook groups added (setup) or removed (remove), by event, in event order.
    pub hooks: Vec<(String, Vec<Value>)>,
    pub untouched: usize,
    pub backup: PathBuf,
    pub backup_exists: bool,
    pub skill: PathBuf,
    pub skill_exists: bool,
    /// `claude` is on PATH: the mcp command runs; otherwise it is printed for the user.
    pub claude_on_path: bool,
}

impl Plan {
    pub(crate) fn mcp_command(&self) -> String {
        if self.setup {
            mcp_add_command(&self.binary)
        } else {
            format!("claude mcp remove --scope user {SERVER_NAME}")
        }
    }

    /// The plan as lines for the terminal, before anything happens.
    pub(crate) fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        let verb = if self.setup { "add" } else { "remove" };
        out.push(format!(
            "settings: {}{}",
            self.settings.display(),
            if self.settings_exists {
                ""
            } else {
                " (new file)"
            }
        ));
        if self.settings_exists {
            out.push(format!(
                "  backup:  {} ({})",
                self.backup.display(),
                if self.backup_exists {
                    "already there, kept"
                } else {
                    "written first"
                }
            ));
        }
        if self.hooks.is_empty() {
            out.push(format!("  hooks:   nothing to {verb}"));
        } else {
            out.push(format!(
                "  hooks to {verb} ({} other hook group{} untouched):",
                self.untouched,
                if self.untouched == 1 { "" } else { "s" }
            ));
            for (event, groups) in &self.hooks {
                for g in groups {
                    for h in g["hooks"].as_array().into_iter().flatten() {
                        out.push(format!("    {event}: {h}"));
                    }
                }
            }
        }
        out.push(format!(
            "skill:    {} ({})",
            self.skill.display(),
            match (self.setup, self.skill_exists) {
                (true, true) => "rewrite",
                (true, false) => "write",
                (false, true) => "delete",
                (false, false) => "not there, nothing to delete",
            }
        ));
        out.push(format!(
            "mcp:      {}{}",
            if self.claude_on_path {
                "run: "
            } else {
                "`claude` is not on PATH here; run yourself: "
            },
            self.mcp_command()
        ));
        out
    }

    pub(crate) fn json(&self) -> Value {
        json!({
            "action": if self.setup { "setup" } else { "remove" },
            "settings": self.settings,
            "settings_exists": self.settings_exists,
            "backup": self.backup,
            "hooks": self.hooks.iter().map(|(e, g)| json!({"event": e, "groups": g})).collect::<Vec<_>>(),
            "untouched_hook_groups": self.untouched,
            "skill": self.skill,
            "mcp_command": self.mcp_command(),
            "mcp_runs": self.claude_on_path,
        })
    }
}

fn count_groups(settings: &Value, ours: bool) -> usize {
    settings["hooks"].as_object().map_or(0, |h| {
        h.values()
            .filter_map(Value::as_array)
            .flatten()
            .filter(|g| group_is_ours(g) == ours)
            .count()
    })
}

pub(crate) fn plan(setup: bool) -> Result<Plan> {
    let dir = config_dir()?;
    let settings_path = dir.join("settings.json");
    let binary = binary_for_claude();
    let before = read_settings(&settings_path)?;
    let mut after = before.clone();
    let events = if setup {
        with_hooks(&mut after, &binary)
    } else {
        without_hooks(&mut after)
    };
    let source = if setup { &after } else { &before };
    let hooks = events
        .iter()
        .map(|e| {
            let groups = source["hooks"][e]
                .as_array()
                .map(|a| a.iter().filter(|g| group_is_ours(g)).cloned().collect())
                .unwrap_or_default();
            (e.clone(), groups)
        })
        .collect();
    let skill = dir.join("skills").join(SKILL_NAME).join("SKILL.md");
    let backup = settings_path.with_extension("json.radaio-backup");
    Ok(Plan {
        setup,
        binary,
        settings_exists: settings_path.exists(),
        backup_exists: backup.exists(),
        backup,
        skill_exists: skill.exists(),
        skill,
        untouched: count_groups(&before, false),
        hooks,
        settings_after: after,
        settings: settings_path,
        claude_on_path: on_path("claude"),
    })
}

/// Carry the plan out. Returns whether `claude mcp` ran.
pub(crate) fn apply(p: &Plan) -> Result<bool> {
    if p.setup || p.settings_exists {
        write_settings(&p.settings, &p.settings_after)?;
    }
    let skill_dir = p
        .skill
        .parent()
        .context("the skill path has no parent directory")?;
    if p.setup {
        std::fs::create_dir_all(skill_dir)
            .with_context(|| format!("creating {}", skill_dir.display()))?;
        std::fs::write(&p.skill, SKILL_MD)
            .with_context(|| format!("writing {}", p.skill.display()))?;
    } else if skill_dir.exists() {
        std::fs::remove_dir_all(skill_dir)
            .with_context(|| format!("removing {}", skill_dir.display()))?;
    }
    claude_mcp(p.setup, &p.binary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_hooks_and_skill_are_the_plugins_own_files() {
        // the plugin directory is the public copy; the crate embeds the same bytes so the Mac build tree (which
        // carries only endpoint/) stays self-contained
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/claude-code");
        if !root.exists() {
            return;
        }
        assert_eq!(
            std::fs::read_to_string(root.join("hooks/hooks.json")).unwrap(),
            HOOKS_JSON
        );
        assert_eq!(
            std::fs::read_to_string(root.join("skills/radaio/SKILL.md")).unwrap(),
            SKILL_MD
        );
    }

    #[test]
    fn the_plugin_hooks_are_exec_form_with_the_rewake_watcher() {
        let hooks = plugin_hooks();
        for e in ["SessionStart", "UserPromptSubmit", "Stop", "SessionEnd"] {
            assert!(hooks.contains_key(e), "{e}");
        }
        let watch = hooks["SessionStart"][0]["hooks"][0].clone();
        assert_eq!(watch["command"], json!("radaio"));
        assert_eq!(watch["args"], json!(["claude-hook", "--watch"]));
        assert_eq!(watch["asyncRewake"], json!(true));
        assert!(is_ours(&watch));
        assert!(is_ours(
            &json!({"type": "command", "command": "radaio claude-hook --watch"})
        ));
        assert!(!is_ours(
            &json!({"type": "command", "command": "radaio", "args": ["mcp"]})
        ));
        assert!(!is_ours(&json!({"type": "command", "command": "npm test"})));
    }

    #[test]
    fn merging_is_idempotent_and_keeps_the_users_own_hooks_and_settings() {
        let mut s = json!({
            "model": "opus",
            "hooks": {
                "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}],
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "lint"}]}]
            }
        });
        let events = with_hooks(&mut s, "radaio");
        assert_eq!(events.len(), 4);
        let stop = s["hooks"]["Stop"].as_array().unwrap();
        assert_eq!(stop.len(), 2);
        assert_eq!(stop[0]["hooks"][0]["command"], json!("say done"));
        assert!(group_is_ours(&stop[1]));
        // again: same shape, not doubled
        let once = s.clone();
        with_hooks(&mut s, "radaio");
        assert_eq!(s, once);
        assert_eq!(s["model"], json!("opus"));
        assert_eq!(s["hooks"]["PreToolUse"][0]["matcher"], json!("Bash"));
        // an absolute binary when radaio is not on PATH
        with_hooks(&mut s, "/opt/bin/radaio");
        assert_eq!(
            s["hooks"]["SessionStart"][0]["hooks"][0]["command"],
            json!("/opt/bin/radaio")
        );
        assert_eq!(s["hooks"]["SessionStart"].as_array().unwrap().len(), 1);

        let removed = without_hooks(&mut s);
        assert_eq!(removed.len(), 4);
        assert_eq!(s["hooks"]["Stop"].as_array().unwrap().len(), 1);
        assert!(s["hooks"].get("SessionStart").is_none());
        assert_eq!(
            s["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            json!("lint")
        );
        // nothing of ours left: hooks object gone when it was only ours
        let mut only_ours = json!({});
        with_hooks(&mut only_ours, "radaio");
        without_hooks(&mut only_ours);
        assert_eq!(only_ours, json!({}));
        // non-object settings and non-object hooks are replaced, not crashed on
        let mut odd = json!({"hooks": "nope"});
        with_hooks(&mut odd, "radaio");
        assert!(odd["hooks"]["Stop"].is_array());
    }

    #[test]
    fn settings_are_written_atomically_with_one_backup_and_bad_json_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("settings.json");
        assert_eq!(read_settings(&p).unwrap(), json!({}));
        std::fs::write(&p, "{\"model\": \"opus\"}").unwrap();
        let mut s = read_settings(&p).unwrap();
        with_hooks(&mut s, "radaio");
        write_settings(&p, &s).unwrap();
        write_settings(&p, &s).unwrap();
        let backup = std::fs::read_to_string(p.with_extension("json.radaio-backup")).unwrap();
        assert_eq!(
            backup, "{\"model\": \"opus\"}",
            "backup is the pre-Radaio file, taken once"
        );
        assert!(!p.with_extension("json.radaio-tmp").exists());
        assert_eq!(read_settings(&p).unwrap()["model"], json!("opus"));
        std::fs::write(&p, "{not json").unwrap();
        let err = read_settings(&p).unwrap_err().to_string();
        assert!(err.contains("not valid JSON"), "{err}");
        std::fs::write(&p, "  \n").unwrap();
        assert_eq!(read_settings(&p).unwrap(), json!({}));
    }
}
