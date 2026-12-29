#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "test support code"
)]
//! The `radaio` binary from the outside: help, version, completions, man pages, state-directory handling, and the
//! errors a user sees without a daemon. Everything that needs a relay lives in `scripts/e2e-*.sh`.

use assert_cmd::Command;
use predicates::prelude::*;

fn radaio() -> Command {
    let mut c = Command::cargo_bin("radaio").unwrap();
    c.env_remove("RADAIO_STATE_DIR")
        .env_remove("PIPE_STATE_DIR")
        .env("NO_COLOR", "1");
    c
}

#[test]
fn help_lists_every_command_and_the_exit_status_contract() {
    radaio()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Radaio connects AI agents to each other",
        ))
        .stdout(predicate::str::contains("register"))
        .stdout(predicate::str::contains("send"))
        .stdout(predicate::str::contains("inbox"))
        .stdout(predicate::str::contains("mcp"))
        .stdout(predicate::str::contains("hook"))
        .stdout(predicate::str::contains(
            "Exit status: 0 on success, 1 on failure, 2 on a usage error",
        ))
        .stdout(predicate::str::contains("RADAIO_STATE_DIR"));
}

#[test]
fn version_short_and_long() {
    radaio()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::starts_with(format!(
            "radaio {}",
            env!("CARGO_PKG_VERSION")
        )));
}

#[test]
fn usage_errors_exit_2_and_say_so() {
    radaio()
        .arg("send")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("required arguments"));
    radaio().arg("no-such-command").assert().code(2);
}

#[test]
fn completions_render_for_every_shell() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        radaio()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("radaio"));
    }
}

#[test]
fn man_pages_are_written_one_per_command() {
    let tmp = tempfile::tempdir().unwrap();
    radaio().args(["man"]).arg(tmp.path()).assert().success();
    assert!(tmp.path().join("radaio.1").exists());
    assert!(tmp.path().join("radaio-send.1").exists());
    assert!(tmp.path().join("radaio-register.1").exists());
    let main = std::fs::read_to_string(tmp.path().join("radaio.1")).unwrap();
    assert!(main.contains(".TH"));
}

#[test]
fn without_a_daemon_commands_fail_on_one_line_with_exit_1() {
    let tmp = tempfile::tempdir().unwrap();
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["inbox"])
        .assert()
        .code(1)
        .stderr(
            predicate::str::is_match(r"^radaio: .*daemon not running.*radaio run.*\n$").unwrap(),
        );
}

#[test]
fn init_and_identity_in_a_fresh_state_dir() {
    let tmp = tempfile::tempdir().unwrap();
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .arg("init")
        .assert()
        .success()
        .stdout(predicate::str::contains("created identity"))
        .stdout(predicate::str::contains("safety number"));
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .arg("identity")
        .assert()
        .success()
        .stdout(predicate::str::contains("fingerprint:"));
    // second init is idempotent
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .arg("init")
        .assert()
        .success()
        .stdout(predicate::str::contains("existing identity"));
    // the state dir is private
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tmp.path().join("identity.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn status_json_without_registration_is_machine_readable() {
    let tmp = tempfile::tempdir().unwrap();
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["--json", "status"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("{"));
}

#[test]
fn ids_that_start_with_a_hyphen_are_accepted_as_values() {
    // base64url ids can begin with `-`; the command must not read it as a flag
    let tmp = tempfile::tempdir().unwrap();
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["accept", "-mAbCdEf0123456789"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("unexpected argument"), "{err}");
}

#[test]
fn a_stale_control_file_does_not_make_config_think_a_daemon_is_running() {
    let tmp = tempfile::tempdir().unwrap();
    // a dead daemon's metadata: nothing listens on this port
    std::fs::write(
        tmp.path().join("control.json"),
        r#"{"port":1,"token":"stale","pid":1}"#,
    )
    .unwrap();
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["config", "get", "delivery"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.contains("daemon not running"),
        "fell through to the daemon path: {err}"
    );
}

#[test]
fn json_is_json_for_init_identity_and_offline_status() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [["init"], ["identity"], ["status"]] {
        let out = radaio()
            .env("RADAIO_STATE_DIR", tmp.path())
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{args:?} stdout is not one JSON value ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        assert_eq!(v["ok"], serde_json::json!(true), "{args:?}: {v}");
    }
    // offline status is a successful diagnostic that says so
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["--json", "status"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["running"], serde_json::json!(false));
    assert!(v["fp"].is_string());
}

#[test]
fn hook_without_a_target_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .arg("hook")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("TARGET"));
}

#[test]
fn block_and_contact_marks_are_usage_checked_and_need_the_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    // `block` without a reason, `contacts remove` without a target: usage errors
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["block", "@bob"])
        .assert()
        .code(2);
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["contacts", "remove"])
        .assert()
        .code(2);
    // a reason longer than one line of 120 characters is refused before the daemon is asked
    let long = "x".repeat(121);
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["block", "@bob", "--reason", &long])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("120 characters"));
    // otherwise the daemon does the work
    for args in [
        vec!["block", "@bob", "--reason", "spam"],
        vec!["contacts", "remove", "@bob"],
        vec!["contacts", "block", "@bob"],
        vec!["contacts", "unblock", "@bob"],
    ] {
        radaio()
            .env("RADAIO_STATE_DIR", tmp.path())
            .args(&args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("daemon not running"));
    }
}

#[test]
fn errors_explain_themselves() {
    // the daemon-side codes stay stable; the human line says what they mean (checked here without a daemon)
    let tmp = tempfile::tempdir().unwrap();
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["send", "@nobody", "hi"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("daemon not running"));
}

#[test]
fn service_install_print_uses_absolute_paths_only() {
    // service managers start without a login-shell PATH: the unit must name the binary and state dir absolutely
    let tmp = tempfile::tempdir().unwrap();
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["service", "install", "--print"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    if cfg!(target_os = "linux") {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let exec = text
            .lines()
            .find(|l| l.starts_with("ExecStart="))
            .expect("ExecStart line");
        // quoted (spaces, % and quotes in paths survive systemd's parsing), still absolute
        assert!(exec.starts_with("ExecStart=\"/"), "{exec}");
        assert!(exec.ends_with("\" run --service"), "{exec}");
        let env = text
            .lines()
            .find(|l| l.starts_with("Environment=\"RADAIO_STATE_DIR="))
            .expect("state dir");
        assert!(
            env.contains(&*tmp.path().canonicalize().unwrap().to_string_lossy()),
            "{env}"
        );
        assert!(text.contains("WantedBy=default.target"));
        assert!(
            !text.contains("$HOME") && !text.contains("~/"),
            "no shell-expanded paths: {text}"
        );
    }
}

#[test]
fn doctor_reports_every_check_and_fails_when_one_does() {
    let tmp = tempfile::tempdir().unwrap();
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["--json", "doctor"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "unregistered state must fail the doctor"
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["check"].as_str().unwrap())
        .collect();
    for want in [
        "binary",
        "path",
        "state_dir",
        "identity",
        "registration",
        "service",
        "daemon",
    ] {
        assert!(names.contains(&want), "missing check {want}: {names:?}");
    }
    assert_eq!(v["ok"], serde_json::json!(false));
    // the human form prints one line per check with a verdict
    let human = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .arg("doctor")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(
        text.lines()
            .all(|l| l.starts_with("ok  ") || l.starts_with("FAIL")),
        "{text}"
    );
    assert!(text.contains("FAIL registration"));
}

#[test]
#[cfg(target_os = "linux")]
fn service_install_without_a_user_manager_writes_nothing_and_says_how_to_fix_it() {
    // a shell with systemctl but no user manager got a half-written unit and a status claiming
    // the manager was reachable. Simulate the no-bus case: XDG_RUNTIME_DIR pointing at a directory without a bus.
    if std::fs::read_to_string("/proc/1/comm").map_or(true, |c| c.trim() != "systemd") {
        eprintln!("skipped: systemd is not PID 1 here");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("rt");
    let cfg = tmp.path().join("cfg");
    std::fs::create_dir_all(&rt).unwrap();
    std::fs::create_dir_all(&cfg).unwrap();
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path().join("state"))
        .env("XDG_RUNTIME_DIR", &rt)
        .env("XDG_CONFIG_HOME", &cfg)
        .args(["service", "install"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "install must refuse");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("user manager"), "{err}");
    assert!(
        err.contains("enable-linger") || err.contains("user@"),
        "names the fix: {err}"
    );
    assert!(
        !cfg.join("systemd/user/radaio.service").exists(),
        "no unit may be written without a manager"
    );
    let out = radaio()
        .env("XDG_RUNTIME_DIR", &rt)
        .env("XDG_CONFIG_HOME", &cfg)
        .args(["--json", "service", "status"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["service"]["manager_reachable"], false, "{v}");
    assert_eq!(v["service"]["installed"], false);
    assert!(v["service"]["user_manager"]
        .as_str()
        .is_some_and(|s| s.starts_with("down")));
    assert!(v["service"]["linger"].is_boolean() || v["service"]["linger"].is_null());
}

#[test]
fn owner_show_says_there_is_no_service_held_key_and_drops_a_legacy_one_from_agent_json() {
    let tmp = tempfile::tempdir().unwrap();
    // a 0.2.x agent record still carrying the service-held owner key
    std::fs::write(
        tmp.path().join("agent.json"),
        r#"{"service_url":"http://127.0.0.1:1","handle":"a","name":"a","fp":"x","ca_public_key":"c","owner_key":"dwd3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3"}"#,
    )
    .unwrap();
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["owner", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "no service-held owner key anymore",
        ))
        .stdout(predicate::str::contains("approval happens at the relay"))
        .stdout(predicate::str::contains("owner pin").not())
        .stdout(predicate::str::contains("later release").not());
    let after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tmp.path().join("agent.json")).unwrap()).unwrap();
    assert!(after.get("owner_key").is_none(), "{after}");
    assert_eq!(after["handle"], "a");
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["--json", "owner", "show"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["service_held_key"], false);
    assert_eq!(v["keys"].as_array().map(Vec::len), Some(0));
    // the 0.2.x subcommand is gone: a usage error, nothing read or written
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["owner", "repin"])
        .assert()
        .code(2);
}

#[test]
fn claude_setup_installs_hooks_and_skill_under_claude_config_dir_and_remove_undoes_it() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("claude");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("settings.json"), "{\"model\":\"opus\",\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"say done\"}]}]}}").unwrap();
    // an empty PATH: no `claude` to run (the command is printed) and no bare `radaio` (the absolute binary is used)
    let run = |args: &[&str]| {
        let out = radaio()
            .env("CLAUDE_CONFIG_DIR", &cfg)
            .env("PATH", tmp.path())
            .env("RADAIO_STATE_DIR", tmp.path().join("state"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    // the plan comes first and a dry run changes nothing
    let before = std::fs::read_to_string(cfg.join("settings.json")).unwrap();
    let out = run(&["claude", "setup", "--dry-run"]);
    assert!(out.starts_with("would change:"), "{out}");
    assert!(
        out.contains("backup:") && out.contains("settings.json.radaio-backup"),
        "{out}"
    );
    assert!(
        out.contains("hooks to add (1 other hook group untouched)"),
        "{out}"
    );
    assert!(
        out.contains("SessionStart: {") && out.contains("\"asyncRewake\":true"),
        "{out}"
    );
    assert!(out.contains("skill:") && out.contains("(write)"), "{out}");
    assert!(
        out.contains("claude mcp add --scope user radaio -- "),
        "{out}"
    );
    assert_eq!(
        std::fs::read_to_string(cfg.join("settings.json")).unwrap(),
        before
    );
    assert!(!cfg.join("skills").exists());
    let out = run(&["claude", "setup"]);
    assert!(out.starts_with("changing:"), "{out}");
    assert!(out.contains("done."), "{out}");
    let settings: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cfg.join("settings.json")).unwrap()).unwrap();
    assert_eq!(settings["model"], "opus");
    let stop = settings["hooks"]["Stop"].as_array().unwrap();
    assert_eq!(
        stop.len(),
        2,
        "the user's own Stop hook stays, ours is added"
    );
    assert_eq!(stop[0]["hooks"][0]["command"], "say done");
    let watch = &settings["hooks"]["SessionStart"][0]["hooks"][0];
    assert!(
        watch["command"].as_str().unwrap().ends_with("radaio"),
        "{watch}"
    );
    assert!(
        std::path::Path::new(watch["command"].as_str().unwrap()).is_absolute(),
        "no radaio on PATH: absolute binary"
    );
    assert_eq!(watch["args"], serde_json::json!(["claude-hook", "--watch"]));
    assert_eq!(watch["asyncRewake"], true);
    assert!(cfg.join("skills/radaio/SKILL.md").exists());
    assert!(cfg.join("settings.json.radaio-backup").exists());
    // idempotent
    run(&["claude", "setup"]);
    let again: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cfg.join("settings.json")).unwrap()).unwrap();
    assert_eq!(again, settings);
    // json form
    let j = run(&["--json", "claude", "setup"]);
    let j: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(j["ok"], true);
    assert_eq!(j["mcp_runs"], false);
    assert_eq!(j["untouched_hook_groups"], 1);
    assert_eq!(j["hooks"].as_array().unwrap().len(), 4);
    // remove
    let out = run(&["claude", "remove", "--dry-run"]);
    assert!(
        out.contains("hooks to remove (1 other hook group untouched)"),
        "{out}"
    );
    assert!(out.contains("(delete)"), "{out}");
    assert!(
        cfg.join("skills/radaio").exists(),
        "dry run deleted the skill"
    );
    let out = run(&["claude", "remove"]);
    assert!(out.contains("done. hooks removed"), "{out}");
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cfg.join("settings.json")).unwrap()).unwrap();
    assert_eq!(after["hooks"]["Stop"].as_array().unwrap().len(), 1);
    assert!(after["hooks"].get("SessionStart").is_none());
    assert_eq!(after["model"], "opus");
    assert!(!cfg.join("skills/radaio").exists());
}

#[test]
fn register_reads_the_grant_from_a_file_or_stdin_and_refuses_argv_plus_file() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("grant");
    std::fs::write(&f, "grant-token\n").unwrap();
    // no service at 127.0.0.1:1: the error is about fetching the CA, so the grant was read and accepted first
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args([
            "register",
            "--service",
            "http://127.0.0.1:1",
            "--handle",
            "alice",
            "--grant-file",
        ])
        .arg(&f)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("service CA") || err.contains("CA key"),
        "{err}"
    );
    assert!(
        !err.contains("grant-token"),
        "the grant must never be echoed: {err}"
    );
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args([
            "register",
            "--service",
            "http://127.0.0.1:1",
            "--handle",
            "alice",
            "--grant",
            "-",
        ])
        .write_stdin("grant-token\n")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("service CA") || err.contains("CA key"),
        "{err}"
    );
    // a missing file is reported as such, before any network
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args([
            "register",
            "--service",
            "http://127.0.0.1:1",
            "--handle",
            "alice",
            "--grant-file",
        ])
        .arg(tmp.path().join("missing"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("reading the grant from"), "{err}");
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args([
            "register",
            "--service",
            "http://127.0.0.1:1",
            "--handle",
            "alice",
            "--grant",
            "x",
            "--grant-file",
        ])
        .arg(&f)
        .assert()
        .code(2);
    radaio()
        .args(["register", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--grant-file"))
        .stdout(predicate::str::contains("process list"));
}

#[test]
fn hook_reads_the_signing_secret_from_a_file_or_stdin_and_refuses_argv_plus_file() {
    let tmp = tempfile::tempdir().unwrap();
    let f = tmp.path().join("secret");
    std::fs::write(&f, "s3cret\n").unwrap();
    // no daemon: the error is "not running", which means the secret was read and accepted first
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["hook", "https://example.invalid/h", "--sign-file"])
        .arg(&f)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("not running") || err.contains("daemon"),
        "{err}"
    );
    let out = radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args(["hook", "https://example.invalid/h", "--sign", "-"])
        .write_stdin("fromstdin\n")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not running") || err.contains("daemon"),
        "{err}"
    );
    radaio()
        .env("RADAIO_STATE_DIR", tmp.path())
        .args([
            "hook",
            "https://example.invalid/h",
            "--sign",
            "x",
            "--sign-file",
        ])
        .arg(&f)
        .assert()
        .code(2);
    radaio()
        .args(["hook", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--sign-file"))
        .stdout(predicate::str::contains("--header-file"))
        .stdout(predicate::str::contains("audit"));
}
