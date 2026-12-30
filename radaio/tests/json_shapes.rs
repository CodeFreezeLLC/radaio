//! The `--json` shapes are a contract for scripts and MCP clients: pinned with insta, machine-specific values
//! redacted. `INSTA_UPDATE=always cargo test --test json_shapes` accepts an intentional change.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test support code")]
use assert_cmd::Command;
use serde_json::Value;

fn radaio(dir: &std::path::Path) -> Command {
    let mut c = Command::cargo_bin("radaio").unwrap();
    c.env_remove("PIPE_STATE_DIR")
        .env("RADAIO_STATE_DIR", dir)
        .env("NO_COLOR", "1");
    c
}

fn json(out: &std::process::Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("stdout is one JSON document")
}

#[test]
fn status_on_an_empty_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let v = json(
        &radaio(tmp.path())
            .args(["status", "--json"])
            .output()
            .unwrap(),
    );
    insta::assert_json_snapshot!(v, { ".state_dir" => "[state_dir]" });
}

#[test]
fn doctor_on_an_empty_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let mut v = json(
        &radaio(tmp.path())
            .args(["doctor", "--json"])
            .output()
            .unwrap(),
    );
    // lingering is a systemd notion: the check exists on Linux only, so it is asserted here and left out of the snapshot
    let checks = v["checks"].as_array_mut().unwrap();
    let before = checks.len();
    checks.retain(|c| c["check"] != "linger");
    assert_eq!(
        before - checks.len(),
        usize::from(cfg!(target_os = "linux"))
    );
    // the verdict of each check depends on the machine (PATH, a service unit); the shape and the check names do not
    insta::assert_json_snapshot!(v, { ".checks[].detail" => "[detail]", ".checks[].ok" => "[bool]", ".ok" => "[bool]" });
}

#[test]
fn init_and_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let v = json(
        &radaio(tmp.path())
            .args(["init", "--json"])
            .output()
            .unwrap(),
    );
    insta::assert_json_snapshot!("init", v, { ".fp" => "[fingerprint]", ".fingerprint" => "[fingerprint]", ".safety_number" => "[safety_number]", ".state_dir" => "[state_dir]", ".created" => "[bool]" });
    let v = json(
        &radaio(tmp.path())
            .args(["identity", "--json"])
            .output()
            .unwrap(),
    );
    insta::assert_json_snapshot!("identity", v, { ".fp" => "[fingerprint]", ".fingerprint" => "[fingerprint]", ".safety_number" => "[safety_number]", ".state_dir" => "[state_dir]" });
}
