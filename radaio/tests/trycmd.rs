//! Snapshot tests of the CLI's text: every `--help`, `--version`, the usage errors and the empty-directory reports
//! (RUST-REVIEW F8). The expected output lives beside each case in `tests/cmd/`; `TRYCMD=overwrite cargo test
//! --test trycmd` accepts an intentional change, which then belongs in CHANGELOG.md.
#[test]
fn cli_text_is_pinned() {
    trycmd::TestCases::new()
        .env("NO_COLOR", "1")
        .case("tests/cmd/*.toml");
}
