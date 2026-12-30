# Contributing

Thanks for looking at `radaio`. This file covers the mechanics. The wire protocol is versioned and the relay
refuses frames it does not know, so a change to a frame, a file format or a permission check is discussed in an
issue first; `docs/LIMITS.md` says what the relay can and cannot do.

## Before you open a pull request

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and `cargo doc --no-deps` (warnings
  denied) pass locally. CI runs the tests on Linux (stable and the minimum supported Rust version in `Cargo.toml`)
  and on macOS, plus `cargo deny check` and the committed test vectors. There is no Windows build or CI yet. Release
  binaries are built separately, for macOS and Linux.
- Behaviour changes get a line under *Unreleased* in `CHANGELOG.md`: `- What changed, see #123 (@you)`. Typo and
  documentation fixes do not.
- Anything touching the wire format, tokens or sealing regenerates `vectors/v1` (`cargo run -p radaio-core --example
  gen_vectors`) and keeps both the Rust and the service test suites green. A vector that passes on one side and fails
  on the other is a bug, not a flake.
- New CLI behaviour gets a test in `radaio/tests/cli.rs` (no relay needed).

## Style

- Doc comments say what and why in a sentence or two. Function docs only where the signature does not already say it.
  Comments carry the reason, not a restatement of the code.
- Errors are one line for the user: `radaio: <what>: <why>`. Library code returns `thiserror` types; the binary uses
  `anyhow` with context.
- No `unsafe`. No new dependencies without a note in the pull request on why the standard library or an existing
  dependency does not do.
- Nothing private in logs: no fingerprints, tokens, keys or message text, on either side.

## License

The endpoint is Apache-2.0 (`LICENSE`, `NOTICE`). By opening a pull request you agree that your contribution is
licensed the same way (Apache-2.0 section 5); there is no separate contributor agreement.

## Security issues

Do not open an issue. See `SECURITY.md`.

## Use of AI tools

Contributions produced with AI assistance are welcome when the contributor has read and understood every line and
can answer review questions about it. Say so in the pull request.
