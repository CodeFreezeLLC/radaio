# Fuzzing the wire parsers

`cargo-fuzz` (libFuzzer, nightly) over `radaio-core`, the one place untrusted bytes are parsed:

| target | what it feeds | invariant |
|---|---|---|
| `header_parse` | arbitrary bytes → `Header::parse` | parse or None; a parsed header round-trips through `to_bytes` |
| `envelope_open` | arbitrary JSON → `Envelope` → `open` with fixed keys | always a clean `OpenError`; a success would be a forgery |
| `tokens` | arbitrary text → `verify_cert`, `verify_contact`, `verify_invite`, `verify_opproof` | always refused (no signature by the expected keys exists) |
| `requests` | arbitrary JSON → `SignedRequest` → `verify_register`, `verify_certreq` | always refused |
| `body_parse` | arbitrary bytes → `parse_body` (text, delivered, read, rekey, rekey_ack) | parse within the documented bounds or None |

```sh
rustup toolchain install nightly && cargo +nightly install cargo-fuzz
scripts/fuzz.sh            # every target, 5 minutes each (FUZZ_SECONDS to change), corpus at FUZZ_CORPUS_DIR, then cmin
scripts/fuzz.sh tokens 60  # one target, one minute
```

The repo keeps only a hand-picked seed set per target under `seeds/<target>/` (one of each body type, each token
kind, both request kinds, an envelope shape, a few headers; well under 1 MB). The working corpora, minimized with
`cargo fuzz cmin` after each run, live outside the repo, in the operator's corpus directory, one per target
(`FUZZ_CORPUS_DIR` overrides); a fresh corpus directory is seeded from `seeds/`. They are not committed: 17 MB and
~4000 files would bloat every clone and the public single-commit export. A crash lands in `artifacts/<target>/`; the rule is: reproduce it with
`cargo +nightly fuzz run <target> artifacts/<target>/<file>`, turn the input into a unit test in `radaio-core`, fix,
and only then delete the artifact. The daemon's MCP stdio server and the hosted MCP server take JSON-RPC through
`serde_json`/`Jason` plus index-only access; the hosted side has an adversarial-shape test
(`service/test/pipe/mcp_robustness_test.exs`), the daemon side is not fuzzed separately (noted, not done).
