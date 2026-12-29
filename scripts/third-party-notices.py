#!/usr/bin/env python3
"""Write THIRD-PARTY-NOTICES.md for the endpoint release archives (2026-12-22).

Every crate the shipped binaries are built from (normal and build dependencies of the workspace on the four
release targets, no dev-only dependencies and nothing that exists only for other platforms), with its version, license expression and repository, followed by every distinct license text
found next to those crates' manifests (deduplicated by content; the crates each text applies to are listed above
it). Run from the endpoint directory with the same lockfile the release is built from:

    python3 scripts/third-party-notices.py > THIRD-PARTY-NOTICES.md

cargo-dist puts the file into every archive (dist-workspace.toml `include`). Regenerate it whenever Cargo.lock
changes; `scripts/release-build.sh` runs it.
"""
import hashlib
import json
import os
import subprocess
import sys

# the targets the archives are built for (scripts/release-build.sh); a crate that only exists for another platform
# (Windows, wasm, UEFI) is in Cargo.lock but in none of our binaries, so it is not listed (review 2026-12-22)
TARGETS = [
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
]

seen, pk, ws = set(), {}, set()
for target in TARGETS:
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
            check=True,
            capture_output=True,
        ).stdout
    )
    ws |= set(meta["workspace_members"])
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    pk.update({p["id"]: p for p in meta["packages"]})
    stack = list(meta["workspace_members"])
    while stack:
        i = stack.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if all(k.get("kind") == "dev" for k in d["dep_kinds"]):
                continue
            stack.append(d["pkg"])

pkgs = sorted((pk[i] for i in seen if i not in ws), key=lambda p: (p["name"], p["version"]))

texts = {}  # sha -> (text, [crates])
rows = []
for p in pkgs:
    d = os.path.dirname(p["manifest_path"])
    files = sorted(
        f for f in (os.listdir(d) if os.path.isdir(d) else [])
        if f.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")) and os.path.isfile(os.path.join(d, f))
    )
    shas = []
    for f in files:
        with open(os.path.join(d, f), "rb") as fh:
            raw = fh.read()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
        text = text.replace("\r\n", "\n").strip() + "\n"
        sha = hashlib.sha256(text.encode()).hexdigest()[:12]
        texts.setdefault(sha, (f, text, []))[2].append(f"{p['name']} {p['version']}")
        shas.append((f, sha))
    rows.append((p["name"], p["version"], p.get("license") or "(see repository)", p.get("repository") or "", shas))

out = []
out.append("# Third-party notices\n")
out.append(
    "The radaio endpoint binaries are built from the Rust crates below. Each is used under the license its authors chose; "
    "the license texts follow the list, each printed once with the crates it covers. radaio itself is Apache-2.0 (see LICENSE and NOTICE).\n"
)
out.append(f"\n{len(pkgs)} crates.\n\n## Crates\n\n| Crate | Version | License | Source | License text |\n|---|---|---|---|---|\n")
for name, ver, lic, repo, shas in rows:
    refs = ", ".join(f"[{f}](#text-{sha})" for f, sha in shas) or "(no license file in the crate; see the expression)"
    out.append(f"| {name} | {ver} | {lic} | {repo} | {refs} |\n")
out.append("\n## License texts\n")
for sha, (fname, text, crates) in sorted(texts.items(), key=lambda kv: (kv[1][0], kv[0])):
    out.append(f"\n### {fname} <a id=\"text-{sha}\"></a>\n\nApplies to: {', '.join(crates)}\n\n```\n{text}```\n")
sys.stdout.write("".join(out))
