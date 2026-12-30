#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Which Rust workspace packages a change touches, for CI to check and test only those.

Prints the cargo package selection for `cargo clippy` / `cargo test`:

- `--workspace` when everything must run: no usable base commit (tags, scheduled or manual
  pipelines, a shallow clone that lacks it), or a shared input changed (the workspace manifest,
  Cargo.lock, .cargo/, a CI file, this script);
- `-p a -p b ...`: the packages whose files changed, the packages that read the changed `schema/`
  folders, the packages that embed a
  changed root file (`EMBEDDED`), and every workspace package that depends on any of them
  (directly or not, including dev-dependencies, since their tests use it);
- nothing (empty output) when no Rust input changed.

    python3 scripts/ci-affected.py [BASE]   # BASE: commit to diff against; default from the CI
                                            # (CI_MERGE_REQUEST_DIFF_BASE_SHA, CI_COMMIT_BEFORE_SHA,
                                            # GITHUB_BASE_SHA / GITHUB_BEFORE)
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "server"

# Inputs every package reads: any change runs the whole workspace.
GLOBAL = (
    "server/Cargo.toml",
    "server/Cargo.lock",
    "server/.cargo/",
    "server/rust-toolchain",
    ".gitlab-ci.yml",
    ".github/workflows/",
    "scripts/ci-affected.py",
    "scripts/run-tests.py",
)

# schema/ folders and the packages that embed or test them (the rest of schema/ runs everything).
SCHEMA = {
    "settings": ["mdm-core", "mdm-api", "mdm-device"],
    "helm": ["mdm-core"],
    "templates": ["mdm-api", "mdm-admx"],
    "app-families": ["mdm-api"],
    "app-icons": ["mdm-core"],
    "app-logos": ["mdm-app-logos"],
    "app-templates": ["mdm-api"],
    "test-vectors": ["mdm-core"],
    "inventory": ["mdm-core"],
    "scap": ["mdm-core"],
    "feeds": ["mdm-feeds"],
    "drivers": ["mdm-feeds"],
    "firmware": ["mdm-feeds"],
    "openapi": ["mdm-api", "mdm-device"],
    "user-sync": ["mdm-core", "mdm-api"],
    "demo": ["mdm-api"],
    "agents": ["mdm-core", "mdm-keytool"],
}

# Files outside the workspace that packages embed (include_str!), and the packages that do.
EMBEDDED = {
    "NOTICE": ["mdm-agent", "mdmctl"],
    "docs/UPGRADING.md": ["mdm-api"],
}

NO_BASE = {"", "0" * 40}


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def base_commit(argv):
    if len(argv) > 1:
        return argv[1]
    if os.environ.get("CI_COMMIT_TAG") or os.environ.get("GITHUB_REF", "").startswith("refs/tags/"):
        return ""
    for var in ("CI_MERGE_REQUEST_DIFF_BASE_SHA", "CI_COMMIT_BEFORE_SHA", "GITHUB_BASE_SHA", "GITHUB_BEFORE"):
        v = os.environ.get(var, "")
        if v not in NO_BASE:
            return v
    return ""


def changed_files(base):
    """Files changed since `base`, or None when the base can't be used."""
    if base in NO_BASE or git("cat-file", "-e", f"{base}^{{commit}}").returncode != 0:
        return None
    r = git("diff", "--name-only", f"{base}...HEAD")
    if r.returncode != 0:
        r = git("diff", "--name-only", base, "HEAD")
        if r.returncode != 0:
            return None
    return [f for f in r.stdout.splitlines() if f]


def workspace():
    """Workspace packages: name -> (directory relative to ROOT, workspace dependencies)."""
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=SERVER, capture_output=True, text=True, check=True).stdout)
    names = {p["name"] for p in meta["packages"]}
    out = {}
    for p in meta["packages"]:
        d = Path(p["manifest_path"]).resolve().parent.relative_to(ROOT).as_posix()
        out[p["name"]] = (d, {x["name"] for x in p["dependencies"] if x["name"] in names})
    return out


def select(files, pkgs):
    """The packages to check for `files`; None means the whole workspace."""
    hit = set()
    by_dir = sorted(((d, n) for n, (d, _) in pkgs.items()), key=lambda x: -len(x[0]))
    for f in files:
        if any(f == g or (g.endswith("/") and f.startswith(g)) for g in GLOBAL):
            return None
        if f in EMBEDDED:
            hit.update(EMBEDDED[f])
            continue
        if f.startswith("schema/"):
            sub = f.split("/")[1] if f.count("/") >= 1 else ""
            if sub not in SCHEMA:
                return None
            hit.update(SCHEMA[sub])
            continue
        for d, n in by_dir:
            if f.startswith(d + "/"):
                hit.add(n)
                break
    # Everything that depends on a hit package (its tests build against it).
    users = {n: set() for n in pkgs}
    for n, (_, deps) in pkgs.items():
        for dep in deps:
            users[dep].add(n)
    todo, seen = list(hit), set(hit)
    while todo:
        for u in users.get(todo.pop(), ()):
            if u not in seen:
                seen.add(u)
                todo.append(u)
    return seen


def main():
    files = changed_files(base_commit(sys.argv))
    if files is None:
        print("--workspace")
        return
    pkgs = workspace()
    sel = select(files, pkgs)
    if sel is None or sel == set(pkgs):
        print("--workspace")
    elif sel:
        print(" ".join(f"-p {n}" for n in sorted(sel)))
    sys.stderr.write(f"ci-affected: {len(files)} changed files -> "
                     f"{'all' if sel is None else len(sel)} of {len(pkgs)} packages\n")


if __name__ == "__main__":
    main()
