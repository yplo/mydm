#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Runs what `cargo test` runs, several test programs at a time.

`cargo test` starts one test program after another, and many of ours have only a few tests, so most of
the processors wait. This builds with the same command, runs every test program cargo names, each in its
package's folder as cargo does, and then the documentation tests. Nothing is left out: it fails when a
program fails, ends early or prints no result, and goes on to the end, so one run shows every failure.

    cd server && python3 ../scripts/run-tests.py [--side N] [cargo test options, e.g. -p mdm-core --locked -j2]

`--side` is how many programs run together (default 3). The tests inside a program still run on several
threads: RUST_TEST_THREADS, or 2 when it isn't set, since every thread of a database test holds locks and
connections of the one PostgreSQL (AGENTS.md "Build limits").
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

RESULT = re.compile(r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", re.M)


def programs(options):
    """Builds, and returns (name, program, folder) of every test program."""
    build = ["cargo", "test", "--no-run", "--message-format=json-render-diagnostics", *options]
    done = subprocess.run(build, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    if done.returncode != 0:
        sys.exit(done.returncode)
    found = []
    for line in done.stdout.splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if item.get("reason") == "compiler-artifact" and item["profile"]["test"] and item.get("executable"):
            folder = os.path.dirname(item["manifest_path"])
            found.append((f"{os.path.basename(folder)}: {item['target']['name']}", item["executable"], folder))
    return found


def documentation_tests(options, done):
    """Runs the same `cargo test` again, so that nothing is compiled anew (`--doc` alone picks other
    features), and has cargo start each program through this script, which skips only those in `done`."""
    with tempfile.TemporaryDirectory() as folder:
        already = os.path.join(folder, "already-run.json")
        with open(already, "w", encoding="utf-8") as file:
            json.dump([path for _, path, _ in done], file)
        runner = json.dumps([sys.executable, os.path.abspath(__file__), "--unless-in", already])
        return subprocess.run(["cargo", "--config", f"target.'cfg(all())'.runner = {runner}", "test", "--no-fail-fast", *options]).returncode


def unless_in(already, command):
    """What cargo calls for each program it starts: nothing for one that has run, else the program."""
    with open(already, encoding="utf-8") as file:
        if len(command) == 1 and os.path.realpath(command[0]) in map(os.path.realpath, json.load(file)):
            return 0
    return subprocess.run(command).returncode


def run(program):
    name, path, folder = program
    env = dict(os.environ, CARGO_MANIFEST_DIR=folder)
    env.setdefault("RUST_TEST_THREADS", "2")
    start = time.monotonic()
    done = subprocess.run([path], cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    result = RESULT.search(done.stdout)
    good = done.returncode == 0 and result is not None and result[1] == "ok"
    return name, good, done.returncode, done.stdout, result, time.monotonic() - start


def main():
    if sys.argv[1:2] == ["--unless-in"]:
        sys.exit(unless_in(sys.argv[2], sys.argv[3:]))
    options = sys.argv[1:]
    side = 3
    if options[:1] == ["--side"]:
        side, options = int(options[1]), options[2:]
    if "--" in options or side < 1:
        sys.exit("run-tests.py takes cargo's options only, and --side of at least 1")
    todo = programs(options)
    if not todo:
        sys.exit("no test program was built")
    print(f"{len(todo)} test programs, {side} at a time", flush=True)
    start, passed, ignored, bad, times = time.monotonic(), 0, 0, [], []
    with ThreadPoolExecutor(side) as pool:
        for job in as_completed([pool.submit(run, program) for program in todo]):
            name, good, code, output, result, seconds = job.result()
            print(f"\n     Running {name} ({seconds:.1f} s)\n{output.strip()}", flush=True)
            passed += int(result[2]) if result else 0
            ignored += int(result[4]) if result else 0
            times.append((seconds, name))
            if not good:
                bad.append(f"{name} (exit code {code}{'' if result else ', no result'})")
    print(f"\n{len(todo)} test programs in {time.monotonic() - start:.0f} s: {passed} tests passed, {ignored} ignored")
    print("slowest: " + ", ".join(f"{name} {seconds:.0f} s" for seconds, name in sorted(times, reverse=True)[:8]), flush=True)
    documentation = documentation_tests(options, todo)
    if bad:
        print("failed: " + "; ".join(sorted(bad)))
    sys.exit(1 if bad else documentation)


if __name__ == "__main__":
    main()
