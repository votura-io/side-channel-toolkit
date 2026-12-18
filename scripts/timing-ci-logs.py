#!/usr/bin/env python3
"""Reads the statistics of the timing self-test out of the logs of CI's runs since a date, through
GitHub's API with the `gh` command, and prints how often the clean tests and the controls flagged
on each runner (docs/timing.md, "What CI's logs show").

    scripts/timing-ci-logs.py SINCE [CACHE]

SINCE is a date like 2026-12-03. CACHE (target/timing-ci-logs) keeps the logs, which GitHub keeps
for 90 days, and timing-lines.jsonl, one line of the self-test each.
"""

import collections
import json
import os
import re
import subprocess
import sys

REPO = "votura-io/side-channel-toolkit"
RUNNERS = ("timing (ubuntu-latest)", "timing (ubuntu-24.04-arm)", "timing (macos-latest)",
           "timing (windows-latest)")
LINE = re.compile(
    r"^(?P<verdict>\S+)\s+(?P<kind>clean|control|leaky)\s+(?P<target>.*?): (?P<result>[^,]*), "
    r"largest \|t\| (?P<t>[0-9.]+) \((?P<order>[a-z]+) order, (?P<crop>uncropped|cropped at "
    r"[0-9.]+ %)\)(?:, (?P<n0>\d+) \+ (?P<n1>\d+) measurements of (?P<calls>\d+) calls)?")
BACK_END = re.compile(r"timing_selftest: clock (?P<clock>.*?), DIT (?P<dit>.*?), back end of ct "
                      r"(?P<backend>\w+)")
STAMP = re.compile(r"^\S+Z ")


def gh(*args):
    """The output of `gh`, tried twice, since GitHub's API now and then answers with an error."""
    try:
        return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout
    except subprocess.CalledProcessError:
        return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout


def collect(since, cache):
    runs, page = [], 1
    while True:
        data = json.loads(gh("api", f"repos/{REPO}/actions/workflows/ci.yml/runs?per_page=100"
                                    f"&page={page}&created=>={since}"))
        if not data.get("workflow_runs"):
            break
        runs += data["workflow_runs"]
        page += 1
    rows = []
    for run in runs:
        try:
            jobs = json.loads(gh("api", f"repos/{REPO}/actions/runs/{run['id']}/attempts/"
                                        f"{run['run_attempt']}/jobs?per_page=100"))["jobs"]
        except subprocess.CalledProcessError:
            print(f"skipped run {run['id']}: no list of its jobs", file=sys.stderr)
            continue
        for job in jobs:
            if not job["name"].startswith("timing"):
                continue
            path = os.path.join(cache, f"{job['id']}.log")
            if not os.path.exists(path):
                try:
                    text = gh("api", "--allow-escape-sequences",
                              f"repos/{REPO}/actions/jobs/{job['id']}/logs")
                except subprocess.CalledProcessError:
                    print(f"skipped job {job['id']}: no log", file=sys.stderr)
                    continue
                with open(path, "w") as f:
                    f.write(text)
            backend = None
            for raw in open(path, errors="replace"):
                line = STAMP.sub("", raw.rstrip("\n"))
                m = BACK_END.search(line)
                if m:
                    backend = m.group("backend")
                    continue
                m = LINE.match(line)
                if m:
                    rows.append({"run": run["id"], "sha": run["head_sha"][:7],
                                 "date": run["created_at"], "job": job["name"],
                                 "backend": backend, "verdict": m.group("verdict"),
                                 "kind": m.group("kind"), "target": m.group("target"),
                                 "t": float(m.group("t")), "order": m.group("order"),
                                 "crop": m.group("crop"),
                                 "calls": int(m.group("calls")) if m.group("calls") else None})
    with open(os.path.join(cache, "timing-lines.jsonl"), "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return rows


def main():
    since = sys.argv[1]
    cache = sys.argv[2] if len(sys.argv) > 2 else "target/timing-ci-logs"
    os.makedirs(cache, exist_ok=True)
    rows = [r for r in collect(since, cache) if r["job"] in RUNNERS]
    tests = [r for r in rows if r["kind"] in ("clean", "control")]
    print(f"{len(set(r['run'] for r in rows))} runs, {len(tests)} clean tests and controls, "
          f"{sum(r['t'] > 4.5 for r in tests)} flagged")
    for r in sorted((r for r in tests if r["t"] > 4.5), key=lambda r: r["date"]):
        print(f"  {r['date'][:10]} {r['sha']} {r['job'][8:-1]} {r['backend']} {r['kind']} "
              f"{r['target']}: |t| {r['t']} ({r['order']} order, {r['crop']})")
    by_runner = collections.defaultdict(list)
    for r in tests:
        by_runner[(r["job"][8:-1], r["backend"])].append(r["t"])
    for (runner, backend), ts in sorted(by_runner.items()):
        print(f"  {runner} {backend}: {len(ts)} tests, largest |t| {max(ts):.2f}")


if __name__ == "__main__":
    main()
