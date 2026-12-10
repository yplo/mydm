#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab only: compliance results for the fictional fleet of lab-docs-seed.py, for the screenshots.

Posts `POST /device/v1/compliance/results` (contract §20) for the seeded Windows and Linux devices
with the device credentials lab-docs-seed.py saved in `fleet.json`, as an agent running the CIS
Level 1 templates would report them: the template's real rule IDs, most passing, a few devices
failing a handful of rules, so the Compliance page and the device pages have something to show.
No agent runs. Run after lab-docs-seed.py, with the same LAB and DEVICE_API:
    python server/deploy/lab-docs-compliance-seed.py
"""
import datetime
import json
import os
import sys
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LAB = os.environ.get("LAB") or next(
    (d for d in (os.path.join(ROOT, ".lab"), os.path.join(ROOT, "..", "mydm", ".lab")) if os.path.isfile(os.path.join(d, "fleet.json"))),
    os.path.join(ROOT, ".lab"),
)
DEV = os.environ.get("DEVICE_API", "http://127.0.0.1:8081/device/v1")
NOW = datetime.datetime.now(datetime.timezone.utc)

# Device -> (template, hours since the check, rule IDs that fail, rule IDs that could not be checked).
PLAN = {
    "FIN-LT-014": ("cis-windows11-l1", 3, [], []),
    "ENG-WS-022": ("cis-windows11-l1", 5, ["password-history", "lockout-threshold"], []),
    "SALES-LT-031": ("cis-windows11-l1", 26, ["password-history", "screen-saver-timeout", "smb-v1-client", "remote-desktop-off"], []),
    "HR-DT-008": ("cis-windows11-l1", 2, [], []),
    "LOBBY-KIOSK-01": ("cis-windows11-l1", 4, ["lockout-threshold"], []),
    "eng-build-03": ("cis-ubuntu-workstation-l1", 6, ["kmod-cramfs", "ssh-root-login"], []),
    "eng-lt-07": ("cis-ubuntu-workstation-l1", 1, [], []),
    "web-rocky-01": ("cis-rhel9-server-l1", 8, ["ssh-root-login"], ["auditd-enabled"]),
}


def post(url, body, bearer):
    r = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                               headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"})
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read() or b"{}")


def report(template, hours, failing, errors):
    t = json.load(open(os.path.join(ROOT, "schema", "templates", template + ".json"), encoding="utf-8"))
    setting = next(s for s in t["settings"] if s["type"].startswith("desktop.compliance_profile"))
    profile = setting["value"]["profile"]
    ids = {r["id"] for r in profile["rules"]}
    # Names in PLAN that the template doesn't have: fail its first rules instead, so the counts hold.
    fail = [r for r in failing if r in ids] or []
    spare = [r["id"] for r in profile["rules"] if r["id"] not in fail and r["id"] not in errors]
    fail += spare[: len(failing) - len(fail)]
    results, counts = [], {"pass": 0, "fail": 0, "error": 0, "exempt": 0, "not_applicable": 0, "unsupported": 0, "disabled": 0}
    for r in profile["rules"]:
        if r["id"] in fail:
            results.append({"rule_id": r["id"], "outcome": "fail", "actual": "not set"})
            counts["fail"] += 1
        elif r["id"] in errors:
            results.append({"rule_id": r["id"], "outcome": "error", "detail": "the check could not run"})
            counts["error"] += 1
        else:
            results.append({"rule_id": r["id"], "outcome": "pass"})
            counts["pass"] += 1
    scored = counts["pass"] + counts["fail"]
    score = counts["pass"] * 100 // scored if scored else None
    state = "non_compliant" if counts["fail"] else ("unknown" if counts["error"] else "compliant")
    checked = (NOW - datetime.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return setting.get("id", "cis"), {
        "profile_id": profile["id"], "profile_version": profile["version"], "checked_at": checked,
        "results": results, "counts": counts, "score": score, "state": state,
    }


def main():
    fleet = json.load(open(os.path.join(LAB, "fleet.json"), encoding="utf-8"))
    for host, (template, hours, failing, errors) in PLAN.items():
        if host not in fleet:
            print("skipped", host, "(not in fleet.json)")
            continue
        sid, rep = report(template, hours, failing, errors)
        post(DEV + "/compliance/results", {"setting_id": sid, "report": rep}, fleet[host]["credential"])
        print(f"{host}: {template} {rep['state']} {rep['score']} %")


if __name__ == "__main__":
    sys.exit(main())
