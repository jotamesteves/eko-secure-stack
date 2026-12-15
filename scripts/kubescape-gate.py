#!/usr/bin/env python3
"""Severity gate over a kubescape JSON report that honours scoped exceptions.

kubescape 4.x marks excepted resources as `failed` + subStatus `w/exceptions`,
but `--severity-threshold` still counts them. This gate fails if any control with
severity HIGH or above (scoreFactor >= 7) has a failed resource that is NOT covered
by an exception in .kubescape/exceptions.json.

    scripts/kubescape-gate.py reports/kubescape-live.json
"""
import json
import sys

HIGH = 7.0  # kubescape: 7-8 high, 9-10 critical

with open(sys.argv[1], encoding="utf-8") as f:
    report = json.load(f)

controls = report.get("summaryDetails", {}).get("controls", {})
blocking, excepted = [], []
for res in report.get("results", []):
    for ctl in res.get("controls", []):
        status = ctl.get("status", {})
        if status.get("status") != "failed":
            continue
        cid = ctl.get("controlID", "")
        score = float(controls.get(cid, {}).get("scoreFactor", 0))
        if score < HIGH:
            continue
        row = f"{cid} {ctl.get('name', '')} (score {score:g}) -> {res.get('resourceID', '')}"
        (excepted if status.get("subStatus") == "w/exceptions" else blocking).append(row)

for row in excepted:
    print(f"  EXCEPTED  {row}")
for row in blocking:
    print(f"  FAIL      {row}")
print(f"== {len(blocking)} hallazgos HIGH/CRITICAL sin excepción, {len(excepted)} con excepción justificada")
sys.exit(1 if blocking else 0)
