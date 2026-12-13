#!/usr/bin/env python3
"""Check the reviewed SACL inventory against a local hayabusa-rules checkout.

Requires Python 3 and PyYAML on the maintainer machine only. This tool is
read-only. Review changed path conditions and access masks before accepting
a new fingerprint. Never infer or deploy a SACL from a rule automatically.
"""
import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import yaml

CONFIG = Path(__file__).resolve().parents[1] / "config"
EVENTS = {"4656", "4657", "4658", "4659", "4660", "4663", "4670"}
CANDIDATE = re.compile(rb"\b(?:465[6-9]|466[03]|4670)\b")


def fields(node, name):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == name:
                for item in value if isinstance(value, list) else [value]:
                    yield str(item)
            else:
                yield from fields(value, name)
    elif isinstance(node, list):
        for child in node:
            yield from fields(child, name)


def source_rules(root):
    """Include deprecated and unsupported rules so changes remain visible."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    rules = {}
    for path in sorted(root.rglob("*.yml")):
        if path.is_symlink():
            continue
        raw = path.read_bytes()
        if not CANDIDATE.search(raw):
            continue
        for rule in yaml.load_all(raw, Loader=loader):
            if not isinstance(rule, dict):
                continue
            detection = rule.get("detection", {})
            events = set(fields(detection, "EventID"))
            channels = {s.lower() for s in fields(detection, "Channel")}
            if not events.intersection(EVENTS) or "security" not in channels:
                continue
            uid = rule["id"]
            if uid in rules:
                raise ValueError(f"Duplicate rule ID {uid} in {path}")
            normalized = json.dumps(
                detection, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
            rules[uid] = {
                "Title": rule["title"],
                "EventIds": "|".join(sorted(events)),
                "SourceStatus": rule["status"],
                "DetectionSHA256": hashlib.sha256(normalized.encode()).hexdigest(),
            }
    return rules


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path, help="local hayabusa-rules checkout")
    args = parser.parse_args()
    if not args.rules.is_dir():
        parser.error("Expected a directory containing the rule checkout")
    current = source_rules(args.rules)
    with (CONFIG / "audit_sacl_rules.csv").open(encoding="utf-8-sig", newline="") as f:
        entries = list(csv.DictReader(f))
    reviewed = {row["Id"]: row for row in entries}
    if not current or not reviewed or len(entries) != len(reviewed):
        parser.error("Empty source or empty/duplicate reviewed rule IDs")
    bundled = {
        r["id"]: (r["title"], "|".join(sorted(set(r["event_ids"]))))
        for r in json.loads((CONFIG / "security_rules.json").read_text(encoding="utf-8-sig"))
        if "sec" in r["channel"] and EVENTS.intersection(r["event_ids"])
    }
    issues = 0
    for uid in sorted(reviewed.keys() | current.keys() | bundled.keys()):
        old = reviewed.get(uid)
        new = current.get(uid)
        if not new:
            print(f"Removed from source {uid}")
        elif not old or any(old[k] != value for k, value in new.items()):
            print(f"Review {uid} {new['Title']} {new['DetectionSHA256']}")
        elif bundled.get(uid) != (new["Title"], new["EventIds"]):
            print(f"Missing or stale metadata in security_rules.json {uid}")
        elif bool(old["Rights"]) != bool(old["Targets"]) or not (old["Targets"] or old["Limitation"]):
            print(f"Incomplete review {uid}")
        elif old["PolicyOnly"] not in ("true", "false") or (
            old["PolicyOnly"] == "true" and (old["Targets"] or old["AlternateEvent"])
        ):
            print(f"Invalid policy-only classification {uid}")
        else:
            continue
        issues += 1
    counts = Counter(
        "policy" if row["PolicyOnly"] == "true" else
        "manual" if not row["Targets"] else "limited" if row["Limitation"] else "mapped"
        for row in entries
    )
    print(f"{len(current)} candidate rules, {counts['mapped']} mapped, "
          f"{counts['limited']} limited, {counts['policy']} policy only, "
          f"{counts['manual']} manual, {issues} requiring review")
    return int(bool(issues))


if __name__ == "__main__":
    raise SystemExit(main())
