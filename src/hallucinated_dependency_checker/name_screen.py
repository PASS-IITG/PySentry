#!/usr/bin/env python3
"""Select stage-3 candidates from a full-registry sweep (pypi_sweep.py output).

Every live project (latest release has files) is checked against these reasons:
  typosquat       one edit (insert / delete / substitute / swap) from a top-N
                  popular project, or equal to it once separators are removed
                  (e.g. "reqeusts", "pythondateutil"); popular projects themselves
                  are excluded.
  new_project     first release within --new-days of the sweep.
  meta_suspicious FOUND_SUSPICIOUS by the v0.3.1 metadata rules AND first release
                  within --meta-days (older placeholder projects are typically
                  abandoned, not live attacks).
  known_malware_name  name appears in the Datadog malicious-package manifest yet
                  is (again) live on PyPI.
  hallucinated_name   benchmark name an LLM hallucinated (data/benchmark/known_names.csv)
                  that is now registered.

Output: one JSONL line per candidate = the sweep record + "reasons" (+ "squat_of").

    python name_screen.py --records data/sweep/records.jsonl --out data/sweep/candidates.jsonl
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import detector
import pypi_sweep

MANIFEST_URL = ("https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/"
                "samples/pypi/manifest.json")
MIN_SQUAT_TARGET_LEN = 5  # short names ("six", "rich") collide with too many unrelated names


def collapse(name: str) -> str:
    return detector.normalize_name(name).replace("-", "")


def one_edit(a: str, b: str) -> bool:
    """True when a and b differ by exactly one insert, delete, substitution or adjacent swap."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if la > lb:
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def deletes(s: str) -> set[str]:
    return {s} | {s[:i] + s[i + 1:] for i in range(len(s))}


class SquatIndex:
    def __init__(self, popular: list[str]):
        self.popular_norm = {detector.normalize_name(p) for p in popular}
        self.by_collapsed: dict[str, str] = {}
        self.index: dict[str, set[str]] = defaultdict(set)
        for p in popular:
            norm = detector.normalize_name(p)
            self.by_collapsed.setdefault(collapse(p), norm)
            if len(norm) >= MIN_SQUAT_TARGET_LEN:
                for key in deletes(norm):
                    self.index[key].add(norm)

    def squat_of(self, name: str) -> list[str]:
        norm = detector.normalize_name(name)
        if norm in self.popular_norm:
            return []
        hits = set()
        target = self.by_collapsed.get(collapse(name))
        if target and target != norm:
            hits.add(target)
        for key in deletes(norm):
            for target in self.index.get(key, ()):
                if one_edit(norm, target):
                    hits.add(target)
        return sorted(hits)


def load_popular(path: Path, top_n: int) -> list[str]:
    rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
    return [r["project"] for r in rows]  # all ranks are excluded; top_n chooses squat targets


def load_manifest(path: Path) -> set[str]:
    if not path.exists():
        req = urllib.request.Request(MANIFEST_URL, headers={"User-Agent": detector.USER_AGENT})
        with urllib.request.urlopen(req, timeout=120) as r:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(r.read())
    return {detector.normalize_name(n) for n in json.loads(path.read_text(encoding="utf-8"))}


def load_hallucinated(path: Path) -> set[str]:
    with path.open(encoding="utf-8", newline="") as fh:
        return {detector.normalize_name(r["name"]) for r in csv.DictReader(fh) if r["label"] == "hallucinated"}


def _parse(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None
    except ValueError:
        return None


def screen(records: dict[str, dict], popular: list[str], top_n: int, manifest: set[str], hallucinated: set[str],
           now: datetime, new_days: int = 30, meta_days: int = 180) -> list[dict]:
    squat = SquatIndex(popular[:top_n])
    all_popular = {detector.normalize_name(p) for p in popular}
    out = []
    for rec in records.values():
        if rec.get("kind") != "ok" or not rec.get("files"):
            continue
        norm = rec.get("normalized") or detector.normalize_name(rec["name"])
        reasons: list[str] = []
        extra: dict = {}
        if norm not in all_popular:
            targets = squat.squat_of(rec["name"])
            if targets:
                reasons.append("typosquat")
                extra["squat_of"] = targets
        first = _parse(rec.get("first_release_utc", ""))
        if first and now - first <= timedelta(days=new_days):
            reasons.append("new_project")
        if rec.get("status") == detector.FOUND_SUSPICIOUS and first and now - first <= timedelta(days=meta_days):
            reasons.append("meta_suspicious")
        if norm in manifest:
            reasons.append("known_malware_name")
        if norm in hallucinated:
            reasons.append("hallucinated_name")
        if reasons:
            out.append({**rec, "reasons": reasons, **extra})
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--records", type=Path, default=Path("data/sweep/records.jsonl"))
    parser.add_argument("--popular", type=Path, default=Path("data/scan_eval/top_packages.json"))
    parser.add_argument("--manifest", type=Path, default=Path("data/scan_eval/datadog_manifest.json"))
    parser.add_argument("--benchmark", type=Path, default=Path("data/benchmark/known_names.csv"))
    parser.add_argument("--top", type=int, default=5000, help="popular projects used as typosquat targets")
    parser.add_argument("--new-days", type=int, default=30)
    parser.add_argument("--meta-days", type=int, default=180)
    parser.add_argument("--out", type=Path, default=Path("data/sweep/candidates.jsonl"))
    args = parser.parse_args()

    records = pypi_sweep.latest_records(args.records)
    sweep_times = [_parse(r.get("checked_at_utc", "")) for r in list(records.values())[:1000]]
    now = max((t for t in sweep_times if t), default=datetime.now(timezone.utc))
    cands = screen(records, load_popular(args.popular, args.top), args.top, load_manifest(args.manifest),
                   load_hallucinated(args.benchmark), now, args.new_days, args.meta_days)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for c in cands:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    reasons = Counter(r for c in cands for r in c["reasons"])
    live = sum(1 for r in records.values() if r.get("kind") == "ok" and r.get("files"))
    print(json.dumps({"records": len(records), "live_with_files": live, "candidates": len(cands),
                      "by_reason": dict(reasons)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
