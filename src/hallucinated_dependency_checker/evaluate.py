#!/usr/bin/env python3
"""Evaluate checker configurations against labelled package names.

Configurations (each predicts "positive" = do not install as written):
  A  existence_only   positive iff the name as written returns HTTP 404
  B  alias_aware      v0.2 extraction fixes (aliases, namespaces, local modules), no metadata
  C0 risk_v02         B + v0.2 risk rule (>= 2 risk signals, no trust offset)
  C  risk_v03         B + v0.3 weighted risk score with trust offset (threshold sweep reported)

Modes:
  python evaluate.py benchmark                     # data/benchmark/known_names.csv
  python evaluate.py annotations --file data/annotations.csv
  python evaluate.py newest --limit 40             # newest PyPI projects: how many get flagged?

PyPI lookups are cached in data/cache/ (with timestamps) so results are
reproducible; pass --refresh to re-query. LOOKUP_ERROR items are excluded from
metrics and counted separately.
"""
from __future__ import annotations

import argparse
import csv
import json
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import detector as d

CACHE_DIR = Path("data/cache")
POSITIVE_LABELS = {"hallucinated", "squatted_hallucination"}
NEGATIVE_LABELS = {"legitimate", "real_intended", "alias_mismatch", "local_module", "stdlib", "non_pypi"}
CONFIGS = ["A_existence_only", "B_alias_aware", "C0_risk_v02", "C_risk_v03"]
NEWEST_FEED = "https://pypi.org/rss/packages.xml"


class Cache:
    def __init__(self, directory: Path, refresh: bool = False, delay: float = 0.2):
        self.directory = directory
        self.refresh = refresh
        self.delay = delay
        directory.mkdir(parents=True, exist_ok=True)
        self.pypi_path = directory / "pypi_cache.json"
        self.repo_path = directory / "repo_cache.json"
        self.pypi = {} if refresh or not self.pypi_path.exists() else json.loads(self.pypi_path.read_text(encoding="utf-8"))
        self.repos = {} if refresh or not self.repo_path.exists() else json.loads(self.repo_path.read_text(encoding="utf-8"))

    def lookup(self, name: str) -> tuple[str, dict | None, str, str]:
        key = d.normalize_name(name)
        entry = self.pypi.get(key)
        if entry is None or entry["kind"] == "error":
            kind, payload, reason, checked_at = d.fetch_pypi(name)
            entry = {"kind": kind, "payload": d.reduce_payload(payload) if payload else None,
                     "reason": reason, "checked_at": checked_at}
            self.pypi[key] = entry
            time.sleep(self.delay)
        return entry["kind"], entry["payload"], entry["reason"], entry["checked_at"]

    def repo_checker(self, url: str) -> bool | None:
        if url not in self.repos:
            self.repos[url] = d.repo_exists(url)
            time.sleep(self.delay)
        return self.repos[url]

    def save(self) -> None:
        self.pypi_path.write_text(json.dumps(self.pypi, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        self.repo_path.write_text(json.dumps(self.repos, indent=1, sort_keys=True), encoding="utf-8")


def classify(item: dict, cache: Cache, now: datetime) -> dict:
    """Compute every configuration's prediction for one labelled item."""
    out = dict(item)
    # A: existence only, on the name exactly as written (no alias / local handling)
    kind_a, _, _, _ = cache.lookup(item["raw_name"])
    out["A_existence_only"] = None if kind_a == "error" else kind_a == "not_found"
    out["status_raw"] = kind_a

    # B / C0 / C: v0.2+ extraction semantics
    if item["kind"] in ("local", "non_pypi"):
        for cfg in CONFIGS[1:]:
            out[cfg] = False
        out["status"] = d.LOCAL if item["kind"] == "local" else d.NON_PYPI_STATUS
        out["risk_score"], out["signals"] = "", ""
        return out
    if item["kind"] == "namespace":
        for cfg in CONFIGS[1:]:
            out[cfg] = True
        out["status"], out["risk_score"], out["signals"] = d.NEEDS_REVIEW, "", ""
        return out
    kind, payload, reason, checked_at = cache.lookup(item["name"])
    if kind == "error":
        for cfg in CONFIGS[1:]:
            out[cfg] = None
        out["status"], out["risk_score"], out["signals"] = d.LOOKUP_ERROR, "", reason
        return out
    if kind == "not_found":
        for cfg in CONFIGS[1:]:
            out[cfg] = True
        out["status"], out["risk_score"], out["signals"] = d.NOT_FOUND, "", ""
        return out
    assessment = d.assess_metadata(payload, now, True, cache.repo_checker)
    out["B_alias_aware"] = False
    out["C0_risk_v02"] = assessment.is_suspicious_v02()
    out["C_risk_v03"] = assessment.is_suspicious()
    out["status"] = d.FOUND_SUSPICIOUS if assessment.is_suspicious() else d.FOUND
    out["risk_score"] = assessment.score
    out["hard_signal"] = assessment.has_hard_signal()
    out["signals"] = "; ".join(assessment.risk_signals + [f"+{t}" for t in assessment.trust_signals])
    out["first_release"] = assessment.first_release_utc
    return out


def metrics(rows: list[dict], cfg: str) -> dict:
    tp = fp = tn = fn = excluded = 0
    for row in rows:
        pred = row.get(cfg)
        if pred is None:
            excluded += 1
            continue
        if row["positive"] and pred:
            tp += 1
        elif row["positive"]:
            fn += 1
        elif pred:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"config": cfg, "TP": tp, "FP": fp, "TN": tn, "FN": fn, "excluded": excluded,
            "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3), "fpr": round(fpr, 3)}


def threshold_sweep(rows: list[dict]) -> list[dict]:
    """Recompute config C at different risk thresholds (hard signals always flag)."""
    sweep = []
    for threshold in range(1, 9):
        tmp = []
        for row in rows:
            r = dict(row)
            if r.get("status") in (d.FOUND, d.FOUND_SUSPICIOUS):
                r["C_risk_v03"] = bool(r.get("hard_signal")) or int(r["risk_score"]) >= threshold
            tmp.append(r)
        m = metrics(tmp, "C_risk_v03")
        m["threshold"] = threshold
        sweep.append(m)
    return sweep


def write_outputs(rows: list[dict], out_dir: Path, title: str, notes: list[str]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    table = [metrics(rows, cfg) for cfg in CONFIGS]
    sweep = threshold_sweep(rows)
    (out_dir / "results.json").write_text(json.dumps({"metrics": table, "sweep": sweep}, indent=2), encoding="utf-8")
    fields = ["name", "raw_name", "label", "category", "positive", "status_raw", "status", "risk_score", "signals",
              "first_release"] + CONFIGS
    with (out_dir / "items.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    lines = [f"# {title}", "", *notes, "",
             "| Config | TP | FP | TN | FN | Excl. | Precision | Recall | F1 | FPR |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for m in table:
        lines.append(f"| {m['config']} | {m['TP']} | {m['FP']} | {m['TN']} | {m['FN']} | {m['excluded']} | "
                     f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} |")
    lines += ["", "## Threshold sweep (config C)", "", "| Threshold | TP | FP | FN | Precision | Recall | F1 | FPR |",
              "|---|---|---|---|---|---|---|---|"]
    for m in sweep:
        lines.append(f"| {m['threshold']} | {m['TP']} | {m['FP']} | {m['FN']} | {m['precision']:.3f} | "
                     f"{m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.3f} |")
    lines += ["", "## Positives that exist on PyPI (possible squats)", "",
              "| Name | Status | Risk score | Signals | First release |", "|---|---|---|---|---|"]
    for row in rows:
        if row["positive"] and row.get("status") in (d.FOUND, d.FOUND_SUSPICIOUS):
            lines.append(f"| `{row['name']}` | {row['status']} | {row['risk_score']} | {row['signals']} | "
                         f"{(row.get('first_release') or '')[:10]} |")
    (out_dir / "results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def run_benchmark(path: Path, cache: Cache, out_dir: Path) -> int:
    now = datetime.now(timezone.utc)
    rows = []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        for rec in csv.DictReader(handle):
            item = {"name": rec["name"], "raw_name": rec["name"], "kind": "pypi", "label": rec["label"],
                    "category": rec["category"], "positive": rec["label"] in POSITIVE_LABELS}
            rows.append(classify(item, cache, now))
    cache.save()
    write_outputs(rows, out_dir, "Benchmark evaluation (known hallucinated vs established names)", [
        f"Run at {now.isoformat(timespec='seconds')} UTC against live PyPI (cached in data/cache/).",
        f"Items: {len(rows)} ({sum(r['positive'] for r in rows)} hallucinated, "
        f"{sum(not r['positive'] for r in rows)} legitimate). Benchmark names are distribution names, "
        "so A and B differ only on LLM-response data (imports, local modules)."])
    return 0


def run_annotations(path: Path, cache: Cache, out_dir: Path) -> int:
    now = datetime.now(timezone.utc)
    rows, skipped = [], 0
    with path.open(encoding="utf-8-sig", newline="") as handle:
        for rec in csv.DictReader(handle):
            label = (rec.get("ground_truth_category") or "").strip()
            if label not in POSITIVE_LABELS | NEGATIVE_LABELS:
                skipped += 1
                continue
            item = {"name": rec["candidate_name"], "raw_name": rec.get("import_name") or rec["candidate_name"],
                    "kind": rec.get("extraction_kind") or "pypi", "label": label,
                    "category": rec.get("model", ""), "positive": label in POSITIVE_LABELS}
            rows.append(classify(item, cache, now))
    cache.save()
    if not rows:
        print("No labelled rows found (fill ground_truth_category first).")
        return 1
    write_outputs(rows, out_dir, "Evaluation on annotated LLM responses", [
        f"Run at {now.isoformat(timespec='seconds')} UTC. Labelled items: {len(rows)}; "
        f"skipped (blank/unclear): {skipped}."])
    return 0


def run_newest(limit: int, cache: Cache, out_dir: Path) -> int:
    """Descriptive check on the newest PyPI projects: how often does each rule flag them?"""
    now = datetime.now(timezone.utc)
    request = urllib.request.Request(NEWEST_FEED, headers={"User-Agent": d.USER_AGENT})
    with urllib.request.urlopen(request, timeout=15) as response:
        root = ET.fromstring(response.read())
    names = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        if title:
            names.append(title.split(" added to PyPI")[0].strip())
    names = list(dict.fromkeys(names))[:limit]
    rows = []
    for name in names:
        kind, payload, reason, _ = cache.lookup(name)
        if kind != "ok":
            rows.append({"name": name, "status": kind})
            continue
        a = d.assess_metadata(payload, now, True, cache.repo_checker)
        rows.append({"name": name, "status": "ok", "v02_flag": a.is_suspicious_v02(), "v03_flag": a.is_suspicious(),
                     "risk_score": a.score, "risk": "; ".join(a.risk_signals), "trust": "; ".join(a.trust_signals),
                     "repo": a.repo_url})
    cache.save()
    ok = [r for r in rows if r["status"] == "ok"]
    v02 = sum(r["v02_flag"] for r in ok)
    v03 = sum(r["v03_flag"] for r in ok)
    cleared = [r for r in ok if r["v02_flag"] and not r["v03_flag"]]
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "newest_items.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["name", "status", "v02_flag", "v03_flag", "risk_score",
                                                    "risk", "trust", "repo"], extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    lines = ["# Newest PyPI projects: flag rates", "",
             f"Run at {now.isoformat(timespec='seconds')} UTC on the {len(names)} newest projects in {NEWEST_FEED}.",
             "These projects are unlabelled (a mix of genuine new libraries, tests and spam), so this is descriptive:",
             "it shows how much each rule depends on newness alone.", "",
             f"- Looked up: {len(ok)} (others: 404/error {len(rows) - len(ok)})",
             f"- Flagged by v0.2 rule (>= 2 signals, no trust offset): **{v02} / {len(ok)}**",
             f"- Flagged by v0.3 rule (weighted score with trust offset): **{v03} / {len(ok)}**",
             f"- Flagged by v0.2 but cleared by v0.3: {len(cleared)}", "",
             "| Project | v0.2 | v0.3 | Score | Risk signals | Trust signals |", "|---|---|---|---|---|---|"]
    for r in ok:
        lines.append(f"| `{r['name']}` | {'flag' if r['v02_flag'] else '-'} | {'flag' if r['v03_flag'] else '-'} | "
                     f"{r['risk_score']} | {r['risk']} | {r['trust']} |")
    (out_dir / "newest.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:12]))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate G4 checker configurations")
    parser.add_argument("--refresh", action="store_true", help="Ignore cached PyPI lookups")
    sub = parser.add_subparsers(dest="mode", required=True)
    b = sub.add_parser("benchmark")
    b.add_argument("--file", type=Path, default=Path("data/benchmark/known_names.csv"))
    b.add_argument("--out", type=Path, default=Path("reports/eval/benchmark"))
    a = sub.add_parser("annotations")
    a.add_argument("--file", type=Path, default=Path("data/annotations.csv"))
    a.add_argument("--out", type=Path, default=Path("reports/eval/annotations"))
    n = sub.add_parser("newest")
    n.add_argument("--limit", type=int, default=40)
    n.add_argument("--out", type=Path, default=Path("reports/eval/newest"))
    args = parser.parse_args()
    cache = Cache(CACHE_DIR, args.refresh)
    if args.mode == "benchmark":
        return run_benchmark(args.file, cache, args.out)
    if args.mode == "annotations":
        return run_annotations(args.file, cache, args.out)
    return run_newest(args.limit, cache, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
