#!/usr/bin/env python3
"""Evaluate code_scan.py on known-malicious and popular (assumed benign) packages.

Malicious ground truth: Datadog "Malicious Software Packages Dataset"
(https://github.com/DataDog/malicious-software-packages-dataset, Apache-2.0),
PyPI samples, every one manually triaged by Datadog. Samples are encrypted ZIPs
(password "infected"); they are downloaded into MEMORY and decrypted in memory
only -- nothing is written to disk and nothing is executed.

Benign reference: the most-downloaded PyPI projects (hugovk/top-pypi-packages).
"Popular" is a proxy for benign, not a guarantee (compromises do happen).

Split (fixed before tuning): malware discovered before 2025-01-01 and odd-ranked
popular packages form the DEV split used to tune rules; malware discovered in
2025-2026 and even-ranked popular packages form the TEST split.

    python eval_scanner.py lists                 # fetch the two name/path lists
    python eval_scanner.py run --benign 1000     # scan everything (resumable)
    python eval_scanner.py metrics               # print + save metrics
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import code_scan
import detector

DATASET_REPO = "DataDog/malicious-software-packages-dataset"
RAW = "https://raw.githubusercontent.com/" + DATASET_REPO + "/main/"
TOP_PACKAGES = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.json"
SPLIT_DATE = "2025-01-01"
OUT_DIR = Path("data/scan_eval")


def _get_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": detector.USER_AGENT,
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode("utf-8"))


def fetch_lists(out_dir: Path = OUT_DIR) -> tuple[int, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    samples = {e["name"]: e["sha"] for e in _get_json(f"https://api.github.com/repos/{DATASET_REPO}/contents/samples")}
    tree = _get_json(f"https://api.github.com/repos/{DATASET_REPO}/git/trees/{samples['pypi']}?recursive=1")
    if tree.get("truncated"):
        print("warning: GitHub tree listing truncated", file=sys.stderr)
    paths = sorted("samples/pypi/" + t["path"] for t in tree["tree"] if t["path"].endswith(".zip"))
    (out_dir / "malware_paths.json").write_text(json.dumps({"fetched_utc": detector._now_iso(), "paths": paths},
                                                           indent=0), encoding="utf-8")
    top = _get_json(TOP_PACKAGES)
    rows = [{"rank": i + 1, "project": r["project"], "downloads_30d": r["download_count"]}
            for i, r in enumerate(top["rows"])]
    (out_dir / "top_packages.json").write_text(json.dumps({"last_update": top.get("last_update"), "rows": rows}),
                                               encoding="utf-8")
    return len(paths), len(rows)


def malware_meta(path: str) -> dict:
    parts = path.split("/")  # samples/pypi/<category>/<name>/<version>/<date>-<name>-v<version>.zip
    m = re.match(r"(\d{4}-\d{2}-\d{2})", parts[-1])
    date = m.group(1) if m else ""
    return {"name": parts[3], "version": parts[4], "category": parts[2], "discovered": date,
            "split": "dev" if date and date < SPLIT_DATE else "test"}


def scan_malware(path: str) -> dict:
    meta = malware_meta(path)
    try:
        data = code_scan.download_bytes(RAW + urllib.parse.quote(path))
        res = code_scan.scan_archive_bytes(meta["name"], data, path.rsplit("/", 1)[-1], pwd=b"infected",
                                           version=meta["version"])
    except Exception as exc:  # keep going; record the failure
        res = code_scan.ScanResult(name=meta["name"], verdict=code_scan.SCAN_ERROR, notes=[str(exc)[:120]])
    return {**meta, "label": "malicious", "id": path, **_slim(res)}


def scan_benign(row: dict) -> dict:
    res = code_scan.scan_record(code_scan.record_for_name(row["project"]))
    return {"name": row["project"], "rank": row["rank"], "category": "popular", "label": "benign",
            "split": "dev" if row["rank"] % 2 else "test", "id": row["project"], **_slim(res)}


def _slim(res: code_scan.ScanResult) -> dict:
    d = asdict(res)
    d.pop("name", None)
    return d


def _run(items, fn, out: Path, workers: int, key: str) -> None:
    done = set()
    if out.exists():
        for line in out.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["id"])
            except (json.JSONDecodeError, KeyError):
                pass
    todo = [i for i in items if (i if isinstance(i, str) else i[key]) not in done]
    print(f"[eval] {out.name}: {len(done)} done, {len(todo)} to scan", file=sys.stderr)
    start = time.time()
    with out.open("a", encoding="utf-8") as fh, ThreadPoolExecutor(workers) as pool:
        for n, rec in enumerate(pool.map(fn, todo), 1):
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            if n % 100 == 0:
                fh.flush()
                print(f"[eval] {out.name}: {n}/{len(todo)} ({n / (time.time() - start):.1f}/s)",
                      file=sys.stderr, flush=True)


def run(benign_n: int, workers: int, out_dir: Path = OUT_DIR, which: str = "both") -> None:
    if which in ("both", "malware"):
        paths = json.loads((out_dir / "malware_paths.json").read_text(encoding="utf-8"))["paths"]
        _run(paths, scan_malware, out_dir / "results_malicious.jsonl", workers, "id")
    if which in ("both", "benign"):
        rows = json.loads((out_dir / "top_packages.json").read_text(encoding="utf-8"))["rows"][:benign_n]
        _run(rows, scan_benign, out_dir / "results_benign.jsonl", workers, "project")


def load_results(out_dir: Path = OUT_DIR) -> list[dict]:
    recs = {}
    for name in ("results_malicious.jsonl", "results_benign.jsonl"):
        p = out_dir / name
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    r = json.loads(line)
                    recs[(r["label"], r["id"])] = r
    return list(recs.values())


def rescore(rec: dict) -> dict:
    """Recompute score/verdict from stored findings (lets rule weights change without rescanning)."""
    findings = [code_scan.Finding(f["rule"], f["path"], f["line"], f["context"], f["evidence"])
                for f in rec.get("findings", []) if f["rule"] in code_scan.RULE_WEIGHTS]
    score, rules = code_scan.score_findings(findings)
    if rec.get("verdict") == code_scan.SCAN_ERROR:
        return rec
    return {**rec, "score": score, "rules": rules, "verdict": code_scan.verdict_for(score)}


def metrics(recs: list[dict]) -> dict:
    out: dict = {}
    for split in ("dev", "test", "all"):
        sel = [r for r in recs if split == "all" or r["split"] == split]
        res: dict = {}
        for label in ("malicious", "benign"):
            group = [r for r in sel if r["label"] == label]
            ok = [r for r in group if r["verdict"] != code_scan.SCAN_ERROR]
            v = Counter(r["verdict"] for r in ok)
            n = len(ok)
            res[label] = {"n": n, "scan_errors": len(group) - n, "verdicts": dict(v),
                          "rate_likely": round(v[code_scan.LIKELY_MALICIOUS] / n, 3) if n else None,
                          "rate_review_or_likely": round((v[code_scan.LIKELY_MALICIOUS] + v[code_scan.REVIEW]) / n, 3)
                          if n else None}
        out[split] = res
    rule_hits: dict = defaultdict(Counter)
    for r in recs:
        for rule in r.get("rules", []):
            rule_hits[rule][r["label"]] += 1
    out["rule_hits"] = {k: dict(v) for k, v in sorted(rule_hits.items())}
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("lists")
    p_run = sub.add_parser("run")
    p_run.add_argument("--benign", type=int, default=1000)
    p_run.add_argument("--workers", type=int, default=8)
    p_run.add_argument("--which", choices=["both", "malware", "benign"], default="both")
    sub.add_parser("metrics")
    args = parser.parse_args()
    if args.cmd == "lists":
        print("malware samples, popular packages:", fetch_lists())
    elif args.cmd == "run":
        run(args.benign, args.workers, which=args.which)
    else:
        result = metrics([rescore(r) for r in load_results()])
        (OUT_DIR / "metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
