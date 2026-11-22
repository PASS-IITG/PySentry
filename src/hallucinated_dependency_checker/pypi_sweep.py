#!/usr/bin/env python3
"""Full-registry sweep of PyPI (stages 0-2 of the registry scan).

Stage 0  `index`  downloads the complete list of project names from the PyPI
                  Simple API (one request, ~950k names).
Stage 1+2 `run`   fetches the JSON metadata of every project, scores it with the
                  v0.3.1 metadata rules of detector.py and appends one compact
                  record per project to a JSONL file. The run is resumable:
                  projects already in the output file are skipped, so it can
                  be stopped (Ctrl+C) and restarted at any time.
          `summary` prints counts of a finished (or partial) sweep.

Nothing is downloaded except metadata; nothing is installed or executed.
Repository links are NOT verified during the sweep (that would send ~1M extra
requests to GitHub); stage 3 (code_scan.py) works from the record's file list.

Examples:
    python pypi_sweep.py index --out data/sweep/index.json
    python pypi_sweep.py run --index data/sweep/index.json --out data/sweep/records.jsonl
    python pypi_sweep.py summary --records data/sweep/records.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import detector

SIMPLE_INDEX = "https://pypi.org/simple/"
SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"


def download_index(out: Path, timeout: float = 600.0) -> int:
    """Save the PyPI Simple API project list as JSON. Returns the number of projects."""
    request = urllib.request.Request(SIMPLE_INDEX, headers={"User-Agent": detector.USER_AGENT,
                                                             "Accept": SIMPLE_JSON})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    projects = [{"name": p["name"], "serial": p.get("_last-serial")} for p in data.get("projects", [])]
    payload = {"downloaded_utc": detector._now_iso(), "last_serial": data.get("meta", {}).get("_last-serial"),
               "count": len(projects), "projects": projects}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload), encoding="utf-8")
    return len(projects)


def load_index(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    projects = data["projects"]
    # Simple API format straight from pypi.org is also accepted.
    return [p["name"] for p in projects]


def iter_records(path: Path) -> Iterator[dict]:
    """Yield records, tolerating a truncated last line from an interrupted run."""
    if not path.exists():
        return
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def latest_records(path: Path) -> dict[str, dict]:
    """Last record per project (a --retry-errors rerun appends a newer record)."""
    latest: dict[str, dict] = {}
    for rec in iter_records(path):
        latest[rec["name"]] = rec
    return latest


def latest_files(payload: dict) -> list[dict]:
    """Files of the latest release (used by stage 3 to download one archive)."""
    files = []
    for f in payload.get("urls") or []:
        files.append({"filename": f.get("filename", ""), "url": f.get("url", ""),
                      "size": f.get("size"), "packagetype": f.get("packagetype", ""),
                      "sha256": (f.get("digests") or {}).get("sha256", ""),
                      "upload_time": f.get("upload_time_iso_8601") or f.get("upload_time") or "",
                      "yanked": bool(f.get("yanked"))})
    return files


def make_record(name: str, kind: str, payload: dict | None, reason: str, checked_at: str,
                now: datetime) -> dict:
    """One compact sweep record. Pure function (no network), so it is unit-testable."""
    record: dict = {"name": name, "normalized": detector.normalize_name(name), "checked_at_utc": checked_at}
    if kind != "ok" or payload is None:
        record.update({"kind": kind, "reason": reason})
        return record
    info = payload.get("info") or {}
    assessment = detector.assess_metadata(payload, now=now, verify_repo=False)
    latest_upload = max((f["upload_time"] for f in latest_files(payload) if f["upload_time"]), default="")
    record.update({
        "kind": "ok",
        "status": detector.FOUND_SUSPICIOUS if assessment.is_suspicious() else detector.FOUND,
        "risk_score": assessment.score,
        "risk_signals": assessment.risk_signals,
        "trust_signals": assessment.trust_signals,
        "first_release_utc": assessment.first_release_utc,
        "latest_upload_utc": latest_upload,
        "release_count": assessment.release_count,
        "version": str(info.get("version") or ""),
        "summary": (info.get("summary") or "")[:200],
        "author": (info.get("author") or "")[:100],
        "author_email": (info.get("author_email") or "")[:100],
        "repo_url": assessment.repo_url,
        "files": latest_files(payload),
    })
    return record


def fetch_record(name: str, now: datetime, timeout: float, retries: int) -> dict:
    kind, payload, reason, checked_at = detector.fetch_pypi(name, timeout=timeout, retries=retries, backoff=3.0)
    return make_record(name, kind, payload, reason, checked_at, now)


def run_sweep(names: list[str], out: Path, workers: int = 24, timeout: float = 30.0, retries: int = 3,
              retry_errors: bool = False, limit: int | None = None, now: datetime | None = None,
              fetch=fetch_record, progress_every: int = 2000) -> Counter:
    """Fetch and score every name not yet in `out`. Returns counts of record kinds written."""
    now = now or datetime.now(timezone.utc)
    done: set[str] = set()
    for rec in iter_records(out):
        if retry_errors and rec.get("kind") == "error":
            continue
        done.add(rec["name"])
    todo = [n for n in names if n not in done]
    if limit is not None:
        todo = todo[:limit]
    print(f"[sweep] {len(names)} names in index, {len(done)} already done, {len(todo)} to fetch "
          f"with {workers} workers", file=sys.stderr)
    out.parent.mkdir(parents=True, exist_ok=True)
    counts: Counter = Counter()
    lock = threading.Lock()
    started = time.time()
    with out.open("a", encoding="utf-8") as handle, ThreadPoolExecutor(workers) as pool:
        pending = set()
        it = iter(todo)
        # Keep a bounded number of futures in flight (memory stays flat for ~1M names).
        for name in it:
            pending.add(pool.submit(fetch, name, now, timeout, retries))
            if len(pending) >= workers * 4:
                break
        try:
            while pending:
                finished, pending = wait(pending, return_when=FIRST_COMPLETED)
                for fut in finished:
                    rec = fut.result()
                    with lock:
                        handle.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        counts[rec.get("status") or rec["kind"]] += 1
                    total = sum(counts.values())
                    if total % progress_every == 0:
                        handle.flush()
                        rate = total / max(time.time() - started, 1e-6)
                        eta_h = (len(todo) - total) / max(rate, 1e-6) / 3600
                        print(f"[sweep] {total}/{len(todo)}  {rate:.1f}/s  ETA {eta_h:.1f} h  {dict(counts)}",
                              file=sys.stderr, flush=True)
                    nxt = next(it, None)
                    if nxt is not None:
                        pending.add(pool.submit(fetch, nxt, now, timeout, retries))
        except KeyboardInterrupt:
            print("\n[sweep] interrupted; finished records are saved, rerun the same command to resume",
                  file=sys.stderr)
            for fut in pending:
                fut.cancel()
            raise
    return counts


def summarize(records_path: Path) -> dict:
    kinds: Counter = Counter()
    statuses: Counter = Counter()
    signals: Counter = Counter()
    no_files = 0
    n = 0
    for rec in latest_records(records_path).values():
        n += 1
        kinds[rec.get("kind")] += 1
        if rec.get("kind") == "ok":
            statuses[rec.get("status")] += 1
            for s in rec.get("risk_signals", []):
                signals[detector._signal_base(s)] += 1
            if not rec.get("files"):
                no_files += 1
    return {"records": n, "kinds": dict(kinds), "statuses": dict(statuses),
            "latest_release_without_files": no_files, "risk_signal_counts": dict(signals.most_common())}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_index = sub.add_parser("index", help="download the full project list")
    p_index.add_argument("--out", type=Path, default=Path("data/sweep/index.json"))
    p_run = sub.add_parser("run", help="fetch + score every project (resumable)")
    p_run.add_argument("--index", type=Path, default=Path("data/sweep/index.json"))
    p_run.add_argument("--out", type=Path, default=Path("data/sweep/records.jsonl"))
    p_run.add_argument("--workers", type=int, default=24)
    p_run.add_argument("--timeout", type=float, default=30.0)
    p_run.add_argument("--limit", type=int, default=None, help="only fetch this many (for a test run)")
    p_run.add_argument("--retry-errors", action="store_true", help="refetch names whose last result was an error")
    p_sum = sub.add_parser("summary", help="print counts")
    p_sum.add_argument("--records", type=Path, default=Path("data/sweep/records.jsonl"))
    args = parser.parse_args()

    if args.cmd == "index":
        count = download_index(args.out)
        print(f"Saved {count} project names to {args.out}")
    elif args.cmd == "run":
        try:
            counts = run_sweep(load_index(args.index), args.out, workers=args.workers, timeout=args.timeout,
                               retry_errors=args.retry_errors, limit=args.limit)
        except KeyboardInterrupt:
            return 130
        print(f"Done. Written this run: {dict(counts)}")
    else:
        print(json.dumps(summarize(args.records), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
