#!/usr/bin/env python3
"""Turn stage-3 scan results into a manual-review sheet and a PyPI report log.

    python triage.py --scan data/sweep/scan.jsonl --candidates data/sweep/candidates.jsonl
        -> reports/registry_scan/review_sheet.csv   (LIKELY_MALICIOUS + REVIEW, ranked)
        -> reports/registry_scan/report_log.csv     (created once; you fill it while reporting)

Workflow for each row of the review sheet (nothing is installed or run):
 1. Open the Inspector link(s): inspector.pypi.io shows the package's files in
    the browser, read-only, with the flagged line highlighted.
 2. Decide: malicious / benign / unsure. Only "malicious" gets reported.
 3. On the project's pypi.org page, logged in, use "Report project as malware",
    paste the Inspector link of the malicious line and a one-sentence summary
    (the `report_summary` column is a draft -- edit it, do not paste blindly).
 4. Record it in report_log.csv (date, what PyPI did later).

Findings are hints, not proof: never report a package you have not read yourself.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

import code_scan

RULE_TEXT = {
    "exec_obfuscated": "executes an encoded/obfuscated payload",
    "download_exec": "downloads and executes code",
    "pth_code_exec": "ships a .pth file that runs code at every Python start",
    "setup_shell_suspicious": "runs a suspicious shell command at install time",
    "exfil_endpoint": "contacts a data-collection endpoint (webhook/tunnel/OAST/raw IP)",
    "persistence": "installs persistence or disables defenses",
    "credential_access": "reads browser/credential/wallet files",
    "packed_payload": "contains a packed (multi-layer encoded) payload",
    "install_hook_exec": "overrides the install command to run code",
    "setup_network": "makes network requests from setup.py at install time",
    "recon_beacon": "collects host/user information and sends it over the network",
}
REVIEW_FIELDS = ["rank", "name", "version", "verdict", "score", "screen_reasons", "squat_of", "rules",
                 "fp_hints", "top_findings", "inspector_links", "pypi_url", "report_summary", "decision", "reviewer_notes"]
LOG_FIELDS = ["name", "version", "decision", "reported_utc", "reported_by", "inspector_link", "summary_sent",
              "pypi_status", "status_checked_utc", "notes"]


def inspector_link(name: str, version: str, file_url: str, member: str, line: int) -> str:
    if "/packages/" not in file_url or not member:
        return f"https://inspector.pypi.io/project/{name}/{version}/"
    member = member.split("::")[0]
    link = (f"https://inspector.pypi.io/project/{name}/{version}/packages/"
            f"{file_url.split('/packages/', 1)[1]}/{member}")
    return link + (f"#line.{line}" if line else "")


# Hints for the reviewer only; they never change a verdict. Seen in the first partial results:
# security/audit tools carry malware indicators as detection rules, test fixtures or blocklists.
SECURITY_WORDS = re.compile(r"secur|audit|scann|detect|firewall|guard|malware|vet|sandbox|threat|forensic|"
                            r"pentest|red.?team|honeypot|injection|vulnerab|protect", re.IGNORECASE)
PATTERN_EVIDENCE = re.compile(r"""^\s*r["']|\\\.|\(\?|\|[\w.]+\||\bin\s+\w+\b.*:|assert\b|["']\s*:\s*\{|^\s*\(""")


def fp_hints(rec: dict, cand: dict) -> str:
    hints = []
    text = " ".join([rec.get("name", ""), cand.get("summary") or ""])
    if SECURITY_WORDS.search(text):
        hints.append("security-tool wording in name/summary")
    findings = rec.get("findings", [])
    if findings and sum(bool(PATTERN_EVIDENCE.search(f.get("evidence", ""))) for f in findings) >= len(findings) / 2:
        hints.append("most evidence looks like detection patterns/test data")
    vendored = re.compile(r"site-packages/|dist-packages/|/_vendor/|/vendor/|/\.?venv/|distutils-precedence\.pth")
    if findings and sum(bool(vendored.search(f["path"])) for f in findings) >= len(findings) / 2:
        hints.append("findings mostly in bundled third-party code (site-packages/setuptools .pth)")
    if findings and all(code_scan.file_context(f["path"].split("::")[0]) == "test" for f in findings):
        hints.append("all findings in tests")
    return "; ".join(hints)


def draft_summary(rec: dict) -> str:
    parts = [RULE_TEXT[r] for r in rec.get("rules", []) if r in RULE_TEXT][:3]
    where = sorted({f["path"].split("/")[-1].split("::")[0] for f in rec.get("findings", [])[:3]})
    return (f"Static analysis flags {rec['name']} {rec.get('version', '')}: " + "; ".join(parts) +
            (f" (in {', '.join(where)})." if where else ".") + " Verified manually by reading the code in Inspector.")


def build_sheet(scan_path: Path, candidates_path: Path | None) -> list[dict]:
    reasons: dict[str, dict] = {}
    if candidates_path and candidates_path.exists():
        for line in candidates_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                c = json.loads(line)
                reasons[c["name"]] = {"reasons": c.get("reasons", []), "squat_of": c.get("squat_of", []),
                                      "summary": c.get("summary") or ""}
    recs = {}
    for line in scan_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            recs[r["name"]] = r
    flagged = [r for r in recs.values() if r["verdict"] in (code_scan.LIKELY_MALICIOUS, code_scan.REVIEW)]
    flagged.sort(key=lambda r: (r["verdict"] != code_scan.LIKELY_MALICIOUS, -r["score"]))
    rows = []
    for i, r in enumerate(flagged, 1):
        unique = list({(f["rule"], f["path"], f["line"]): f for f in r.get("findings", [])}.values())
        top = unique[:3]
        rows.append({
            "rank": i, "name": r["name"], "version": r.get("version", ""), "verdict": r["verdict"],
            "score": r["score"], "screen_reasons": " ".join(reasons.get(r["name"], {}).get("reasons", [])),
            "squat_of": " ".join(reasons.get(r["name"], {}).get("squat_of", [])),
            "rules": " ".join(r.get("rules", [])),
            "fp_hints": fp_hints(r, reasons.get(r["name"], {})),
            "top_findings": " || ".join(f"{f['rule']} @ {f['path'].split('/')[-1]}:{f['line']}: {f['evidence']}"
                                        for f in top),
            "inspector_links": " ".join(dict.fromkeys(
                inspector_link(r["name"], r.get("version", ""), r.get("file_url", ""), f["path"], f["line"])
                for f in top)),
            "pypi_url": f"https://pypi.org/project/{r['name']}/{r.get('version', '')}/",
            "report_summary": draft_summary(r), "decision": "", "reviewer_notes": "",
        })
    # Review order: LIKELY first, then rows without false-positive hints, then by score.
    rows.sort(key=lambda row: (row["verdict"] != code_scan.LIKELY_MALICIOUS, bool(row["fp_hints"]), -row["score"]))
    for i, row in enumerate(rows, 1):
        row["rank"] = i
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scan", type=Path, default=Path("data/sweep/scan.jsonl"))
    parser.add_argument("--candidates", type=Path, default=Path("data/sweep/candidates.jsonl"))
    parser.add_argument("--out-dir", type=Path, default=Path("reports/registry_scan"))
    args = parser.parse_args()
    rows = build_sheet(args.scan, args.candidates)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    with (args.out_dir / "review_sheet.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=REVIEW_FIELDS)
        w.writeheader()
        w.writerows(rows)
    log = args.out_dir / "report_log.csv"
    if not log.exists():
        with log.open("w", encoding="utf-8", newline="") as fh:
            csv.DictWriter(fh, fieldnames=LOG_FIELDS).writeheader()
    likely = sum(1 for r in rows if r["verdict"] == code_scan.LIKELY_MALICIOUS)
    print(f"review sheet: {len(rows)} rows ({likely} LIKELY_MALICIOUS) -> {args.out_dir / 'review_sheet.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
