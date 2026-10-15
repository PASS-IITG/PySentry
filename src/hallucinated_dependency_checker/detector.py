#!/usr/bin/env python3
"""Minimal defensive checker for package names mentioned by Python code.

This first version is deliberately conservative:
- It never installs a package.
- A confirmed PyPI HTTP 404 becomes NOT_FOUND.
- Network errors and throttling become LOOKUP_ERROR, not hallucination labels.
- Import names are mapped to known distribution names where we know a common alias.

Examples:
    python detector.py examples/sample.py
    python detector.py --requirements examples/requirements.txt
    python detector.py examples/sample.py --json report.json
"""
from __future__ import annotations

import argparse
import ast
import csv
import difflib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

PYPI_JSON = "https://pypi.org/pypi/{}/json"
USER_AGENT = "CS5187-G4-Dependency-Checker/0.1 (educational research prototype)"

# Common import-name -> distribution-name aliases. This is intentionally small;
# the project should expand it with a curated, documented mapping.
IMPORT_TO_DIST = {
    "PIL": "Pillow",
    "cv2": "opencv-python",
    "sklearn": "scikit-learn",
    "yaml": "PyYAML",
    "bs4": "beautifulsoup4",
    "dateutil": "python-dateutil",
    "Crypto": "pycryptodome",
}

# Candidates from this list are suggestions only, never proof of intent.
SUGGESTION_CATALOG = [
    "requests", "numpy", "pandas", "Pillow", "opencv-python",
    "scikit-learn", "beautifulsoup4", "python-dateutil", "PyYAML",
    "flask", "fastapi", "django", "matplotlib", "scipy", "httpx",
    "pydantic", "sqlalchemy", "pytest", "beautifulsoup4", "cryptography",
]

STDLIB = set(getattr(sys, "stdlib_module_names", ()))


def normalize_name(name: str) -> str:
    """Normalize a Python distribution name per the PyPA convention."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _clean_candidate(name: str) -> str:
    """Remove an import submodule suffix while preserving top-level name."""
    return name.strip().split(".", 1)[0]


def extract_import_candidates(source: str) -> list[dict[str, str]]:
    """Extract top-level imports from Python source without executing it."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise ValueError(f"Could not parse Python source: {exc}") from exc

    items: dict[str, dict[str, str]] = {}
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            # Relative imports are treated as local modules and are not PyPI candidates.
            if node.level > 0 or not node.module:
                continue
            names.append(node.module)
        else:
            continue

        for full_name in names:
            root = _clean_candidate(full_name)
            if not root or root in STDLIB or root == "__future__":
                continue
            dist = IMPORT_TO_DIST.get(root, root)
            items.setdefault(normalize_name(dist), {
                "import_name": root,
                "distribution_name": dist,
                "source": "python_import",
            })
    return sorted(items.values(), key=lambda item: normalize_name(item["distribution_name"]))


def extract_requirements_candidates(requirements_text: str) -> list[dict[str, str]]:
    """Extract basic package specifiers from a requirements.txt-like file.

    Includes common forms like requests>=2, Pillow[extra], and package~=1.2.
    Direct URLs, editable paths, options and nested -r files are skipped in v0.1.
    """
    items: dict[str, dict[str, str]] = {}
    for raw_line in requirements_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(("-", ".", "/")):
            continue
        line = line.split(" #", 1)[0].strip()
        # Direct-reference requirements are out of scope for this first parser.
        if re.search(r"\s@\s", line):
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if not match:
            continue
        name = match.group(1)
        key = normalize_name(name)
        items.setdefault(key, {
            "import_name": "",
            "distribution_name": name,
            "source": "requirements_file",
        })
    return sorted(items.values(), key=lambda item: normalize_name(item["distribution_name"]))


def suggestions_for(name: str, catalog: Iterable[str] | None = None, limit: int = 3) -> list[str]:
    """Return simple string-similarity suggestions from a small known-name list."""
    catalog = list(catalog if catalog is not None else SUGGESTION_CATALOG)
    target = normalize_name(name)
    ranked = sorted(
        (candidate for candidate in catalog if normalize_name(candidate) != target),
        key=lambda candidate: difflib.SequenceMatcher(None, target, normalize_name(candidate)).ratio(),
        reverse=True,
    )
    return ranked[:limit]


@dataclass
class CheckResult:
    requested_name: str
    normalized_name: str
    status: str
    summary: str
    project_summary: str = ""
    version: str = ""
    checked_at_utc: str = ""
    suggestions: list[str] | None = None


def check_pypi(name: str, timeout: float = 5.0) -> CheckResult:
    """Query PyPI JSON API and conservatively classify the outcome."""
    normalized = normalize_name(name)
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    # Registry names use URL path components; quote defensively.
    url_name = urllib.parse.quote(name, safe="-._")
    request = urllib.request.Request(
        PYPI_JSON.format(url_name),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                return CheckResult(name, normalized, "LOOKUP_ERROR",
                                   f"Unexpected HTTP status {response.status}", checked_at_utc=checked_at)
            payload = json.loads(response.read().decode("utf-8"))
            info = payload.get("info") or {}
            return CheckResult(
                requested_name=name,
                normalized_name=normalized,
                status="FOUND",
                summary="A public PyPI project with this name was found.",
                project_summary=(info.get("summary") or "")[:300],
                version=str(info.get("version") or ""),
                checked_at_utc=checked_at,
            )
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return CheckResult(
                requested_name=name,
                normalized_name=normalized,
                status="NOT_FOUND",
                summary="PyPI returned HTTP 404 at lookup time; this is a candidate for review, not proof of hallucination or malice.",
                checked_at_utc=checked_at,
                suggestions=suggestions_for(name),
            )
        return CheckResult(name, normalized, "LOOKUP_ERROR",
                           f"PyPI returned HTTP {exc.code}; no validity conclusion made.", checked_at_utc=checked_at)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        reason = getattr(exc, "reason", None) or str(exc)
        return CheckResult(name, normalized, "LOOKUP_ERROR",
                           f"Could not complete reliable lookup ({reason}); no validity conclusion made.",
                           checked_at_utc=checked_at)


def analyze_file(path: Path, mode: str) -> list[CheckResult]:
    text = path.read_text(encoding="utf-8")
    if mode == "requirements":
        candidates = extract_requirements_candidates(text)
        names = [item["distribution_name"] for item in candidates]
    else:
        candidates = extract_import_candidates(text)
        names = [item["distribution_name"] for item in candidates]

    output: list[CheckResult] = []
    seen: set[str] = set()
    for name in names:
        normalized = normalize_name(name)
        if normalized in seen:
            continue
        seen.add(normalized)
        output.append(check_pypi(name))
    return output


def write_csv(path: Path, results: list[CheckResult]) -> None:
    fields = ["requested_name", "normalized_name", "status", "summary",
              "project_summary", "version", "checked_at_utc", "suggestions"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for result in results:
            row = asdict(result)
            row["suggestions"] = "; ".join(row["suggestions"] or [])
            writer.writerow(row)


def main() -> int:
    parser = argparse.ArgumentParser(description="Conservative package-name checker for CS-5187 G4")
    parser.add_argument("file", type=Path, help="Python source file or requirements file")
    parser.add_argument("--requirements", action="store_true", help="Parse a requirements.txt-style file instead of Python imports")
    parser.add_argument("--json", dest="json_path", type=Path, help="Also write machine-readable JSON output")
    parser.add_argument("--csv", dest="csv_path", type=Path, help="Also write CSV output")
    args = parser.parse_args()

    if not args.file.is_file():
        parser.error(f"File does not exist: {args.file}")

    try:
        results = analyze_file(args.file, "requirements" if args.requirements else "python")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"\nG4 package check: {args.file}\n" + "=" * 72)
    if not results:
        print("No third-party dependency candidates were extracted.")
    for result in results:
        print(f"[{result.status:12}] {result.requested_name}")
        print(f"  {result.summary}")
        if result.version:
            print(f"  Latest listed version: {result.version}")
        if result.suggestions:
            print(f"  Similar names to review (not proof): {', '.join(result.suggestions)}")
    print("\nNote: NOT_FOUND means not found on public PyPI at lookup time. It does not prove a package was hallucinated or malicious.")
    print("Note: import-name/distribution-name mapping is incomplete in this prototype. No packages are installed.\n")

    if args.json_path:
        args.json_path.write_text(json.dumps([asdict(r) for r in results], indent=2), encoding="utf-8")
    if args.csv_path:
        write_csv(args.csv_path, results)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
