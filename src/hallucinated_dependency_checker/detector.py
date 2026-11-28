#!/usr/bin/env python3
"""Defensive checker for package names mentioned by (LLM-generated) Python code.

Version history (details in README / reports):
v0.2  BUG-1 (UTF-8 BOM), BUG-2 (URL/VCS/path requirement lines) and BUG-3
      (local modules / namespace imports) fixed; metadata risk signals added.
v0.3  Risk scoring redesigned to avoid flagging new-but-legitimate projects:
      weighted risk signals are offset by trust signals (verified source
      repository, detailed description, licence + classifiers). Newness alone
      can no longer make a project FOUND_SUSPICIOUS. Raw LLM chat responses
      can be analysed directly (--response, see llm_extract.py).

Design principles (unchanged):
- It never installs or executes a package.
- A confirmed PyPI HTTP 404 becomes NOT_FOUND (a review signal, not proof).
- Network errors and throttling become LOOKUP_ERROR, never "missing".

Examples:
    python detector.py examples/sample.py
    python detector.py --requirements examples/requirements.txt
    python detector.py --response examples/llm_response_example.md
    python detector.py examples/sample.py --json report.json --csv report.csv
"""
from __future__ import annotations

import argparse
import ast
import csv
import difflib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

__version__ = "0.3.1"

PYPI_JSON = "https://pypi.org/pypi/{}/json"
USER_AGENT = f"CS5187-G4-Dependency-Checker/{__version__} (educational research prototype)"

# Statuses
FOUND = "FOUND"
FOUND_SUSPICIOUS = "FOUND_SUSPICIOUS"
NOT_FOUND = "NOT_FOUND"
LOOKUP_ERROR = "LOOKUP_ERROR"
LOCAL = "LOCAL"
NEEDS_REVIEW = "NEEDS_REVIEW"
NON_PYPI_STATUS = "NON_PYPI"
RISKY_STATUSES = {FOUND_SUSPICIOUS, NOT_FOUND, NEEDS_REVIEW}

# Common import-name -> distribution-name aliases. Still a curated, incomplete list.
IMPORT_TO_DIST = {
    "PIL": "Pillow",
    "cv2": "opencv-python",
    "sklearn": "scikit-learn",
    "skimage": "scikit-image",
    "yaml": "PyYAML",
    "bs4": "beautifulsoup4",
    "dateutil": "python-dateutil",
    "Crypto": "pycryptodome",
    "attr": "attrs",
    "dotenv": "python-dotenv",
    "jwt": "PyJWT",
    "docx": "python-docx",
    "pptx": "python-pptx",
    "fitz": "PyMuPDF",
    "serial": "pyserial",
    "usb": "pyusb",
    "OpenSSL": "pyOpenSSL",
    "MySQLdb": "mysqlclient",
    "zmq": "pyzmq",
    "jose": "python-jose",
    "magic": "python-magic",
    "git": "GitPython",
    "telegram": "python-telegram-bot",
    "win32api": "pywin32",
    "win32com": "pywin32",
    "gi": "PyGObject",
    # v0.3.1 additions (gaps seen in the gpt-4o-mini data, plus related well-known cases)
    "paho": "paho-mqtt",
    "RPi": "RPi.GPIO",
    "speech_recognition": "SpeechRecognition",
    "can": "python-can",
    "board": "adafruit-blinka",
    "busio": "adafruit-blinka",
    "digitalio": "adafruit-blinka",
    "Bio": "biopython",
    "osgeo": "GDAL",
    "grpc": "grpcio",
    "kafka": "kafka-python",
    "bluetooth": "PyBluez",
    "whisper": "openai-whisper",
    "camelot": "camelot-py",
    "tabula": "tabula-py",
    "faiss": "faiss-cpu",
    "community": "python-louvain",
    "skbio": "scikit-bio",
    "mpl_toolkits": "matplotlib",
}

# Modules provided by other ecosystems (ROS 2 via rosdep/apt), not by PyPI.
NON_PYPI = {"rclpy", "rospy", "roslib", "std_msgs", "sensor_msgs", "geometry_msgs", "nav_msgs",
            "tf2_ros", "launch", "launch_ros", "ament_index_python", "cv_bridge", "message_filters"}

# Standard-library modules removed in Python 3.12/3.13. Code written for older
# Pythons still imports them; they are not third-party packages.
REMOVED_STDLIB = {"distutils", "asynchat", "asyncore", "smtpd", "imp", "aifc", "audioop", "cgi", "cgitb",
                  "chunk", "crypt", "imghdr", "mailcap", "msilib", "nis", "nntplib", "ossaudiodev", "pipes",
                  "sndhdr", "spwd", "sunau", "telnetlib", "uu", "xdrlib", "lib2to3"}

# Namespace packages: the top-level name alone (e.g. "google") is NOT the
# distribution the code needs, and on PyPI it belongs to an unrelated project.
NAMESPACE_ROOTS = {"google", "azure"}
NAMESPACE_MAP = {
    "google.protobuf": "protobuf",
    "google.auth": "google-auth",
    "google.oauth2": "google-auth",
    "google.genai": "google-genai",
    "google.generativeai": "google-generativeai",
    "google.api_core": "google-api-core",
    "azure.identity": "azure-identity",
    "azure.core": "azure-core",
    "azure.storage.blob": "azure-storage-blob",
}

# Candidates from this list are suggestions only, never proof of intent.
SUGGESTION_CATALOG = list(dict.fromkeys([
    "requests", "numpy", "pandas", "Pillow", "opencv-python",
    "scikit-learn", "beautifulsoup4", "python-dateutil", "PyYAML",
    "flask", "fastapi", "django", "matplotlib", "scipy", "httpx",
    "pydantic", "sqlalchemy", "pytest", "cryptography", "attrs",
    "python-dotenv", "PyJWT", "seaborn", "torch", "tensorflow",
    "transformers", "huggingface-hub", "boto3", "aiohttp", "urllib3",
]))
SUGGESTION_MIN_RATIO = 0.6

# ---------------------------------------------------------------------------
# Risk / trust scoring for projects that DO exist on PyPI (v0.3)
# ---------------------------------------------------------------------------
NEW_PROJECT_DAYS = 90
FEW_RELEASES = 2
MIN_DESCRIPTION_CHARS = 50
DETAILED_DESCRIPTION_CHARS = 300
SUSPICIOUS_THRESHOLD = 3  # risk score (risk weights - trust weights) needed for FOUND_SUSPICIOUS
PLACEHOLDER_VERSION_RE = re.compile(r"^0+$|^0+(\.0+)+(\.0*1)?$")  # 0, 0.0, 0.0.0, 0.0.1 (not 0.1)

# Weak signals (newness, few releases) are typical of ANY young project, so on
# their own they add up to 2 -- below the threshold. Placeholder-like metadata
# carries more weight.
RISK_WEIGHTS = {
    "new_project": 1,
    "few_releases": 1,
    "placeholder_version": 2,
    "empty_summary": 1,
    "missing_description": 1,
    "no_project_links": 1,
    "no_uploaded_files": 3,
    "repo_link_broken": 2,
}
# Hard signals make a project suspicious regardless of trust signals: a name
# with no installable files is a pure name reservation, and a young project
# pointing at a repository that does not exist is claiming false provenance.
HARD_SIGNALS = {"no_uploaded_files", "repo_link_broken"}
TRUST_WEIGHTS = {
    "source_repo_link": 2,
    "repo_verified": 1,
    "detailed_description": 1,
    "license_and_classifiers": 1,
}
# The v0.2 rule (>= 2 of these signals, no trust offset) is kept for comparison.
V02_SIGNALS = {"new_project", "few_releases", "placeholder_version", "empty_summary",
               "missing_description", "no_project_links", "no_uploaded_files"}
V02_THRESHOLD = 2
REPO_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")

ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2", ".tar")
# Modules generated by code generators (protoc / grpc_tools) belong to the project.
GENERATED_SUFFIXES = ("_pb2", "_pb2_grpc")

STDLIB = set(getattr(sys, "stdlib_module_names", ())) | REMOVED_STDLIB


def normalize_name(name: str) -> str:
    """Normalize a Python distribution name per the PyPA convention."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _strip_bom(text: str) -> str:
    """BUG-1 fix: drop a leading UTF-8 byte-order mark."""
    return text[1:] if text.startswith("﻿") else text


def is_local_module(name: str, project_root: Path | None) -> bool:
    """BUG-3 fix: True if `name` is a module/package inside the user's project."""
    if project_root is None:
        return False
    return (project_root / f"{name}.py").is_file() or (project_root / name).is_dir()


def resolve_distribution(full_name: str) -> str | None:
    """Map a dotted import path to a PyPI distribution name.

    Returns None when the import is an ambiguous namespace (e.g. bare `google`),
    because looking up the top-level name would hit an unrelated project.
    """
    parts = full_name.split(".")
    root = parts[0]
    if root in NAMESPACE_ROOTS:
        for i in range(len(parts), 1, -1):
            prefix = ".".join(parts[:i])
            if prefix in NAMESPACE_MAP:
                return NAMESPACE_MAP[prefix]
        if root == "google" and len(parts) >= 3 and parts[1] == "cloud":
            return f"google-cloud-{parts[2]}"
        return None
    if root.startswith("adafruit_") and root not in IMPORT_TO_DIST:
        # CircuitPython libraries: import adafruit_dht -> adafruit-circuitpython-dht
        return "adafruit-circuitpython-" + root[len("adafruit_"):].replace("_", "-")
    return IMPORT_TO_DIST.get(root, root)


def extract_import_candidates(source: str, project_root: Path | None = None,
                              local_names: set[str] | None = None) -> list[dict[str, str]]:
    """Extract third-party import candidates from Python source without executing it.

    Each candidate has `kind`: "pypi" (look up), "local" (project module) or
    "namespace" (ambiguous namespace import; needs human review).
    `local_names` lets callers declare module names known to be local (e.g.
    files shown elsewhere in an LLM response).
    """
    try:
        with warnings.catch_warnings():
            # Analysed code is untrusted input; its sloppy escapes are not our warnings.
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(_strip_bom(source))
    except SyntaxError as exc:
        raise ValueError(f"Could not parse Python source: {exc}") from exc

    items: dict[str, dict[str, str]] = {}
    local_names = local_names or set()

    def add(full_name: str) -> None:
        root = full_name.strip().split(".", 1)[0]
        if not root or root in STDLIB or root == "__future__":
            return
        if root in local_names or is_local_module(root, project_root) or root.endswith(GENERATED_SUFFIXES):
            items.setdefault("local:" + root, {
                "import_name": root, "distribution_name": root,
                "source": "python_import", "kind": "local"})
            return
        if root in NON_PYPI:
            items.setdefault("non_pypi:" + root, {
                "import_name": root, "distribution_name": root,
                "source": "python_import", "kind": "non_pypi"})
            return
        dist = resolve_distribution(full_name)
        if dist is None:
            items.setdefault("namespace:" + root, {
                "import_name": full_name, "distribution_name": root,
                "source": "python_import", "kind": "namespace"})
            return
        items.setdefault(normalize_name(dist), {
            "import_name": root, "distribution_name": dist,
            "source": "python_import", "kind": "pypi"})

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            # Relative imports are local modules and never PyPI candidates.
            if node.level > 0 or not node.module:
                continue
            if node.module.split(".", 1)[0] in NAMESPACE_ROOTS:
                # `from google.cloud import storage` -> google.cloud.storage
                for alias in node.names:
                    add(f"{node.module}.{alias.name}" if alias.name != "*" else node.module)
            else:
                add(node.module)
    return sorted(items.values(), key=lambda item: normalize_name(item["distribution_name"]))


def _is_direct_reference(line: str) -> bool:
    """BUG-2 fix: recognise requirement lines that are not PyPI names."""
    requirement = line.split(";", 1)[0]
    return (
        "://" in requirement                                     # bare URL
        or re.match(r"^(git|hg|svn|bzr)\+", requirement, re.I) is not None  # VCS
        or re.match(r"^[A-Za-z]:[\\/]", requirement) is not None  # Windows path
        or "@" in requirement                                    # PEP 508 name @ url
        or requirement.lower().endswith(ARCHIVE_SUFFIXES)        # local archive
        or "/" in requirement or "\\" in requirement             # relative path
    )


def extract_requirements_candidates(requirements_text: str) -> list[dict[str, str]]:
    """Extract package names from a requirements.txt-like file.

    Handles requests>=2, Pillow[extra], pkg~=1.2, markers and inline comments.
    Direct references (URLs, VCS links, local paths/archives, name @ url),
    options and nested -r files are skipped -- they do not come from PyPI.
    """
    items: dict[str, dict[str, str]] = {}
    for raw_line in _strip_bom(requirements_text).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(("-", ".", "/", "\\", "~")):
            continue
        line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if _is_direct_reference(line):
            continue
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if not match:
            continue
        name = match.group(1)
        items.setdefault(normalize_name(name), {
            "import_name": "", "distribution_name": name,
            "source": "requirements_file", "kind": "pypi"})
    return sorted(items.values(), key=lambda item: normalize_name(item["distribution_name"]))


def suggestions_for(name: str, catalog: Iterable[str] | None = None, limit: int = 3,
                    min_ratio: float = SUGGESTION_MIN_RATIO) -> list[str]:
    """Return similar well-known names (deduplicated, above a similarity threshold)."""
    catalog = list(dict.fromkeys(catalog if catalog is not None else SUGGESTION_CATALOG))
    target = normalize_name(name)
    scored = []
    seen: set[str] = set()
    for candidate in catalog:
        key = normalize_name(candidate)
        if key == target or key in seen:
            continue
        seen.add(key)
        ratio = difflib.SequenceMatcher(None, target, key).ratio()
        if ratio >= min_ratio:
            scored.append((ratio, candidate))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    return [candidate for _, candidate in scored[:limit]]


# ---------------------------------------------------------------------------
# Metadata assessment
# ---------------------------------------------------------------------------
def _parse_upload_time(file_info: dict) -> datetime | None:
    raw = file_info.get("upload_time_iso_8601") or file_info.get("upload_time")
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _signal_base(signal: str) -> str:
    return signal.split("(", 1)[0]


def external_links(info: dict) -> list[str]:
    """Project links that point somewhere other than PyPI itself."""
    urls: list[str] = []
    project_urls = info.get("project_urls") or {}
    if isinstance(project_urls, dict):
        urls.extend(u for u in project_urls.values() if isinstance(u, str) and u.strip())
    if isinstance(info.get("home_page"), str) and info["home_page"].strip():
        urls.append(info["home_page"])
    return [u for u in urls if urllib.parse.urlparse(u.strip()).netloc.lower() not in ("pypi.org", "www.pypi.org")]


def find_repo_url(info: dict) -> str:
    """Return the first link that looks like a source repository (host/owner/repo)."""
    urls: list[str] = []
    project_urls = info.get("project_urls") or {}
    if isinstance(project_urls, dict):
        urls.extend(u for u in project_urls.values() if isinstance(u, str))
    if isinstance(info.get("home_page"), str):
        urls.append(info["home_page"])
    for url in urls:
        parsed = urllib.parse.urlparse(url.strip())
        host = parsed.netloc.lower()
        host = host[4:] if host.startswith("www.") else host
        parts = [p for p in parsed.path.split("/") if p]
        if host in REPO_HOSTS and len(parts) >= 2:
            repo = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
            return f"https://{host}/{parts[0]}/{repo}"
    return ""


def repo_exists(url: str, timeout: float = 6.0) -> bool | None:
    """HEAD the repository page. True/False when known, None when undetermined."""
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 400
    except urllib.error.HTTPError as exc:
        return False if exc.code in (404, 410) else None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


@dataclass
class RiskAssessment:
    risk_signals: list[str]
    trust_signals: list[str]
    score: int
    first_release_utc: str
    release_count: int
    repo_url: str = ""

    def has_hard_signal(self) -> bool:
        return any(_signal_base(s) in HARD_SIGNALS for s in self.risk_signals)

    def is_suspicious(self, threshold: int = SUSPICIOUS_THRESHOLD) -> bool:
        return self.has_hard_signal() or self.score >= threshold

    def is_suspicious_v02(self) -> bool:
        """The v0.2 rule, kept for evaluation: >= 2 signals, no trust offset."""
        return sum(1 for s in self.risk_signals if _signal_base(s) in V02_SIGNALS) >= V02_THRESHOLD


def assess_metadata(payload: dict, now: datetime | None = None, verify_repo: bool = True,
                    repo_checker: Callable[[str], bool | None] | None = None) -> RiskAssessment:
    """Score an existing PyPI project for placeholder / squatting indicators.

    Risk signals add weight, trust signals subtract it. The repository link is
    only verified (one HEAD request) for young projects, where it matters.
    Signals are review hints only, never proof of intent.
    """
    now = now or datetime.now(timezone.utc)
    info = payload.get("info") or {}
    releases = payload.get("releases") or {}

    upload_times = [t for files in releases.values() for t in map(_parse_upload_time, files or []) if t]
    release_count = sum(1 for files in releases.values() if files)
    first_release = min(upload_times) if upload_times else None
    description = (info.get("description") or "").strip()

    risk: list[str] = []
    if first_release is None:
        risk.append("no_uploaded_files")
    elif (now - first_release).days < NEW_PROJECT_DAYS:
        risk.append(f"new_project(<{NEW_PROJECT_DAYS}d)")
    if release_count <= FEW_RELEASES:
        risk.append(f"few_releases({release_count})")
    if PLACEHOLDER_VERSION_RE.match(str(info.get("version") or "")):
        risk.append(f"placeholder_version({info.get('version')})")
    if not (info.get("summary") or "").strip():
        risk.append("empty_summary")
    if len(description) < MIN_DESCRIPTION_CHARS:
        risk.append("missing_description")
    if not external_links(info):
        risk.append("no_project_links")  # links back to pypi.org itself do not count

    trust: list[str] = []
    repo_url = find_repo_url(info)
    young = first_release is None or release_count <= FEW_RELEASES or \
        (now - first_release).days < NEW_PROJECT_DAYS
    verified = None
    if repo_url:
        verified = (repo_checker or repo_exists)(repo_url) if (verify_repo and young) else None
        if verified is False:
            risk.append("repo_link_broken")
        else:
            trust.append("source_repo_link")
            if verified:
                trust.append("repo_verified")
    # A README and licence classifiers are self-asserted: free to fake (and trivial
    # to generate with an LLM). For a young project they only count as trust when
    # backed by a source repository link; mature projects have history instead.
    self_asserted_ok = not young or (bool(repo_url) and verified is not False)
    if len(description) >= DETAILED_DESCRIPTION_CHARS and self_asserted_ok:
        trust.append("detailed_description")
    if info.get("classifiers") and (info.get("license") or info.get("license_expression")) and self_asserted_ok:
        trust.append("license_and_classifiers")

    score = sum(RISK_WEIGHTS[_signal_base(s)] for s in risk) - sum(TRUST_WEIGHTS[t] for t in trust)
    first_iso = first_release.isoformat(timespec="seconds") if first_release else ""
    return RiskAssessment(risk, trust, score, first_iso, release_count, repo_url)


def reduce_payload(payload: dict) -> dict:
    """Keep only the PyPI JSON fields the assessment needs (for caching)."""
    info = payload.get("info") or {}
    keep = ("summary", "version", "home_page", "project_urls", "classifiers", "license", "license_expression")
    reduced_info = {k: info.get(k) for k in keep}
    reduced_info["description"] = (info.get("description") or "")[:2000]
    # The assessment only needs the earliest upload and which releases have files,
    # so keep one (earliest) timestamp per release instead of every file.
    releases = {}
    for version, files in (payload.get("releases") or {}).items():
        times = sorted(t for t in ((f.get("upload_time_iso_8601") or f.get("upload_time")) for f in (files or [])) if t)
        releases[version] = [{"upload_time_iso_8601": times[0]}] if times else []
    return {"info": reduced_info, "releases": releases}


# ---------------------------------------------------------------------------
# PyPI lookup
# ---------------------------------------------------------------------------
@dataclass
class CheckResult:
    requested_name: str
    normalized_name: str
    status: str
    summary: str
    project_summary: str = ""
    version: str = ""
    checked_at_utc: str = ""
    suggestions: list[str] = field(default_factory=list)
    risk_signals: list[str] = field(default_factory=list)
    trust_signals: list[str] = field(default_factory=list)
    risk_score: int | None = None
    first_release_utc: str = ""
    release_count: int | None = None
    repo_url: str = ""
    import_name: str = ""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fetch_pypi(name: str, timeout: float = 8.0, retries: int = 1,
               backoff: float = 1.5) -> tuple[str, dict | None, str, str]:
    """Fetch PyPI JSON. Returns (kind, payload, reason, checked_at_utc).

    kind is "ok", "not_found" or "error". Retries timeouts, 429 and 5xx only.
    """
    url_name = urllib.parse.quote(name, safe="-._")
    request = urllib.request.Request(
        PYPI_JSON.format(url_name),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    reason = ""
    for attempt in range(retries + 1):
        checked_at = _now_iso()
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                if response.status != 200:
                    return "error", None, f"Unexpected HTTP status {response.status}", checked_at
                return "ok", json.loads(response.read().decode("utf-8")), "", checked_at
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return "not_found", None, "HTTP 404", checked_at
            reason = f"PyPI returned HTTP {exc.code}"
            if exc.code != 429 and exc.code < 500:
                break  # not transient; do not retry
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            # ValueError covers JSONDecodeError and UnicodeDecodeError.
            reason = str(getattr(exc, "reason", None) or exc)
        if attempt < retries:
            time.sleep(backoff * (attempt + 1))
    return "error", None, reason, _now_iso()


def result_from_fetch(name: str, kind: str, payload: dict | None, reason: str, checked_at: str,
                      now: datetime | None = None, verify_repo: bool = True,
                      repo_checker: Callable[[str], bool | None] | None = None,
                      threshold: int = SUSPICIOUS_THRESHOLD) -> CheckResult:
    """Turn a fetch outcome into a classified CheckResult."""
    normalized = normalize_name(name)
    if kind == "not_found":
        return CheckResult(
            requested_name=name, normalized_name=normalized, status=NOT_FOUND,
            summary="PyPI returned HTTP 404 at lookup time; this is a candidate for review, "
                    "not proof of hallucination or malice.",
            checked_at_utc=checked_at, suggestions=suggestions_for(name))
    if kind != "ok" or payload is None:
        return CheckResult(name, normalized, LOOKUP_ERROR,
                           f"Could not complete reliable lookup ({reason}); no validity conclusion made.",
                           checked_at_utc=checked_at)
    info = payload.get("info") or {}
    assessment = assess_metadata(payload, now, verify_repo, repo_checker)
    suspicious = assessment.is_suspicious(threshold)
    if suspicious:
        summary = (f"Listed on PyPI, but metadata looks like a placeholder or squatted project "
                   f"(risk score {assessment.score}); review before installing.")
    elif any(_signal_base(s) in ("new_project", "few_releases") for s in assessment.risk_signals):
        summary = ("A public PyPI project with this name was found. It is young, but legitimacy "
                   f"indicators offset this (risk score {assessment.score}).")
    else:
        summary = "A public PyPI project with this name was found."
    return CheckResult(
        requested_name=name, normalized_name=normalized,
        status=FOUND_SUSPICIOUS if suspicious else FOUND, summary=summary,
        project_summary=(info.get("summary") or "")[:300],
        version=str(info.get("version") or ""), checked_at_utc=checked_at,
        risk_signals=assessment.risk_signals, trust_signals=assessment.trust_signals,
        risk_score=assessment.score, first_release_utc=assessment.first_release_utc,
        release_count=assessment.release_count, repo_url=assessment.repo_url,
    )


def check_pypi(name: str, timeout: float = 8.0, retries: int = 1, backoff: float = 1.5,
               now: datetime | None = None, verify_repo: bool = True,
               repo_checker: Callable[[str], bool | None] | None = None) -> CheckResult:
    """Query PyPI JSON API and conservatively classify the outcome."""
    kind, payload, reason, checked_at = fetch_pypi(name, timeout, retries, backoff)
    return result_from_fetch(name, kind, payload, reason, checked_at, now, verify_repo, repo_checker)


# ---------------------------------------------------------------------------
# File analysis and CLI
# ---------------------------------------------------------------------------
def results_for_candidates(candidates: list[dict[str, str]], verify_repo: bool = True) -> list[CheckResult]:
    output: list[CheckResult] = []
    seen: set[str] = set()
    for item in candidates:
        name = item["distribution_name"]
        kind = item.get("kind", "pypi")
        key = kind + ":" + normalize_name(name)
        if key in seen:
            continue
        seen.add(key)
        if kind == "local":
            output.append(CheckResult(name, normalize_name(name), LOCAL,
                                      "Matches a module in the project (or in the same LLM response); "
                                      "not looked up on PyPI.",
                                      checked_at_utc=_now_iso(), import_name=item["import_name"]))
        elif kind == "non_pypi":
            output.append(CheckResult(name, normalize_name(name), NON_PYPI_STATUS,
                                      "Provided by another ecosystem (ROS 2: install with rosdep/apt), "
                                      "not by PyPI; not looked up.",
                                      checked_at_utc=_now_iso(), import_name=item["import_name"]))
        elif kind == "namespace":
            output.append(CheckResult(name, normalize_name(name), NEEDS_REVIEW,
                                      f"'{item['import_name']}' is a namespace import with no known "
                                      "distribution mapping; the top-level PyPI name would be an "
                                      "unrelated project, so it was not looked up.",
                                      checked_at_utc=_now_iso(), import_name=item["import_name"]))
        else:
            result = check_pypi(name, verify_repo=verify_repo)
            result.import_name = item.get("import_name", "")
            output.append(result)
    return output


def analyze_file(path: Path, mode: str, project_root: Path | None = None,
                 verify_repo: bool = True) -> list[CheckResult]:
    text = path.read_text(encoding="utf-8-sig")  # BUG-1 fix: tolerate a BOM
    if mode == "requirements":
        candidates = extract_requirements_candidates(text)
    elif mode == "response":
        from llm_extract import extract_from_response  # local import avoids a cycle
        candidates = extract_from_response(text)
    else:
        root = project_root if project_root is not None else path.resolve().parent
        candidates = extract_import_candidates(text, root)
    return results_for_candidates(candidates, verify_repo)


CSV_FIELDS = ["requested_name", "import_name", "normalized_name", "status", "summary",
              "project_summary", "version", "first_release_utc", "release_count", "risk_score",
              "risk_signals", "trust_signals", "repo_url", "checked_at_utc", "suggestions"]


def write_csv(path: Path, results: list[CheckResult]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for result in results:
            row = asdict(result)
            for key in ("suggestions", "risk_signals", "trust_signals"):
                row[key] = "; ".join(row[key] or [])
            writer.writerow(row)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Conservative package-name checker for CS-5187 G4 (v{__version__})")
    parser.add_argument("file", type=Path, help="Python source, requirements file, or saved LLM response")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--requirements", action="store_true", help="Parse a requirements.txt-style file")
    mode.add_argument("--response", action="store_true",
                      help="Parse a raw LLM chat response (code blocks, pip install commands, dependency lists)")
    parser.add_argument("--project-root", type=Path, help="Folder used to detect local modules (default: the file's folder)")
    parser.add_argument("--no-verify-repo", action="store_true",
                        help="Do not check that a young project's repository link exists")
    parser.add_argument("--json", dest="json_path", type=Path, help="Also write machine-readable JSON output")
    parser.add_argument("--csv", dest="csv_path", type=Path, help="Also write CSV output")
    parser.add_argument("--fail-on-risk", action="store_true",
                        help="Exit with code 1 if any result is NOT_FOUND, FOUND_SUSPICIOUS or NEEDS_REVIEW (for CI)")
    args = parser.parse_args()

    if not args.file.is_file():
        parser.error(f"File does not exist: {args.file}")

    mode_name = "requirements" if args.requirements else "response" if args.response else "python"
    try:
        results = analyze_file(args.file, mode_name, args.project_root, not args.no_verify_repo)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"\nG4 package check v{__version__}: {args.file}\n" + "=" * 72)
    if not results:
        print("No third-party dependency candidates were extracted.")
    for result in results:
        print(f"[{result.status:16}] {result.requested_name}")
        print(f"  {result.summary}")
        if result.version:
            print(f"  Latest listed version: {result.version}")
        if result.risk_signals:
            print(f"  Risk signals: {', '.join(result.risk_signals)}")
        if result.trust_signals:
            print(f"  Trust signals: {', '.join(result.trust_signals)}")
        if result.suggestions:
            print(f"  Similar names to review (not proof): {', '.join(result.suggestions)}")
    print("\nNote: NOT_FOUND means not found on public PyPI at lookup time. It does not prove a package was hallucinated or malicious.")
    print("Note: FOUND only means a project with that name exists; FOUND_SUSPICIOUS flags placeholder-like metadata. No packages are installed.\n")

    if args.json_path:
        args.json_path.write_text(json.dumps([asdict(r) for r in results], indent=2), encoding="utf-8")
    if args.csv_path:
        write_csv(args.csv_path, results)
    if args.fail_on_risk and any(r.status in RISKY_STATUSES for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
