#!/usr/bin/env python3
"""Stage 3 of the registry scan: static code scan of PyPI release archives.

Safety model (designed to run on a normal Windows machine, no VM):
- A package is NEVER installed, imported or executed.
- Archives are downloaded into memory and read in memory (zipfile / tarfile on
  BytesIO). Nothing is extracted to disk, so there is no file for antivirus to
  quarantine and no path-traversal risk.
- Python code is only parsed (ast.parse), never compiled or run.
- Size / member-count limits guard against archive bombs.
- Evidence is stored defanged (hxxp://, [.]) and truncated; payloads are never
  stored, only the SHA-256 of the file they came from.

Findings are review hints, not proof. A human confirms before anything is reported.

Examples:
    python code_scan.py --names suspicious-pkg another-pkg --out data/sweep/scan.jsonl
    python code_scan.py --candidates data/sweep/candidates.jsonl --out data/sweep/scan.jsonl
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import math
import re
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
import warnings
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
from typing import Iterator

import detector

__version__ = "0.3"

# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------
MAX_ARCHIVE_BYTES = 25 * 1024 * 1024
MAX_MEMBERS = 5000
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 60 * 1024 * 1024
MAX_NESTING = 1
CODE_SUFFIXES = (".py", ".pyw", ".pth")
SCRIPT_SUFFIXES = (".ps1", ".vbs", ".bat", ".cmd", ".sh")
BINARY_SUFFIXES = (".exe", ".scr", ".dll", ".so", ".dylib", ".bin")
ARCHIVE_SUFFIXES = (".whl", ".zip", ".egg", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
# Weight of each rule. A rule counts once per package (its strongest occurrence).
RULE_WEIGHTS = {
    "exec_obfuscated": 6,      # exec/eval of decoded / decompressed / packed data
    "download_exec": 6,        # fetched content executed, or downloaded file run
    "pth_code_exec": 6,        # .pth file that runs code at every interpreter start
    "setup_shell_suspicious": 6,  # install-time shell command with download / reverse shell / encoded payload
    "exfil_endpoint": 6,       # webhook / paste / tunnel / OAST endpoint or raw public-IP URL
    "persistence": 5,          # Run keys, Startup folder, LaunchAgents, encoded PowerShell, Defender exclusions
    "credential_access": 5,    # browser stores, tokens, wallets, ssh/cloud credential files
    "packed_payload": 5,       # huge single line + several decoder/crypto imports (packer output)
    "install_hook_exec": 4,    # setup.py command class running network / exec / suspicious commands
    "setup_network": 4,        # network access from setup.py (runs at install time)
    "recon_beacon": 4,         # host/user info collected in a file that uses the network
    "shell_download": 3,       # "curl ... | sh" style download-and-run strings
    "obfuscation": 3,          # opaque blobs, pyarmor, very long lines
    "bundled_executable": 2,   # Windows executables shipped in the package
    "setup_process": 1,        # ordinary subprocess / os.system in setup.py (build steps are common)
    "dynamic_import": 0.5,     # __import__/importlib with computed names
}
# How much a finding counts, by where the file runs. Test / example / doc files
# do not run at install or import time, and they routinely contain attack
# strings on purpose (security tests), so they count little.
CONTEXT_FACTOR = {"install": 1.0, "startup": 1.0, "import": 0.8, "module": 0.6, "other": 0.5, "test": 0.2}
LIKELY_MALICIOUS_SCORE = 7.0
REVIEW_SCORE = 3.0
CLEAN, REVIEW, LIKELY_MALICIOUS, SCAN_ERROR = "CLEAN", "REVIEW", "LIKELY_MALICIOUS", "SCAN_ERROR"

DECODERS = {
    "base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.a85decode", "base64.b85decode",
    "base64.decodebytes", "base64.urlsafe_b64decode", "base64.standard_b64decode", "codecs.decode",
    "zlib.decompress", "gzip.decompress", "lzma.decompress", "bz2.decompress", "marshal.loads",
    "bytes.fromhex", "binascii.unhexlify", "binascii.a2b_base64", "binascii.a2b_hex", "pickle.loads",
}
PACKER_MODULES = {"base64", "marshal", "zlib", "lzma", "bz2", "gzip", "binascii", "codecs", "cryptography"}
EXEC_SINKS = {"exec", "eval", "compile", "builtins.exec", "builtins.eval", "execfile"}
NETWORK_CALLS = {
    "urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.request.Request", "urllib.urlopen",
    "urllib.urlretrieve", "urllib2.urlopen", "urlopen", "urlretrieve",
    "requests.get", "requests.post", "requests.put", "requests.request", "requests.Session", "requests.patch",
    "httpx.get", "httpx.post", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession",
    "http.client.HTTPConnection", "http.client.HTTPSConnection", "httplib.HTTPConnection",
    "socket.socket", "socket.create_connection", "urllib3.PoolManager", "urllib3.request",
    "ftplib.FTP", "smtplib.SMTP", "smtplib.SMTP_SSL", "dns.resolver.resolve", "dns.resolver.query",
    "socket.gethostbyname", "socket.getaddrinfo", "websocket.create_connection",
}
PROCESS_CALLS = {
    "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput",
    "os.system", "os.popen", "os.startfile", "os.execv", "os.execve", "os.execl", "os.execlp",
    "os.execvp", "os.spawnl", "os.spawnv", "os.spawnve", "pty.spawn", "commands.getoutput",
    "ctypes.windll.shell32.ShellExecuteW", "win32api.ShellExecute",
}
RECON_CALLS = {"socket.gethostname", "getpass.getuser", "os.getlogin", "platform.node", "platform.uname",
               "uuid.getnode", "os.uname", "platform.platform"}
INSTALL_COMMANDS = {"install", "develop", "egg_info", "build_py", "sdist", "build_ext", "bdist_wheel",
                    "easy_install", "build"}
TEST_DIRS = {"test", "tests", "testing", "example", "examples", "doc", "docs", "benchmark", "benchmarks",
             "demo", "demos", "samples"}
# Shell-command content that ordinary build steps (make, cmake, pkg-config, git) do not contain.
SUSPICIOUS_CMD_RE = re.compile(
    r"(\bcurl\b|\bwget\b|powershell|/dev/tcp|\bnc\s+-|\bnc\s+\d|\bncat\b|bash\s+-i|base64|certutil|mshta|"
    r"\.exe\b|https?://|chmod\s+\+x|/tmp/|\bstart\s+\S|rundll32|regsvr32|\bb64d|decode\()", re.IGNORECASE)

EXFIL_RE = re.compile(
    r"(discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw|paste\.ee/r|"
    r"\btransfer\.sh\b|webhook\.site|pipedream\.net|requestbin|hookbin|ngrok(?:-free)?\.(?:io|app|dev)|"
    r"\boast\.(?:fun|me|pro|online|site|live)\b|interact\.sh\b|burpcollaborator\.net|oastify\.com|"
    r"canarytokens\.com|dnslog\.cn|ceye\.io|gofile\.io|anonfiles\.com|0x0\.st\b|\bfile\.io/|"
    r"bashupload\.com|\btemp\.sh\b|serveo\.net|localtunnel\.me|trycloudflare\.com|"
    r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/\"']|$))", re.IGNORECASE)
# Loopback, private, CGNAT, documentation (RFC 5737), benchmarking ranges and well-known public resolvers.
PRIVATE_IP_RE = re.compile(r"https?://(?:127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|"
                           r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|"
                           r"198\.1[89]\.|1\.2\.3\.4|8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|93\.184\.216\.34|255\.)",
                           re.IGNORECASE)
# Case-sensitive on purpose: "nonlocal state" must not match Chrome's "Local State" file.
_SEP = r"[\\/]+"
CREDENTIAL_RE = re.compile(
    r"(Login Data|Local State|" + _SEP + r"Cookies\b|Google" + _SEP + r"Chrome" + _SEP + r"User Data|"
    r"BraveSoftware" + _SEP + r"Brave-Browser|Mozilla" + _SEP + r"Firefox" + _SEP + r"Profiles|logins\.json|"
    r"key4\.db|discord(?:canary|ptb)?" + _SEP + r"Local Storage|Local Storage" + _SEP + r"leveldb|"
    r"\.ssh" + _SEP + r"id_(?:rsa|ed25519|ecdsa)|\.aws" + _SEP + r"credentials|\.git-credentials|wallet\.dat|"
    r"Exodus" + _SEP + r"exodus\.wallet|Electrum" + _SEP + r"wallets|nkbihfbeogaeaoehlefnkodbefgpgknn|"
    r"Telegram Desktop" + _SEP + r"tdata|Steam" + _SEP + r"config|keychain-db|[Mm]eta[Mm]ask)")
PERSISTENCE_RE = re.compile(
    r"(CurrentVersion" + _SEP + r"Run\b|Start Menu" + _SEP + r"Programs" + _SEP + r"Startup|"
    r"schtasks\s+/create|crontab\s+-[lr]?\s*-?|"
    r"Library/LaunchAgents/|>>\s*~?/?\S*\.(?:bashrc|zshrc|profile)|-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}|"
    r"certutil\s+-urlcache|bitsadmin\s+/transfer|mshta\s+http|\biex\s*\(|DownloadString\(|"
    r"Add-MpPreference\s+-ExclusionPath)", re.IGNORECASE)
SHELL_DOWNLOAD_RE = re.compile(r"(?:curl|wget)\s[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", re.IGNORECASE)
PYARMOR_RE = re.compile(r"(__pyarmor__|pyarmor_runtime|from pytransform import)")
BASE64ISH_RE = re.compile(r"[A-Za-z0-9+/=_\-\\x\s]+")
URL_RE = re.compile(r"https?://", re.IGNORECASE)

warnings.filterwarnings("ignore", category=SyntaxWarning)


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    rule: str
    path: str
    line: int
    context: str
    evidence: str

    @property
    def weighted(self) -> float:
        return RULE_WEIGHTS[self.rule] * CONTEXT_FACTOR.get(self.context, 0.5)


@dataclass
class ScanResult:
    name: str
    version: str = ""
    filename: str = ""
    sha256: str = ""
    file_url: str = ""
    verdict: str = CLEAN
    score: float = 0.0
    rules: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    files_scanned: int = 0
    notes: list[str] = field(default_factory=list)
    scanned_at_utc: str = ""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def defang(text: str, limit: int = 140) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"(?i)http", "hxxp", text)
    text = re.sub(r"(?<=[A-Za-z0-9])\.(?=(?:com|net|org|io|sh|me|site|app|dev|cn|fun|pro|live|st)\b)", "[.]", text)
    return text[:limit] + ("..." if len(text) > limit else "")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def first_match(regex: re.Pattern, text: str) -> re.Match | None:
    """First match that is not a loopback / private / documentation address."""
    for m in regex.finditer(text):
        if regex is EXFIL_RE and PRIVATE_IP_RE.match(m.group(0)):
            continue
        return m
    return None


def file_context(path: str) -> str:
    p = PurePosixPath(path.replace("\\", "/"))
    name = p.name.lower()
    if any(part.lower() in TEST_DIRS for part in p.parts[:-1]) or name.startswith("test_") or \
            name.endswith("_test.py") or name == "conftest.py":
        return "test"
    if name == "setup.py":
        return "install"
    if name.endswith(".pth"):
        return "startup"
    if name == "__init__.py":
        return "import"
    if name.endswith((".py", ".pyw")):
        return "module"
    return "other"


def _is_archive(name: str) -> bool:
    return name.lower().endswith(ARCHIVE_SUFFIXES)


# ---------------------------------------------------------------------------
# In-memory archive reading
# ---------------------------------------------------------------------------
def iter_archive_files(data: bytes, filename: str, pwd: bytes | None = None, depth: int = 0,
                       budget: list[int] | None = None, notes: list[str] | None = None) -> Iterator[tuple[str, bytes]]:
    """Yield (path, content) of interesting members, entirely in memory.

    Code files are returned in full (up to MAX_FILE_BYTES); executables only by
    name (content b""). Nested archives are opened up to MAX_NESTING levels.
    """
    budget = budget if budget is not None else [MAX_TOTAL_BYTES]
    notes = notes if notes is not None else []
    lower = filename.lower()
    members: list[tuple[str, int, object]] = []
    try:
        if lower.endswith((".whl", ".zip", ".egg")) or zipfile.is_zipfile(io.BytesIO(data)):
            zf = zipfile.ZipFile(io.BytesIO(data))
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if len(infos) > MAX_MEMBERS:
                notes.append(f"too_many_members({len(infos)})")
                infos = infos[:MAX_MEMBERS]

            def read_zip(info, limit, zf=zf):
                with zf.open(info, pwd=pwd) as fh:
                    return fh.read(limit)
            members = [(i.filename, i.file_size, (read_zip, i)) for i in infos]
        else:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
            infos = []
            for i, m in enumerate(tf):
                if i >= MAX_MEMBERS:
                    notes.append("too_many_members")
                    break
                if m.isfile():
                    infos.append(m)

            def read_tar(m, limit, tf=tf):
                fh = tf.extractfile(m)  # file object in memory; nothing is written to disk
                return fh.read(limit) if fh else b""
            members = [(m.name, m.size, (read_tar, m)) for m in infos]
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, ValueError, RuntimeError) as exc:
        notes.append(f"unreadable_archive({type(exc).__name__})")
        return

    for path, size, (reader, handle) in members:
        lower_path = path.lower()
        if lower_path.endswith(BINARY_SUFFIXES):
            yield path, b""  # only the name is used
            continue
        is_code = lower_path.endswith(CODE_SUFFIXES + SCRIPT_SUFFIXES)
        is_nested = _is_archive(lower_path) and depth < MAX_NESTING
        if not (is_code or is_nested):
            continue
        limit = MAX_ARCHIVE_BYTES if is_nested else MAX_FILE_BYTES
        if size > limit:
            notes.append(f"skipped_large({PurePosixPath(path).name})")
            continue
        if budget[0] <= 0:
            notes.append("total_size_budget_exhausted")
            return
        try:
            content = reader(handle, limit + 1)
        except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, ValueError, RuntimeError, KeyError) as exc:
            notes.append(f"unreadable_member({type(exc).__name__})")
            continue
        budget[0] -= len(content)
        if is_nested:
            yield from iter_archive_files(content, path, None, depth + 1, budget, notes)
        elif lower_path.endswith(SCRIPT_SUFFIXES):
            yield path + "::script", content
        else:
            yield path, content


# ---------------------------------------------------------------------------
# Python analysis
# ---------------------------------------------------------------------------
class _Analyzer(ast.NodeVisitor):
    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.calls: list[tuple[str, ast.Call]] = []
        self.strings: list[tuple[str, int]] = []
        self.install_classes: list[ast.ClassDef] = []
        self.imported: set[str] = set()
        self.docstring_ids: set[int] = set()

    def visit(self, node: ast.AST):  # type: ignore[override]
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and \
                    isinstance(body[0].value.value, str):
                self.docstring_ids.add(id(body[0].value))
        return super().visit(node)

    # -- names ------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            self.imported.add(a.name.split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        self.imported.add(mod.split(".")[0])
        for a in node.names:
            self.aliases[a.asname or a.name] = f"{mod}.{a.name}" if mod else a.name
        self.generic_visit(node)

    def dotted(self, node: ast.AST) -> str:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
        elif isinstance(node, ast.Call):
            # __import__('base64').b64decode  /  importlib.import_module('os').system
            inner = self.dotted(node.func)
            if inner in ("__import__", "importlib.import_module") and node.args and \
                    isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                parts.append(node.args[0].value)
            else:
                return ""
        elif isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            parts.append("bytes")
        else:
            return ""
        return ".".join(reversed(parts))

    # -- collection ---------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        self.calls.append((self.dotted(node.func), node))
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if id(node) in self.docstring_ids:
            return
        if isinstance(node.value, str):
            self.strings.append((node.value, getattr(node, "lineno", 0)))
        elif isinstance(node.value, bytes):
            self.strings.append((node.value.decode("latin-1"), getattr(node, "lineno", 0)))

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        bases = {self.dotted(b).split(".")[-1] for b in node.bases}
        if bases & INSTALL_COMMANDS:
            self.install_classes.append(node)
        self.generic_visit(node)


def _subtree_calls(analyzer: _Analyzer, node: ast.AST) -> set[str]:
    return {analyzer.dotted(n.func) for n in ast.walk(node) if isinstance(n, ast.Call)}


def is_opaque(value: str | bytes, min_len: int = 200) -> bool:
    """Encoded / packed data (base64, hex, compressed bytes) rather than prose or source code."""
    if len(value) < min_len:
        return False
    if isinstance(value, bytes):
        return shannon_entropy(value.decode("latin-1")) > 5.0
    return BASE64ISH_RE.fullmatch(value.strip()) is not None and shannon_entropy(value) > 3.5


def _has_opaque_string(node: ast.AST, min_len: int = 200) -> bool:
    return any(isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and is_opaque(n.value, min_len)
               for n in ast.walk(node))


def _line_of(text: str, lineno: int) -> str:
    lines = text.splitlines()
    return lines[lineno - 1] if 0 < lineno <= len(lines) else ""


def analyze_python(path: str, source: str) -> list[Finding]:
    """Static analysis of one Python file. Never compiles or executes it."""
    ctx = file_context(path)
    findings: list[Finding] = []

    def add(rule: str, line: int, evidence: str) -> None:
        findings.append(Finding(rule, path, line, ctx, defang(evidence)))

    rule_regexes = (("exfil_endpoint", EXFIL_RE), ("credential_access", CREDENTIAL_RE),
                    ("persistence", PERSISTENCE_RE), ("shell_download", SHELL_DOWNLOAD_RE))
    if PYARMOR_RE.search(source):
        add("obfuscation", 1, "pyarmor runtime marker")
    longest = max((len(l) for l in source.splitlines()), default=0)

    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
        # Fallback for files that do not parse (Python 2 code, deliberate breakage): text rules on everything.
        for rule, regex in rule_regexes:
            m = first_match(regex, source)
            if m:
                line = source.count("\n", 0, m.start()) + 1
                add(rule, line, _line_of(source, line) or m.group(0))
        if re.search(r"\bexec\s*\(.{0,80}(b64decode|decompress|fromhex|marshal\.loads)", source):
            add("exec_obfuscated", 0, "exec(...decode...) in unparsable file")
        if longest > 5000:
            add("obfuscation", 0, f"line of {longest} characters")
        return findings

    an = _Analyzer()
    try:
        an.visit(tree)
    except RecursionError:
        add("obfuscation", 0, "AST too deeply nested")
        return findings

    # Text rules run on string literals only (comments and docstrings are ignored).
    for value, line in an.strings:
        for rule, regex in rule_regexes:
            if any(f.rule == rule for f in findings):
                continue
            m = first_match(regex, value)
            if m:
                add(rule, line, _line_of(source, line) or m.group(0))

    names = {n for n, _ in an.calls}
    uses_network = bool(names & NETWORK_CALLS) or any(n.startswith(("requests.", "httpx.", "aiohttp."))
                                                      for n in names)
    packers = an.imported & PACKER_MODULES
    if longest > 5000:
        # >10k-char lines in files that run at install/import/start-up: packer output (dev split: 0 popular
        # packages, many malicious ones).
        if len(packers) >= 2 or (names & EXEC_SINKS and packers) or \
                (longest > 10000 and ctx in ("install", "import", "startup")):
            add("packed_payload", 0, f"line of {longest} characters with {sorted(packers)} imports")
        else:
            add("obfuscation", 0, f"line of {longest} characters")
    has_blob = any(is_opaque(v, 500) for v, _ in an.strings)
    writes_binary = "'wb'" in source or '"wb"' in source or "urlretrieve" in source

    for name, call in an.calls:
        line = getattr(call, "lineno", 0)
        text = _line_of(source, line)
        if name in EXEC_SINKS and call.args:
            arg = call.args[0]
            inner = _subtree_calls(an, arg)
            if inner & DECODERS or _has_opaque_string(arg):
                add("exec_obfuscated", line, text)
            elif inner & NETWORK_CALLS or any(i.startswith(("requests.", "httpx.")) for i in inner) or \
                    (uses_network and isinstance(arg, ast.Attribute) and arg.attr in ("text", "content")):
                add("download_exec", line, text)
            elif has_blob and not isinstance(arg, ast.Constant) and ctx != "test":
                add("exec_obfuscated", line, text + "  [exec + encoded blob in same file]")
        elif name in ("marshal.loads", "pickle.loads") and ctx in ("install", "startup", "import"):
            add("obfuscation", line, text)
        elif name in ("__import__", "importlib.import_module") and call.args and \
                not isinstance(call.args[0], ast.Constant):
            add("dynamic_import", line, text)
        elif name in PROCESS_CALLS:
            call_src = ast.get_source_segment(source, call) or text
            if _subtree_calls(an, call) & DECODERS:
                add("exec_obfuscated", line, text)
            elif uses_network and writes_binary and \
                    re.search(r"\.exe\b|chmod|startfile|/tmp/|powershell", call_src, re.IGNORECASE):
                add("download_exec", line, text)
            elif ctx == "install" and SUSPICIOUS_CMD_RE.search(call_src):
                add("setup_shell_suspicious", line, text)
            elif ctx == "install":
                add("setup_process", line, text)
        if ctx == "install" and (name in NETWORK_CALLS or name.startswith(("requests.", "httpx."))):
            add("setup_network", line, text)

    # Command classes in setup.py overriding install steps with network / exec / suspicious commands.
    if ctx == "install":
        for cls in an.install_classes:
            inner = _subtree_calls(an, cls)
            seg = ast.get_source_segment(source, cls) or ""
            if inner & (NETWORK_CALLS | EXEC_SINKS) or (inner & PROCESS_CALLS and SUSPICIOUS_CMD_RE.search(seg)):
                add("install_hook_exec", cls.lineno,
                    f"class {cls.name}: {sorted(inner & (PROCESS_CALLS | NETWORK_CALLS | EXEC_SINKS))}")

    if uses_network and names & RECON_CALLS:
        add("recon_beacon", 0, f"collects {sorted(names & RECON_CALLS)} and uses network")

    # Long encoded literals combined with a decoder are a classic packed payload.
    if names & DECODERS:
        for value, line in an.strings:
            if is_opaque(value, 1000):
                add("obfuscation", line, f"{len(value)}-char encoded literal decoded at runtime")
                break
    return findings


def analyze_pth(path: str, source: str) -> list[Finding]:
    """.pth lines starting with 'import' are executed by site.py at every interpreter start."""
    findings = []
    for i, line in enumerate(source.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("import ", "import\t")):
            # Plain path-hook lines (e.g. setuptools' distutils-precedence, editable installs) are common.
            benign = re.fullmatch(r"import\s+[\w.]+(\s*;\s*[\w.]+\.\w+\(\s*\))?", stripped) is not None
            risky = any(k in stripped for k in ("exec", "base64", "subprocess", "urllib", "socket", "os.system",
                                               "__import__", "decode", "compile"))
            if risky or not benign:
                findings.append(Finding("pth_code_exec", path, i, "startup", defang(stripped)))
                findings.extend(f for f in analyze_python(path, stripped) if f.rule != "obfuscation")
    return findings


def analyze_script(path: str, source: str) -> list[Finding]:
    findings = []
    for rule, regex in (("exfil_endpoint", EXFIL_RE), ("persistence", PERSISTENCE_RE),
                        ("credential_access", CREDENTIAL_RE)):
        m = first_match(regex, source)
        if m:
            line = source.count("\n", 0, m.start()) + 1
            findings.append(Finding(rule, path, line, "other", defang(_line_of(source, line))))
    return findings


# ---------------------------------------------------------------------------
# Package-level scoring
# ---------------------------------------------------------------------------
def score_findings(findings: list[Finding]) -> tuple[float, list[str]]:
    best: dict[str, float] = {}
    for f in findings:
        best[f.rule] = max(best.get(f.rule, 0.0), f.weighted)
    # Credentials only matter strongly when the package also talks to the network.
    if "credential_access" in best and not ({"exfil_endpoint", "setup_network", "download_exec", "recon_beacon"}
                                           & set(best)) and not any(f.rule == "credential_access" and
                                                                    f.context in ("install", "startup") for f in findings):
        best["credential_access"] = min(best["credential_access"], 2.0)
    return round(sum(best.values()), 2), sorted(best, key=lambda r: -best[r])


def verdict_for(score: float) -> str:
    if score >= LIKELY_MALICIOUS_SCORE:
        return LIKELY_MALICIOUS
    if score >= REVIEW_SCORE:
        return REVIEW
    return CLEAN


def scan_archive_bytes(name: str, data: bytes, filename: str, pwd: bytes | None = None,
                       version: str = "") -> ScanResult:
    notes: list[str] = []
    findings: list[Finding] = []
    scanned = 0
    for path, content in iter_archive_files(data, filename, pwd=pwd, notes=notes):
        lower = path.lower()
        if lower.endswith(BINARY_SUFFIXES) and not content:
            if lower.endswith((".exe", ".scr")):
                findings.append(Finding("bundled_executable", path, 0, "other", PurePosixPath(path).name))
            continue
        if len(content) > MAX_FILE_BYTES:
            notes.append(f"skipped_large({PurePosixPath(path).name})")
            continue
        text = content.decode("utf-8", errors="replace")
        scanned += 1
        if path.endswith("::script"):
            findings.extend(analyze_script(path[:-8], text))
        elif lower.endswith(".pth"):
            findings.extend(analyze_pth(path, text))
        else:
            findings.extend(analyze_python(path, text))
    score, rules = score_findings(findings)
    findings.sort(key=lambda f: -f.weighted)
    return ScanResult(
        name=name, version=version, filename=filename, sha256=hashlib.sha256(data).hexdigest(),
        verdict=verdict_for(score), score=score, rules=rules,
        findings=[{**asdict(f), "weighted": f.weighted} for f in findings[:25]],
        files_scanned=scanned, notes=sorted(set(notes))[:10], scanned_at_utc=detector._now_iso())


# ---------------------------------------------------------------------------
# Downloading from PyPI (into memory)
# ---------------------------------------------------------------------------
def choose_file(files: list[dict]) -> dict | None:
    """Prefer the sdist (it carries setup.py, the main install-time vector), else a pure wheel."""
    usable = [f for f in files if f.get("url") and not f.get("yanked") and
              (f.get("size") or 0) <= MAX_ARCHIVE_BYTES and _is_archive(f.get("filename", ""))]
    if not usable:
        return None

    def rank(f: dict) -> tuple:
        fn = f.get("filename", "").lower()
        return (f.get("packagetype") != "sdist", "none-any" not in fn, f.get("size") or 0)
    return sorted(usable, key=rank)[0]


def download_bytes(url: str, timeout: float = 60.0, retries: int = 2) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": detector.USER_AGENT})
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                data = resp.read(MAX_ARCHIVE_BYTES + 1)
                if len(data) > MAX_ARCHIVE_BYTES:
                    raise ValueError("archive larger than limit")
                return data
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last = exc
            time.sleep(2 * (attempt + 1))
    raise OSError(f"download failed: {last}")


def scan_record(record: dict) -> ScanResult:
    """Scan the latest release of a sweep record (or a {'name', 'files'} dict)."""
    name = record["name"]
    chosen = choose_file(record.get("files") or [])
    if chosen is None:
        return ScanResult(name=name, version=record.get("version", ""), verdict=SCAN_ERROR,
                          notes=["no_usable_file"], scanned_at_utc=detector._now_iso())
    try:
        data = download_bytes(chosen["url"])
    except (OSError, ValueError) as exc:
        return ScanResult(name=name, version=record.get("version", ""), filename=chosen["filename"],
                          verdict=SCAN_ERROR, notes=[str(exc)[:120]], scanned_at_utc=detector._now_iso())
    if chosen.get("sha256") and hashlib.sha256(data).hexdigest() != chosen["sha256"]:
        return ScanResult(name=name, filename=chosen["filename"], verdict=SCAN_ERROR,
                          notes=["sha256_mismatch"], scanned_at_utc=detector._now_iso())
    try:
        result = scan_archive_bytes(name, data, chosen["filename"], version=record.get("version", ""))
        result.file_url = chosen["url"]
        return result
    except Exception as exc:  # a hostile archive must never stop the whole scan
        return ScanResult(name=name, filename=chosen["filename"], verdict=SCAN_ERROR,
                          notes=[f"scanner_error({type(exc).__name__}: {str(exc)[:80]})"],
                          scanned_at_utc=detector._now_iso())


def record_for_name(name: str) -> dict:
    kind, payload, reason, _ = detector.fetch_pypi(name, timeout=30, retries=2)
    if kind != "ok" or payload is None:
        return {"name": name, "files": []}
    import pypi_sweep
    return {"name": name, "version": str((payload.get("info") or {}).get("version") or ""),
            "files": pypi_sweep.latest_files(payload)}


def scan_many(records: list[dict], out_path, workers: int = 8) -> Counter:
    from pathlib import Path
    out_path = Path(out_path)
    done = set()
    if out_path.exists():
        for line in out_path.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["name"])
            except (json.JSONDecodeError, KeyError):
                pass
    todo = [r for r in records if r["name"] not in done]
    print(f"[scan] {len(records)} candidates, {len(done)} done, {len(todo)} to scan", file=sys.stderr)
    counts: Counter = Counter()
    lock = threading.Lock()
    started = time.time()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as fh, ThreadPoolExecutor(workers) as pool:
        for i, res in enumerate(pool.map(scan_record, todo), 1):
            with lock:
                fh.write(json.dumps(asdict(res), ensure_ascii=False) + "\n")
                counts[res.verdict] += 1
            if i % 200 == 0:
                fh.flush()
                rate = i / max(time.time() - started, 1e-6)
                print(f"[scan] {i}/{len(todo)} {rate:.1f}/s ETA {(len(todo) - i) / max(rate, 1e-6) / 60:.0f} min "
                      f"{dict(counts)}", file=sys.stderr, flush=True)
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--names", nargs="+", help="PyPI project names to scan (latest release)")
    src.add_argument("--candidates", help="JSONL of sweep records / candidates (needs 'name' and 'files')")
    parser.add_argument("--out", default="data/sweep/scan.jsonl")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    if args.names:
        records = [record_for_name(n) for n in args.names]
    else:
        with open(args.candidates, encoding="utf-8") as fh:
            records = [json.loads(l) for l in fh if l.strip()]
    counts = scan_many(records, args.out, args.workers)
    print(f"Done: {dict(counts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
