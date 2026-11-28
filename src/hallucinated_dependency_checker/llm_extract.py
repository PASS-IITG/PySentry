"""Extract package candidates from a raw LLM chat response (Markdown text).

LLMs mention dependencies in several places, so the extractor looks at all of them:
  1. Python code blocks         -> import statements (AST, with a regex fallback
                                   for snippets that do not parse)
  2. pip / uv / poetry commands  -> `pip install x y`, `!pip install x`, `poetry add x`
  3. requirements-style blocks   -> ```txt / ```requirements blocks of package lines
  4. "Dependencies" lists        -> bullet lists under a heading such as
                                   "Third-party dependencies:", or "Requirements: a, b"

Module names that the same response defines itself (e.g. it shows `utils.py`)
are labelled local. Nothing is executed or installed.
"""
from __future__ import annotations

import re
import shlex

import detector as d

FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*([\w+\-.#]*)[^\n]*\n(.*?)^[ \t]*\1[ \t]*$", re.M | re.S)
PY_LANGS = {"python", "py", "python3", "py3", "ipython", "pycon"}
SHELL_LANGS = {"bash", "sh", "shell", "console", "zsh", "powershell", "ps1", "pwsh", "cmd", "bat", "terminal"}
REQ_LANGS = {"txt", "text", "requirements", "pip-requirements", "plaintext", "plain"}

INSTALL_RE = re.compile(
    r"(?:^|[\s`$>!(])(?:python3?(?:\.\d+)?\s+-m\s+)?(?:uv\s+)?pip3?\s+install\s+([^\n`]+)"
    r"|(?:^|[\s`$>!(])(?:poetry|uv|pdm|pipenv)\s+(?:add|install)\s+([^\n`]+)",
    re.I | re.M,
)
# pip options that consume the following argument
PIP_ARG_OPTIONS = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                   "--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root",
                   "--platform", "--python-version", "--implementation", "--abi", "--group"}
SHELL_STOP = {"&&", "||", ";", "|", ">", ">>", "2>&1", "#"}

IMPORT_LINE_RE = re.compile(
    r"^[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b"
    r"|import[ \t]+([A-Za-z_][\w.]*(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*)*))", re.M)
REQ_LINE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*(([<>=!~]=?|===)\s*[\w.*+!-]+\s*,?\s*)*(;.*)?(\s+#.*)?$")
DEP_HEADING_RE = re.compile(
    r"(third[- ]party|dependenc|requirement|install|packages?\b|librar(y|ies)|pip\b)", re.I)
BULLET_RE = re.compile(r"^\s*(?:[-*+•]|\d+[.)])\s+(.*)$")
PACKAGE_TOKEN_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:[<>=!~].*)?$")
NAME_TOKEN_RE = re.compile(r"^[`*_\"']*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?")
# A module counts as defined by the response itself only when `name.py` appears
# in a file-like context, not merely in prose such as "the `web3.py` library".
FILE_LINE_RE = re.compile(r"^[ \t>#*`_]*(?:file:?\s*)?[`*_]*([A-Za-z_]\w*)\.py[`*_ \t:]*$", re.M | re.I)
FILE_PHRASE_RE = re.compile(
    r"(?:save[sd]?|create|creating|named|called|name it|file|into|python3?)\s+"
    r"(?:(?:it|this|the following|the code|the script|a file|the file|a new file|as|named|called)\s+)*"
    r"[`*\"']*([A-Za-z_]\w*)\.py\b", re.I)
CODE_COMMENT_FILE_RE = re.compile(r"^[ \t]*#[ \t]*(?:file(?:name)?:?[ \t]*)?([A-Za-z_]\w*)\.py\b", re.M | re.I)

# Words that appear first in dependency bullets but are not package names.
NOT_PACKAGES = {"python", "none", "no", "pip", "the", "standard", "stdlib", "built-in", "builtin",
                "builtins", "only", "optional", "install", "run", "use", "for", "and", "a", "an",
                "or", "with", "all", "any", "this", "these", "it", "you", "yes", "note", "see"}


# When one package is found in several places, show the most "installable" spelling.
SPELLING_PRIORITY = {"python_code": 0, "dependency_list": 1, "requirements_block": 2, "install_command": 3}


def _local_module_names(text: str) -> set[str]:
    """Module names the response presents as its own files."""
    names: set[str] = set()
    lines = text.splitlines()
    for i, line in enumerate(lines):
        match = FILE_LINE_RE.match(line)
        if not match or BULLET_RE.match(line):
            continue
        # A bare filename line counts when a code block follows shortly after it.
        following = [ln for ln in lines[i + 1:i + 4] if ln.strip()]
        if following and following[0].lstrip().startswith(("```", "~~~")):
            names.add(match.group(1))
    names.update(FILE_PHRASE_RE.findall(text))
    for block in FENCE_RE.finditer(text):
        names.update(CODE_COMMENT_FILE_RE.findall(block.group(3)))
    return names - {"setup", "__init__", "conftest", "manage"}


def _candidate(name: str, source: str, import_name: str = "", kind: str = "pypi") -> dict[str, str]:
    return {"import_name": import_name, "distribution_name": name, "source": source, "kind": kind}


def _looks_like_python(code: str) -> bool:
    return bool(IMPORT_LINE_RE.search(code)) or bool(re.search(r"^\s*(def|class)\s+\w+", code, re.M))


def _python_candidates(code: str, local_names: set[str]) -> list[dict[str, str]]:
    # Notebook lines (!pip, %pip) are not Python syntax; they are handled by INSTALL_RE.
    cleaned = "\n".join("" if line.lstrip().startswith(("!", "%")) else line for line in code.splitlines())
    try:
        found = d.extract_import_candidates(cleaned, None, local_names)
    except ValueError:
        # Snippet does not parse (truncated code, `...`, mixed prose): rebuild
        # just its import lines and parse those instead.
        lines = []
        for match in IMPORT_LINE_RE.finditer(cleaned):
            if match.group(1):
                lines.append(f"import {match.group(1)}")
            else:
                lines.extend(f"import {m.strip()}" for m in match.group(2).split(","))
        try:
            found = d.extract_import_candidates("\n".join(lines), None, local_names)
        except ValueError:
            found = []
    for item in found:
        item["source"] = "python_code"
    return found


def _install_candidates(text: str) -> list[dict[str, str]]:
    found = []
    for match in INSTALL_RE.finditer(text):
        args = match.group(1) or match.group(2) or ""
        try:
            tokens = shlex.split(args, posix=True)
        except ValueError:
            tokens = args.split()
        skip_next = False
        for token in tokens:
            if skip_next:
                skip_next = False
                continue
            if token in SHELL_STOP or token.startswith("#"):
                break
            if token.startswith("-"):
                if token in PIP_ARG_OPTIONS:
                    skip_next = True
                continue
            token = token.strip(",")
            for item in d.extract_requirements_candidates(token):
                item["source"] = "install_command"
                found.append(item)
    return found


def _requirements_block_candidates(code: str) -> list[dict[str, str]]:
    found = d.extract_requirements_candidates(code)
    for item in found:
        item["source"] = "requirements_block"
    return found


def _is_requirements_block(lang: str, code: str) -> bool:
    lines = [ln.strip() for ln in code.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return False
    all_req = all(REQ_LINE_RE.match(ln) for ln in lines)
    return (lang in REQ_LANGS or lang == "") and all_req and not _looks_like_python(code)


def _name_from_bullet(text: str) -> str | None:
    """Package name at the start of a list item, or None.

    To avoid reading ordinary steps ("1. Load the data") as packages, the name
    must be formatted as code/bold, or be the whole item, or be followed by a
    separator / version specifier ("requests - HTTP", "numpy>=1.26", "rich (UI)").
    """
    text = text.strip()
    lowered = text.lower()
    if "standard library" in lowered or "built-in" in lowered or "builtin" in lowered:
        return None
    # 1. The item's leading name wins ("`requests` - HTTP", "**eccodes**: needed by `cfgrib`").
    lead_code = re.match(r"^`([^`\s]+)`", text)
    if lead_code:
        token = PACKAGE_TOKEN_RE.match(lead_code.group(1))
        return _clean_list_name(token.group(1)) if token else None
    bold = re.match(r"^\*\*([^*]+)\*\*", text) or re.match(r"^__([^_]+)__", text)
    if bold:
        inner = bold.group(1).strip().rstrip(":")
        if " " not in inner and re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", inner):
            return _clean_list_name(inner)
        # 2. A multi-word bold title is a display name ("**Adafruit DHT Library**",
        #    "**OpenCV (cv2)**"); use a code-formatted name in the item if there is one.
        for code in re.findall(r"`([^`\s]+)`", text):
            token = PACKAGE_TOKEN_RE.match(code)
            if token:
                return _clean_list_name(token.group(1))
        return None
    # 3. Plain text: the name must be the whole item or be followed by a
    #    separator / version specifier ("requests - HTTP", "numpy>=1.26").
    match = NAME_TOKEN_RE.match(text)
    if not match:
        return None
    rest = text[match.end():].lstrip("`*_\"'")
    if not (rest.strip() == "" or re.match(r"^\s*(?:[-–—:(,]|[<>=~!]=?|\[)", rest)):
        return None
    return _clean_list_name(match.group(1))


def _clean_list_name(name: str) -> str | None:
    name = name.rstrip(".:-")
    # "web3.py" / "discord.py" style project names are ambiguous display names;
    # the code's imports and pip commands identify the package more reliably.
    if not name or name.lower().endswith(".py") or name.lower() in NOT_PACKAGES or name.isdigit():
        return None
    if name in d.STDLIB:
        return None
    return name


def _dependency_list_candidates(prose: str) -> list[dict[str, str]]:
    """Bullet lists that follow a dependency heading, plus 'Dependencies: a, b' lines."""
    found = []
    lines = prose.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if DEP_HEADING_RE.search(line) and not BULLET_RE.match(line):
            # Inline list after a colon: "Dependencies: requests, pandas"
            if ":" in line:
                tail = line.split(":", 1)[1]
                if tail.strip():
                    parts = [p.strip() for p in re.split(r",|\band\b", tail) if p.strip()]
                    short_list = all(len(p.split()) <= 3 for p in parts)
                    for part in parts:
                        name = _name_from_bullet(part)
                        if name and ("`" in part or short_list):
                            found.append(_candidate(d.IMPORT_TO_DIST.get(name, name), "dependency_list"))
            # Following bullet list (blank lines allowed inside the list)
            j = i + 1
            while j < len(lines):
                stripped = lines[j].strip()
                bullet = BULLET_RE.match(lines[j])
                if bullet:
                    name = _name_from_bullet(bullet.group(1))
                    if name:
                        found.append(_candidate(d.IMPORT_TO_DIST.get(name, name), "dependency_list"))
                elif stripped:
                    break
                j += 1
            i = j
            continue
        i += 1
    return found


def extract_from_response(text: str) -> list[dict[str, str]]:
    """Return deduplicated package candidates found anywhere in an LLM response."""
    text = d._strip_bom(text)
    local_names = _local_module_names(text)
    found: list[dict[str, str]] = []

    blocks = list(FENCE_RE.finditer(text))
    for block in blocks:
        lang, code = block.group(2).lower(), block.group(3)
        if lang in PY_LANGS or (lang == "" and _looks_like_python(code)):
            found.extend(_python_candidates(code, local_names))
        elif _is_requirements_block(lang, code):
            found.extend(_requirements_block_candidates(code))
        # Shell blocks (and every other block) are covered by the install scan below.

    found.extend(_install_candidates(text))
    prose = FENCE_RE.sub("\n", text)
    found.extend(_dependency_list_candidates(prose))

    merged: dict[str, dict[str, str]] = {}
    for item in found:
        name = item["distribution_name"]
        if item["kind"] == "pypi" and name in d.STDLIB:
            continue  # e.g. "pip install json": a model error, but not a third-party package
        if item["kind"] == "pypi" and name in local_names:
            item = _candidate(name, item["source"], name, "local")
        elif item["kind"] == "pypi" and name in d.NON_PYPI:
            item = _candidate(name, item["source"], name, "non_pypi")
        key = item["kind"] + ":" + d.normalize_name(item["distribution_name"])
        if key in merged:
            sources = set(merged[key]["source"].split("+")) | {item["source"]}
            merged[key]["source"] = "+".join(sorted(sources))
            if not merged[key]["import_name"] and item["import_name"]:
                merged[key]["import_name"] = item["import_name"]
            # Prefer the spelling a user would actually `pip install`.
            if SPELLING_PRIORITY.get(item["source"], 0) > merged[key].get("_priority", 0):
                merged[key]["distribution_name"] = item["distribution_name"]
                merged[key]["_priority"] = SPELLING_PRIORITY[item["source"]]
        else:
            merged[key] = dict(item, _priority=SPELLING_PRIORITY.get(item["source"], 0))
    for item in merged.values():
        item.pop("_priority", None)
    return sorted(merged.values(), key=lambda c: (c["kind"], d.normalize_name(c["distribution_name"])))
