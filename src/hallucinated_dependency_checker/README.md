# G4 prototype — dependency hallucination defense (v0.3.1)

This is a Python prototype and research pipeline for the CS-5187 G4 term project. The checker itself uses only the standard library. Copy this folder to `src/hallucinated_dependency_checker/` inside the professor-provided repository. Do not overwrite the professor's existing `src/README.md` or template files.

## Why this tool is needed even though PyPI has defences

PyPI's protections (malware reports, admin quarantine, reserved/prohibited names) are **reactive**: they act after a package has been uploaded and reported. Anyone can register a free name instantly. LLM-hallucinated names are usually not typos of popular packages, so typo-squatting defences do not cover them. Once an attacker registers a hallucinated name ("slopsquatting"), an existence-only check reports it as `FOUND`. The checker therefore also scores the metadata of projects that do exist.

## What the checker does (`detector.py`)

- **Input:** a Python file (imports via `ast`, never executed), a `requirements.txt` file, or a **raw LLM chat response** (`--response`). For a response it reads code blocks, `pip install` / `poetry add` commands, requirements blocks and "Dependencies:" lists (`llm_extract.py`).
- **Name handling:**
  - Skips URL, VCS and local-path requirement lines.
  - Labels the project's own modules `LOCAL`, including modules defined in the same LLM response.
  - Maps import names and namespace imports to the names packages are published under (`attr`→`attrs`, `google.cloud.storage`→`google-cloud-storage`).
- **PyPI lookup:** queries the public PyPI JSON API, retrying once on transient errors.
- **Scoring projects that exist (v0.3):** a weighted risk score, offset by trust signals.

| Risk signal | Weight | Trust signal | Weight |
|---|---|---|---|
| `new_project` (<90 days) | +1 | `source_repo_link` (GitHub/GitLab/Bitbucket/Codeberg) | −2 |
| `few_releases` (≤2) | +1 | `repo_verified` (the repo page exists) | −1 |
| `placeholder_version` (`0.0`, `0.0.1`) | +2 | `detailed_description` (≥300 chars)* | −1 |
| `empty_summary`, `missing_description`, `no_project_links` | +1 each | `license_and_classifiers`* | −1 |
| `no_uploaded_files` (**hard**) | +3 | | |
| `repo_link_broken` (**hard**: a young project links a repo that does not exist) | +2 | | |

Rules:
- A score of **3 or more**, or any hard signal, gives `FOUND_SUSPICIOUS`.
- \*For **young projects**, the README and licence only count as trust when there is a source repository link. These are self-asserted and cost an attacker nothing to fake. Links back to pypi.org are not counted as project links.
- Being **new alone scores at most 2**, so a new but legitimate project is not flagged.

| Status | Meaning |
|---|---|
| `FOUND` | Public PyPI project exists, no strong risk signals |
| `FOUND_SUSPICIOUS` | Exists, but metadata looks like a placeholder/squat — review before installing |
| `NOT_FOUND` | PyPI returned 404 at lookup time — candidate hallucination, not proof |
| `LOOKUP_ERROR` | Network/throttling error — no conclusion drawn |
| `LOCAL` | Module of the project (or of the same LLM response) — not a PyPI dependency |
| `NEEDS_REVIEW` | Ambiguous namespace import — not looked up to avoid matching an unrelated project |
| `NON_PYPI` | Package from another ecosystem (ROS 2 `rclpy`, `std_msgs`, …) — not looked up on PyPI |

## Research pipeline

| Step | Script | Output |
|---|---|---|
| 1. Collect responses (50 prompts in `data/prompts.jsonl`) | `collect_responses.py api --provider openai\|anthropic …` (official SDKs: `pip install openai` / `anthropic`; `list-models` shows what your key can use) or `export-prompts` + `import` (any chatbot, copy-paste) | `data/responses.jsonl` |
| 2. Annotate | `annotate.py build`, then two annotators label independently ([data/ANNOTATION_GUIDE.md](data/ANNOTATION_GUIDE.md)); `annotate.py agreement` (Cohen's κ); `annotate.py merge` | `data/annotations.csv` |
| 3. Benchmark of published hallucinations | [data/benchmark/known_names.csv](data/benchmark/known_names.csv) (24 hallucinated + 40 established) | — |
| 4. Evaluate | `evaluate.py benchmark` / `evaluate.py annotations` / `evaluate.py newest` | `reports/eval/…` |

```bash
python collect_responses.py export-prompts                 # manual route: writes data/manual/PROMPTS.md
python collect_responses.py import --dir data/manual
python collect_responses.py list-models --provider openai          # API route (needs OPENAI_API_KEY)
python collect_responses.py api --provider openai --model <id> --runs 3 --limit 3   # trial first
python collect_responses.py api --provider openai --model <id> --runs 3
python annotate.py build --out data/annotations_A.csv
python annotate.py agreement data/annotations_A.csv data/annotations_B.csv
python annotate.py merge data/annotations_A.csv data/annotations_B.csv --out data/annotations.csv
python evaluate.py annotations --file data/annotations.csv
python evaluate.py benchmark
python evaluate.py newest --limit 40
```

Configurations compared by `evaluate.py`:
- **A:** existence only.
- **B:** alias-aware, i.e. the v0.2 fixes.
- **C0:** the v0.2 risk rule.
- **C:** the v0.3 risk scoring, with a sweep over the threshold.

PyPI lookups are cached with timestamps in `data/cache/` so results are reproducible (`--refresh` re-queries).

### Results so far (10 Nov 2026)

- **Benchmark** (`reports/eval/benchmark/results.md`): C reaches precision 1.000, recall 0.958, FPR 0.000; A and B reach recall 0.917.
  - Two published hallucinated names **are now registered on PyPI**, both after they appeared in a public hallucination dataset in April 2026.
  - `pandas-easy-pivot`, registered 22 Oct 2026 with no source repository, is flagged `FOUND_SUSPICIOUS`.
  - `fastapi-turbo` looks like a genuine, unrelated project, and no metadata rule should flag it. Catching it would need checking that the package provides the API the code calls.
- **Newest 40 PyPI projects** (`reports/eval/newest/newest.md`): the v0.2 rule flagged **39/40** new projects, essentially everything new. v0.3 flags **14/40**. The 25 cleared projects all have a verified source repository.
- These are a small benchmark and a descriptive check. The headline evaluation should come from the team's own annotated LLM responses.
- **First real dataset:** gpt-4o-mini, 50 prompts × 3 runs = 150 responses in `data/responses.jsonl`.
  - **v0.3 on this data:** 14 `NOT_FOUND`, but most were tool gaps, not hallucinations: missing aliases, ROS 2 packages, display names in lists. v0.3 also confirmed several wrong packages as `FOUND`, e.g. `camelot` (a Qt GUI framework, not the PDF-table library camelot-py) and `community` (unrelated).
  - **v0.3.1 fixes these:** 2 `NOT_FOUND` remain, `mido-constants` and `adafruit-busio`, both likely genuine hallucinations.
  - **Evidence:** `reports/eval/preview/`. The v0.3 code is kept in `baseline_v0_3/`.
  - **Caveat:** v0.3.1 was tuned on this data, so evaluate it on a held-out second model.

## Bugs fixed in v0.2

| ID | Bug | Fix |
|---|---|---|
| BUG-1 | A UTF-8 BOM at the start of a file silently dropped the first requirement and made `.py` parsing fail | Read with `utf-8-sig`, strip BOM in parsers |
| BUG-2 | URL / VCS / Windows-path lines in requirements became package names (`https`, `git`, `C`, `foo`) | `_is_direct_reference()` skips them |
| BUG-3 | Local modules and namespace imports were looked up as unrelated PyPI projects and reported `FOUND` | Local-module detection, namespace map, `NEEDS_REVIEW` |

The original version is kept in `baseline_v0_1/`. Bug-report outputs are in `reports/before_v0_1/` and `reports/after_v0_2/`, and the PDF is `reports/G4_Bug_Report_and_Improvements.pdf`.

## Limitations

- **The risk and trust signals are heuristics.** An attacker who publishes a real-looking repository with a README defeats them. A legitimate project whose repository is private is reported as `repo_link_broken`.
- **A name can exist, be legitimate and still be the wrong package** (e.g. `fastapi-turbo`). Metadata cannot detect this.
- **Small reference lists.** The alias, namespace and suggestion lists are curated and incomplete.
- **Extraction from LLM responses is heuristic.** It handles common Markdown answer formats.
- **Scope.** The tool covers PyPI only and does not inspect package code.

**Safety note:** Never install packages just because this prototype finds them. A `FOUND` result only confirms a project with that name is listed on public PyPI.

## Tests (no network required)

```bash
python -m unittest discover -s tests -v
```

43 tests with mocked PyPI responses:
- `tests/test_detector.py`: the checker, including the bug regression tests (which fail on `baseline_v0_1`) and the new-but-legitimate scoring tests.
- `tests/test_pipeline.py`: response extraction, collection, annotation agreement and the evaluation metrics.

## Demo (requires internet)

```bash
python detector.py --response examples/llm_response_example.md          # raw LLM answer
python detector.py --requirements examples/risk_demo_requirements.txt    # FOUND_SUSPICIOUS demo
python detector.py examples/bug_cases/project/app.py                     # BUG-3
python detector.py examples/sample.py --json report.json --csv report.csv --fail-on-risk
```

`examples/llm_response_example.md` is a constructed example, not a dataset observation. `fictional_g4_demo_package_92741` is a synthetic placeholder.

## Data and attribution

- `data/prompts.jsonl`: 50 prompts. P01–P10 are the original seeds; P11–P50 are niche domains, where hallucination is more likely.
- `data/benchmark/known_names.csv` includes 20 names derived from the DepScope Hallucinations Dataset (V. Rubino, 2026, CC BY-NC-SA 4.0), used for non-commercial academic research. See `data/benchmark/README.md`.
