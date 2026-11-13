# Exists Is Not Enough: Checking LLM-Suggested Python Dependencies Before They Are Installed

CS-5187 term project, Group G4 (IIT Guwahati)
**Team:** Abhideep Bishui, Dibya Pratim Kashyap

Chat assistants sometimes tell developers to `pip install` Python packages that
do not exist. Anyone can register such a name on PyPI and fill it with malware
(*slopsquatting*). Checking that a package exists does not help once the name
is taken. **DepCheck** reads a Python file, a `requirements.txt` or a raw LLM
answer, works out which package names would really be installed, looks them up
on PyPI, and scores the metadata of the names that exist. Risk signals are
offset by trust signals, so being new alone never flags a project.

**Headline result.** On a benchmark of 24 published hallucinated names and 40
established packages, DepCheck flags 23 of the 24 hallucinated names and none of
the established ones (recall 0.958, false positive rate 0). An existence-only
check reaches recall 0.917.

## Repository layout

```
paper/                               the paper (ACM/FSE LaTeX sources)
  G4_paper.pdf                       compiled paper
  sections/                          one .tex file per section
  data/                              inputs and timings of the cost measurement (RQ4)
src/hallucinated_dependency_checker/
  detector.py                        the checker (standard library only)
  llm_extract.py                     reads dependencies out of raw LLM answers
  collect_responses.py               collects LLM answers (OpenAI / Anthropic API, or manual)
  annotate.py                        builds annotation sheets, Cohen's kappa, merging
  evaluate.py                        benchmark / annotated-data / newest-PyPI evaluation
  tests/                             49 offline unit tests
  data/                              prompts, 300 LLM responses, annotation sheets,
                                     benchmark, cached PyPI responses
  reports/eval/                      every evaluation output used in the paper
  baseline_v0_3/                     frozen v0.3 code (before looking at the LLM data)
  README.md                          detailed documentation of the tool
LICENSE                              MIT (see the data exception inside)
```

## Requirements

- **Python 3.10 or newer** (developed and measured with Python 3.14.0 on Windows 11).
- **No third-party packages** for the checker, the tests and the evaluation.
- Internet access to `pypi.org` for live checks. The benchmark reproduction below
  runs from the committed cache and needs no network.
- Only for collecting new LLM responses: `pip install openai` (or `anthropic`)
  and an API key in the environment variable `OPENAI_API_KEY`.

There is nothing to build.

## Reproduce the headline result (one command)

```bash
cd src/hallucinated_dependency_checker
python evaluate.py benchmark --out reports/eval/repro
```

This writes `reports/eval/repro/results.md`. Row `C_risk_v03` shows TP 23, FP 0,
FN 1, recall 0.958, FPR 0.000; row `A_existence_only` shows recall 0.917. The PyPI
responses come from `data/cache/` (collected on 2026-11-10).

Note: the "new project" signal is measured against today's date. After about
2027-01-20, `pandas-easy-pivot` is no longer younger than 90 days, so a re-run
may report one positive fewer. The original output is kept in
`reports/eval/benchmark/`.

## Run the checker

```bash
cd src/hallucinated_dependency_checker

# a raw LLM answer (code blocks, pip install lines, dependency lists)
python detector.py --response examples/llm_response_example.md

# a requirements file
python detector.py --requirements examples/requirements.txt

# a Python file (parsed, never executed)
python detector.py examples/sample.py

# in CI: exit code 1 if any name is NOT_FOUND, FOUND_SUSPICIOUS or NEEDS_REVIEW
python detector.py --requirements requirements.txt --fail-on-risk
```

Statuses: `FOUND`, `FOUND_SUSPICIOUS`, `NOT_FOUND`, `LOOKUP_ERROR`, `LOCAL`,
`NEEDS_REVIEW`, `NON_PYPI`. `NOT_FOUND` means "not on public PyPI at lookup
time", not proof of a hallucination. No package is ever installed.
Add `--json out.json` or `--csv out.csv` for machine-readable output.

## Run the tests

```bash
cd src/hallucinated_dependency_checker
python -m unittest discover -s tests
```

Expected: `Ran 49 tests ... OK`. The tests mock the network and run offline.

## Other experiments in the paper

```bash
cd src/hallucinated_dependency_checker
python evaluate.py newest            # RQ2: 40 newest PyPI projects (live, results change daily)
python detector.py --requirements ../../paper/data/cost_input_64_names.txt   # RQ4: timing
```

RQ3 (150 `gpt-4o-mini` answers) is documented in `reports/eval/preview/`. The
full pipeline (collect, annotate, evaluate) is described in
`src/hallucinated_dependency_checker/README.md`.

## Bugs reported upstream

| Report | Project | State |
|---|---|---|
| None filed | – | – |

We filed no upstream bug reports, pull requests or patches. The three bugs
described in the paper (UTF-8 BOM in requirements files; URL/VCS/path
requirement lines; local and namespace imports confirmed through unrelated PyPI
projects) are bugs in our own tool. They are fixed and covered by regression
tests.

## Licence

Code: MIT, see [LICENSE](LICENSE). The 20 benchmark rows derived from the
[DepScope Hallucinations Dataset](https://github.com/cuttalo/depscope-hallucinations-dataset)
are CC BY-NC-SA 4.0 (Vincenzo Rubino) and are not covered by the MIT licence.
