# G4 prototype — dependency hallucination defense

This is a small, dependency-free Python prototype for the CS-5187 G4 progress presentation. Copy this folder to `src/hallucinated_dependency_checker/` inside the professor-provided repository. Do not overwrite the professor's existing `src/README.md` or template files.

## What it does

- Extracts top-level imports from a Python file using `ast` (does not execute the file).
- Can parse a basic `requirements.txt` file.
- Applies Python distribution-name normalization and a small known import-to-distribution alias map.
- Queries the public PyPI JSON API and labels each lookup `FOUND`, `NOT_FOUND`, or `LOOKUP_ERROR`.
- Provides simple similarity suggestions from a small curated catalog when a 404 is returned.
- Can export JSON and CSV reports.

## What it does not yet do

- The alias map and suggestion catalog are incomplete.
- It does not establish whether an LLM truly hallucinated a name.
- It does not identify malicious intent or safely inspect package code.
- It does not yet collect LLM outputs or calculate project-level evaluation metrics.
- It does not handle every possible syntax in dependency files; direct-URL references and nested requirement files are skipped in v0.1.
- It requires network access for live PyPI lookups.

**Safety note:** Never install packages just because this prototype finds them. A `FOUND` result only confirms a project with that name is listed on public PyPI. A `NOT_FOUND` result is a review signal, not proof of hallucination. Network errors are not treated as missing packages.

## Run tests (no network required)

Open a terminal in this folder:

```bash
python -m unittest discover -s tests -v
```

Tests use mocked PyPI responses and do not rely on live internet access.

## Run the demo (requires internet to reach PyPI)

```bash
python detector.py examples/sample.py --json sample-report.json --csv sample-report.csv
python detector.py --requirements examples/requirements.txt
```

`fictional_g4_demo_package_92741` is a synthetic placeholder for illustrating the output; it is not an observed hallucination dataset example. Confirm its live status during an online demo rather than assuming the result.

## Current research workflow

1. Collect exact prompts and unmodified model responses in a documented dataset.
2. Extract package candidates and manually annotate whether each is an installable distribution, an import alias, a local/private dependency, or a candidate hallucination.
3. Query PyPI with lookup timestamps and preserve network-error outcomes.
4. Compare a simple existence-only baseline with a conservative alias-aware checker and, later, metadata/name-similarity risk signals.
5. Compute precision, recall, F1 and false-positive rate only against manually checked labels; report not-found rate separately as descriptive evidence.

## Starter data

- `data/prompts.jsonl`: 10 seed prompts, not LLM responses.
- `data/annotations_template.csv`: annotation schema only; no experimental results have been filled in.
