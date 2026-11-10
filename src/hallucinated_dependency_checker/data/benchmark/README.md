# Benchmark: known_names.csv

64 PyPI names with ground-truth labels, used by `evaluate.py benchmark`.

| Group | Count | Source |
|---|---|---|
| `hallucinated`, DepScope (observed + research) | 20 | DepScope Hallucinations Dataset, PyPI entries of the 2026-09-20 snapshot |
| `hallucinated`, literature | 4 | `huggingface-cli` (Lanyado 2024 proof of concept); `objc`, `rest-framework`, `tencentcloud` (arXiv:2605.17062) |
| `legitimate`, established | 40 | Widely used projects, including the real packages the hallucinated names imitate (`likely_real_alternative`) |

**Label meaning.** `hallucinated` = an LLM invented this name; it should not be installed as written. It stays a positive
even if somebody has since registered the name on PyPI. That situation is exactly the slopsquatting case the
`FOUND_SUSPICIOUS` status is meant to catch.

**Limitations.** This is a small, convenience benchmark of published names, not a random sample of LLM output.
It contains no *new but legitimate* projects. That group is measured separately and descriptively with
`evaluate.py newest`. The headline evaluation should come from the team's own annotated LLM responses.

## Attribution and licence

The 20 DepScope rows are derived from: Vincenzo Rubino (2026), *DepScope Hallucinations Dataset*,
https://github.com/cuttalo/depscope-hallucinations-dataset, licensed **CC BY-NC-SA 4.0**. Those rows are shared under
the same licence and used for non-commercial academic research only.
