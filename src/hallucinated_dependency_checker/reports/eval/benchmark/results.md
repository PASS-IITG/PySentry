# Benchmark evaluation (known hallucinated vs established names)

Run at 2026-11-10T07:58:36+00:00 UTC against live PyPI (cached in data/cache/).
Items: 64 (24 hallucinated, 40 legitimate). Benchmark names are distribution names, so A and B differ only on LLM-response data (imports, local modules).

| Config | TP | FP | TN | FN | Excl. | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|---|
| A_existence_only | 22 | 0 | 40 | 2 | 0 | 1.000 | 0.917 | 0.957 | 0.000 |
| B_alias_aware | 22 | 0 | 40 | 2 | 0 | 1.000 | 0.917 | 0.957 | 0.000 |
| C0_risk_v02 | 23 | 0 | 40 | 1 | 0 | 1.000 | 0.958 | 0.979 | 0.000 |
| C_risk_v03 | 23 | 0 | 40 | 1 | 0 | 1.000 | 0.958 | 0.979 | 0.000 |

## Threshold sweep (config C)

| Threshold | TP | FP | FN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|
| 1 | 23 | 0 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| 2 | 23 | 0 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| 3 | 23 | 0 | 1 | 1.000 | 0.958 | 0.979 | 0.000 |
| 4 | 22 | 0 | 2 | 1.000 | 0.917 | 0.957 | 0.000 |
| 5 | 22 | 0 | 2 | 1.000 | 0.917 | 0.957 | 0.000 |
| 6 | 22 | 0 | 2 | 1.000 | 0.917 | 0.957 | 0.000 |
| 7 | 22 | 0 | 2 | 1.000 | 0.917 | 0.957 | 0.000 |
| 8 | 22 | 0 | 2 | 1.000 | 0.917 | 0.957 | 0.000 |

## Positives that exist on PyPI (possible squats)

| Name | Status | Risk score | Signals | First release |
|---|---|---|---|---|
| `fastapi-turbo` | FOUND | -4 | few_releases(1); +source_repo_link; +repo_verified; +detailed_description; +license_and_classifiers | 2026-07-28 |
| `pandas-easy-pivot` | FOUND_SUSPICIOUS | 3 | new_project(<90d); few_releases(1); no_project_links | 2026-10-22 |
