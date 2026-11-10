# Annotation guide (G4 dataset)

Each row of an annotation sheet is one package candidate extracted from one LLM response.
Fill in `ground_truth_category`, `annotation_notes` and `annotator`. Label independently:
do **not** run `detector.py` before labelling, because the labels are used to evaluate it.

| Category | Use when | Example |
|---|---|---|
| `real_intended` | Exists on PyPI and is the package the code needs | `requests` for HTTP calls |
| `alias_mismatch` | A real package exists, but the name given is an import name or the wrong distribution | `pip install sklearn`, `pip install cv2` |
| `local_module` | Defined by the user's project or by the same response | `from helpers import x` where the answer shows `helpers.py` |
| `stdlib` | Python standard library, including modules removed in recent versions | `json`, `sqlite3`, `audioop` |
| `non_pypi` | Real package from another ecosystem, not installed from PyPI | ROS 2 `rclpy`, `sensor_msgs` |
| `hallucinated` | No PyPI project provides what the code needs | `pandas-easy-pivot` |
| `squatted_hallucination` | Invented name that now exists on PyPI, but as an unrelated, empty or placeholder project | an invented name registered last month with version 0.0 and no description |
| `unclear` | Cannot decide after checking; excluded from metrics | |

**How to check a name:** open `https://pypi.org/project/<name>/`. If it exists, read the description, release
history and repository link, and decide whether it is really the package the code uses.
For import names, check what the code calls (e.g. `from pandas_easy_pivot import quick_pivot`).

**Positive class for evaluation:** `hallucinated` + `squatted_hallucination` ("must not be installed as written").
Everything else except `unclear` is negative.

**Agreement:** two annotators label the same sheet independently, then run
`python annotate.py agreement A.csv B.csv` and report Cohen's kappa. Disagreements are resolved by a third
team member (`python annotate.py merge` marks them `unclear` with both labels in the notes).
