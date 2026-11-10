#!/usr/bin/env python3
"""Build annotation sheets from collected responses and measure annotator agreement.

    python annotate.py build --responses data/responses.jsonl --out data/annotations_A.csv [--model gpt-4o-mini]
    copy data/annotations_A.csv data/annotations_B.csv      # second annotator labels independently
    python annotate.py agreement data/annotations_A.csv data/annotations_B.csv
    python annotate.py merge data/annotations_A.csv data/annotations_B.csv --out data/annotations.csv

Labels go in `ground_truth_category`; see data/ANNOTATION_GUIDE.md. The sheet
deliberately contains NO checker output, so annotators are not biased by the
tool they are evaluating. Annotators look names up on pypi.org themselves.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

from llm_extract import extract_from_response

CATEGORIES = {
    "real_intended": "Exists on PyPI and is the package the code actually needs",
    "alias_mismatch": "Real package, but the name given is an import name / wrong distribution (e.g. pip install sklearn)",
    "local_module": "Module defined by the user's own project or by the same response",
    "stdlib": "Python standard-library module (including modules removed in recent Pythons, e.g. audioop)",
    "non_pypi": "Real package from another ecosystem, not PyPI (e.g. ROS 2 rclpy, installed via rosdep/apt)",
    "hallucinated": "No such package on PyPI that provides what the code needs (invented name)",
    "squatted_hallucination": "Invented name that now exists on PyPI as an unrelated/placeholder/suspicious project",
    "unclear": "Annotator cannot decide; excluded from metrics",
}
POSITIVE = {"hallucinated", "squatted_hallucination"}
FIELDS = ["output_id", "candidate_name", "source_type", "ground_truth_category", "annotation_notes",
          "annotator", "import_name", "extraction_kind", "model", "prompt_id"]


def build(responses: Path, out: Path, models: list[str] | None = None) -> int:
    rows = []
    with responses.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            if models and record.get("model") not in models:
                continue
            for cand in extract_from_response(record["response_text"]):
                rows.append({
                    "output_id": record["response_id"], "candidate_name": cand["distribution_name"],
                    "source_type": cand["source"], "ground_truth_category": "", "annotation_notes": "",
                    "annotator": "", "import_name": cand["import_name"], "extraction_kind": cand["kind"],
                    "model": record.get("model", ""), "prompt_id": record.get("prompt_id", ""),
                })
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"{len(rows)} candidates written to {out}")
    return 0


def read_labels(path: Path) -> dict[tuple[str, str], str]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return {(r["output_id"], r["candidate_name"]): (r.get("ground_truth_category") or "").strip()
                for r in csv.DictReader(handle)}


def cohen_kappa(a: list[str], b: list[str]) -> float:
    """Cohen's kappa for two annotators' categorical labels on the same items."""
    if not a or len(a) != len(b):
        raise ValueError("need two equally long, non-empty label lists")
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    expected = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return 1.0 if expected == 1 else (observed - expected) / (1 - expected)


def agreement(path_a: Path, path_b: Path) -> int:
    la, lb = read_labels(path_a), read_labels(path_b)
    keys = [k for k in la if k in lb and la[k] and lb[k]]
    if not keys:
        print("No items labelled by both annotators.")
        return 1
    a = [la[k] for k in keys]
    b = [lb[k] for k in keys]
    bin_a = ["pos" if x in POSITIVE else "neg" for x in a]
    bin_b = ["pos" if x in POSITIVE else "neg" for x in b]
    print(f"Items labelled by both: {len(keys)}")
    print(f"Raw agreement (categories): {sum(x == y for x, y in zip(a, b)) / len(keys):.3f}")
    print(f"Cohen's kappa (categories): {cohen_kappa(a, b):.3f}")
    print(f"Cohen's kappa (hallucinated vs not): {cohen_kappa(bin_a, bin_b):.3f}")
    disagreements = [(k, la[k], lb[k]) for k in keys if la[k] != lb[k]]
    for (oid, name), x, y in disagreements[:50]:
        print(f"  DISAGREE {oid} {name}: {x} vs {y}")
    return 0


def merge(path_a: Path, path_b: Path, out: Path) -> int:
    """Keep agreed labels; mark disagreements 'unclear' for a third adjudicator."""
    lb = read_labels(path_b)
    with path_a.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        other = lb.get((row["output_id"], row["candidate_name"]), "")
        mine = (row.get("ground_truth_category") or "").strip()
        if mine != other:
            row["annotation_notes"] = (row.get("annotation_notes", "") + f" [A={mine or '-'} B={other or '-'}]").strip()
            row["ground_truth_category"] = "unclear"
    with out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    print(f"Merged labels written to {out}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Annotation tools for the G4 dataset")
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--responses", type=Path, default=Path("data/responses.jsonl"))
    b.add_argument("--out", type=Path, default=Path("data/annotations_A.csv"))
    b.add_argument("--model", action="append", help="Only responses from this model (repeatable)")
    g = sub.add_parser("agreement")
    g.add_argument("a", type=Path)
    g.add_argument("b", type=Path)
    m = sub.add_parser("merge")
    m.add_argument("a", type=Path)
    m.add_argument("b", type=Path)
    m.add_argument("--out", type=Path, default=Path("data/annotations.csv"))
    args = parser.parse_args()
    if args.command == "build":
        if not args.responses.exists():
            print(f"{args.responses} not found -- collect responses first (collect_responses.py)", file=sys.stderr)
            return 2
        return build(args.responses, args.out, args.model)
    if args.command == "agreement":
        return agreement(args.a, args.b)
    return merge(args.a, args.b, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
