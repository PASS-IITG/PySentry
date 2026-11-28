"""Offline tests for the research pipeline: response extraction, collection, annotation, evaluation."""
import csv
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import annotate
import collect_responses
import detector
import evaluate
import llm_extract

NOW = datetime(2026, 11, 10, tzinfo=timezone.utc)


def names(candidates, kind="pypi"):
    return {c["distribution_name"] for c in candidates if c["kind"] == kind}


class LlmExtractTests(unittest.TestCase):
    def test_example_response(self):
        text = Path("examples/llm_response_example.md").read_text(encoding="utf-8")
        cands = llm_extract.extract_from_response(text)
        self.assertEqual(names(cands), {"pandas", "matplotlib", "pandas-easy-pivot", "PyYAML"})
        self.assertEqual(names(cands, "local"), {"helpers"})
        pivot = next(c for c in cands if c["distribution_name"] == "pandas-easy-pivot")
        self.assertEqual(pivot["source"], "dependency_list+install_command+python_code")

    def test_install_commands_and_flags(self):
        text = ("Run `pip install -U requests==2.31 'httpx[http2]' -r reqs.txt` then\n"
                "!pip install --quiet fastapi-turbo\n"
                "python -m pip install git+https://github.com/x/y.git ./local_pkg && echo done\n"
                "poetry add rich\n")
        self.assertEqual(names(llm_extract.extract_from_response(text)),
                         {"requests", "httpx", "fastapi-turbo", "rich"})

    def test_unparseable_python_falls_back_to_import_lines(self):
        text = "```python\nimport numpy as np\nfrom sklearn.svm import SVC\ndef broken(:\n    ...\n```"
        self.assertEqual(names(llm_extract.extract_from_response(text)), {"numpy", "scikit-learn"})

    def test_requirements_block(self):
        text = "requirements.txt:\n```\nnumpy>=1.26\nPillow\n```\n"
        self.assertEqual(names(llm_extract.extract_from_response(text)), {"numpy", "Pillow"})

    def test_dependency_list_ignores_steps_and_stdlib(self):
        text = ("Third-party dependencies:\n- `requests` - HTTP\n- tqdm (progress bars)\n- json (standard library)\n"
                "- Python 3.10+\n\nSteps to install the packages:\n1. Create a virtual environment\n"
                "2. Install the packages listed above\n")
        self.assertEqual(names(llm_extract.extract_from_response(text)), {"requests", "tqdm"})

    def test_inline_dependency_line(self):
        text = "Dependencies: `pandas`, `numpy-extensions-plus`\nNo third-party packages are needed for the CLI part."
        self.assertEqual(names(llm_extract.extract_from_response(text)), {"pandas", "numpy-extensions-plus"})

    def test_no_dependencies(self):
        text = "```python\nimport json, sqlite3\n```\nThird-party dependencies: none (standard library only)."
        self.assertEqual(llm_extract.extract_from_response(text), [])

    # --- v0.3.1: cases observed in the gpt-4o-mini responses ---
    def test_library_named_dot_py_is_not_local(self):
        text = ("You can use the `web3.py` library.\n\n```python\nfrom web3 import Web3\n```\n"
                "### Dependencies\n1. **web3.py**\n   - Install with: `pip install web3`\n")
        cands = llm_extract.extract_from_response(text)
        self.assertEqual(names(cands), {"web3"})
        self.assertEqual(names(cands, "local"), set())

    def test_file_contexts_are_local(self):
        text = ("**helpers.py**\n\n```python\nX = 1\n```\n"
                "Save this as `app_utils.py`.\n"
                "```python\n# kv_models.py\nclass A: ...\n```\n"
                "Run `python server.py` after generating code with protoc.\n"
                "```python\nimport helpers, app_utils, kv_models, server\nimport kvstore_pb2, kvstore_pb2_grpc\n```\n")
        cands = llm_extract.extract_from_response(text)
        self.assertEqual(names(cands, "local"),
                         {"helpers", "app_utils", "kv_models", "server", "kvstore_pb2", "kvstore_pb2_grpc"})
        self.assertEqual(names(cands), set())

    def test_bold_display_names_are_not_packages(self):
        text = ("### Third-party dependencies\n"
                "1. **Adafruit DHT Library**: For the DHT22 sensor.\n"
                "   - Install with: `pip install Adafruit-DHT`\n"
                "2. **OpenCV (cv2)**: For image processing.\n"
                "3. **Pillow**: imaging\n"
                "4. **Matplotlib** - plotting\n"
                "5. **eccodes**: A dependency that `cfgrib` requires.\n"
                "6. **std_msgs** - message types such as `Float32`.\n"
                "7. **Computer Vision Toolkit**: `opencv-python`\n")
        cands = llm_extract.extract_from_response(text)
        self.assertEqual(names(cands), {"Adafruit-DHT", "Pillow", "Matplotlib", "eccodes", "opencv-python"})
        self.assertEqual(names(cands, "non_pypi"), {"std_msgs"})

    def test_stdlib_and_ros_are_not_pypi(self):
        text = ("```bash\npip install json\n```\n```python\nimport audioop\nimport rclpy\n"
                "from sensor_msgs.msg import LaserScan\nimport paho.mqtt.client as mqtt\nimport can\n"
                "import RPi.GPIO as GPIO\nimport adafruit_dht\n```\n")
        cands = llm_extract.extract_from_response(text)
        self.assertEqual(names(cands), {"paho-mqtt", "python-can", "RPi.GPIO", "adafruit-circuitpython-dht"})
        self.assertEqual(names(cands, "non_pypi"), {"rclpy", "sensor_msgs"})

    def test_non_pypi_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "node.py"
            path.write_text("import rclpy\n", encoding="utf-8")
            with patch.object(detector, "check_pypi") as lookup:
                results = detector.analyze_file(path, "python")
        lookup.assert_not_called()
        self.assertEqual(results[0].status, detector.NON_PYPI_STATUS)

    def test_analyze_file_response_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "answer.md"
            path.write_text("```bash\npip install reqeusts\n```\n", encoding="utf-8")
            fake = detector.CheckResult("reqeusts", "reqeusts", detector.NOT_FOUND, "")
            with patch.object(detector, "check_pypi", return_value=fake) as lookup:
                results = detector.analyze_file(path, "response")
        lookup.assert_called_once()
        self.assertEqual(results[0].status, detector.NOT_FOUND)


class CollectorTests(unittest.TestCase):
    def test_manual_import_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            manual = Path(tmp) / "manual"
            manual.mkdir()
            (manual / "P01__chatgpt-web__r1.md").write_text("pip install pandas", encoding="utf-8")
            (manual / "notes.txt").write_text("ignore me", encoding="utf-8")
            out = Path(tmp) / "responses.jsonl"
            collect_responses.import_manual(manual, out)
            collect_responses.import_manual(manual, out)  # second run must not duplicate
            records = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["response_id"], "P01__chatgpt-web__r1")
        self.assertEqual(records[0]["model"], "chatgpt-web")
        self.assertIn("removes duplicate rows", records[0]["prompt"])

    def test_api_route_with_fake_provider(self):
        import types

        class Err(Exception):
            pass
        fake_sdk = types.SimpleNamespace(AuthenticationError=type("A", (Err,), {}),
                                         PermissionDeniedError=type("P", (Err,), {}),
                                         NotFoundError=type("N", (Err,), {}), RateLimitError=type("R", (Err,), {}),
                                         APIStatusError=type("S", (Err,), {}),
                                         APIConnectionError=type("C", (Err,), {}))
        calls = []

        def fake_call(model, prompt, max_tokens):
            calls.append(prompt)
            return {"text": "pip install pandas", "response_model": model + "-2026", "stop_reason": "stop",
                    "request_id": "req_1", "input_tokens": 10, "output_tokens": 20}

        with tempfile.TemporaryDirectory() as tmp, \
                patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), \
                patch.dict(collect_responses.BACKENDS, {"openai": lambda: (fake_sdk, fake_call)}):
            out = Path(tmp) / "responses.jsonl"
            self.assertEqual(collect_responses.collect_api("openai", ["m1"], 2, out, None, 3, workers=2), 0)
            self.assertEqual(collect_responses.collect_api("openai", ["m1"], 2, out, None, 3, workers=2), 0)
            records = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(calls), 6, "second run must resume, not repeat")
        self.assertEqual(len(records), 6)
        self.assertEqual({r["response_id"] for r in records},
                         {f"P0{i}__m1__r{run}" for i in (1, 2, 3) for run in (1, 2)})
        self.assertEqual(records[0]["provider"], "openai-api")
        self.assertEqual(records[0]["response_model"], "m1-2026")

    def test_prompts_file(self):
        prompts = collect_responses.load_prompts()
        self.assertEqual(len(prompts), 50)
        self.assertEqual(len({p["id"] for p in prompts}), 50)
        self.assertTrue(all("third-party dependencies separately" in p["prompt"] for p in prompts))


class AnnotationTests(unittest.TestCase):
    def test_cohen_kappa(self):
        self.assertAlmostEqual(annotate.cohen_kappa(list("aabb"), list("aabb")), 1.0)
        self.assertAlmostEqual(annotate.cohen_kappa(list("aabb"), list("abab")), 0.0)
        # textbook example: 20/50 yes-yes, 15 no-no, 10/5 disagreements -> kappa 0.4
        a = ["y"] * 25 + ["n"] * 25
        b = ["y"] * 20 + ["n"] * 5 + ["y"] * 10 + ["n"] * 15
        self.assertAlmostEqual(annotate.cohen_kappa(a, b), 0.4)

    def test_build_sheet(self):
        with tempfile.TemporaryDirectory() as tmp:
            responses = Path(tmp) / "r.jsonl"
            responses.write_text(json.dumps({"response_id": "P01__m__r1", "prompt_id": "P01", "model": "m",
                                             "response_text": "pip install pandas reqeusts"}) + "\n", encoding="utf-8")
            out = Path(tmp) / "a.csv"
            annotate.build(responses, out)
            with out.open(encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
        self.assertEqual({r["candidate_name"] for r in rows}, {"pandas", "reqeusts"})
        self.assertTrue(all(r["ground_truth_category"] == "" for r in rows))
        self.assertNotIn("status", rows[0], "sheet must not leak checker output to annotators")


class EvaluateTests(unittest.TestCase):
    def test_metrics(self):
        rows = [{"positive": True, "X": True}, {"positive": True, "X": False}, {"positive": False, "X": True},
                {"positive": False, "X": False}, {"positive": False, "X": False}, {"positive": True, "X": None}]
        m = evaluate.metrics(rows, "X")
        self.assertEqual((m["TP"], m["FN"], m["FP"], m["TN"], m["excluded"]), (1, 1, 1, 2, 1))
        self.assertAlmostEqual(m["precision"], 0.5)
        self.assertAlmostEqual(m["recall"], 0.5)
        self.assertAlmostEqual(m["fpr"], 0.333)

    def test_classify_configs(self):
        class FakeCache:
            def lookup(self, name):
                table = {
                    "reqeusts": ("not_found", None, "", ""),
                    "squatted": ("ok", {"info": {"summary": "", "version": "0.0", "description": ""},
                                        "releases": {"0.0": [{"upload_time_iso_8601": "2026-11-01T00:00:00Z"}]}}, "", ""),
                    "requests": ("ok", {"info": {"summary": "HTTP", "version": "2.0", "description": "x" * 400,
                                                 "project_urls": {"Source": "https://github.com/psf/requests"}},
                                        "releases": {f"1.{i}": [{"upload_time_iso_8601": "2015-01-01T00:00:00Z"}]
                                                     for i in range(5)}}, "", ""),
                }
                return table[name]

            def repo_checker(self, url):
                return True

        cache = FakeCache()
        mk = lambda n, pos: {"name": n, "raw_name": n, "kind": "pypi", "label": "", "category": "", "positive": pos}
        hall = evaluate.classify(mk("reqeusts", True), cache, NOW)
        squat = evaluate.classify(mk("squatted", True), cache, NOW)
        legit = evaluate.classify(mk("requests", False), cache, NOW)
        self.assertTrue(all(hall[c] for c in evaluate.CONFIGS))
        self.assertEqual([squat[c] for c in evaluate.CONFIGS], [False, False, True, True])
        self.assertFalse(any(legit[c] for c in evaluate.CONFIGS))
        local = evaluate.classify({**mk("requests", False), "kind": "local"}, cache, NOW)
        self.assertFalse(local["B_alias_aware"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
