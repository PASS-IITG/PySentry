import io
import json
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import detector

NOW = datetime(2026, 11, 10, tzinfo=timezone.utc)


class FakeResponse:
    status = 200

    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.payload


def established_payload():
    """Metadata resembling a mature, legitimate project."""
    return {
        "info": {"summary": "HTTP library", "version": "2.0",
                 "description": "A long description of a well maintained HTTP library. " * 3,
                 "project_urls": {"Source": "https://github.com/psf/requests"}},
        "releases": {f"1.{i}": [{"upload_time_iso_8601": f"201{i}-01-01T00:00:00Z"}] for i in range(6)},
    }


def placeholder_payload():
    """Metadata resembling a squatted placeholder for a hallucinated name."""
    return {
        "info": {"summary": "", "version": "0.0", "description": "", "project_urls": None, "home_page": ""},
        "releases": {"0.0": [{"upload_time_iso_8601": "2026-10-20T00:00:00Z"}]},
    }


class OriginalBehaviourTests(unittest.TestCase):
    """Tests carried over from v0.1 (one adjusted, see comment)."""

    def test_normalize_name(self):
        self.assertEqual(detector.normalize_name("Friendly._Bard"), "friendly-bard")

    def test_extract_imports_ignores_stdlib_and_maps_aliases(self):
        source = """
import os
import requests
from PIL import Image
from sklearn.model_selection import train_test_split
from . import local_module
"""
        names = {item["distribution_name"] for item in detector.extract_import_candidates(source)}
        self.assertNotIn("os", names)
        self.assertIn("requests", names)
        self.assertIn("Pillow", names)
        self.assertIn("scikit-learn", names)
        self.assertNotIn("local_module", names)

    def test_requirements_parser(self):
        txt = "# comment\nrequests>=2.31\nPillow[extra]\nnumpy~=1.26\nfoo @ https://example.invalid/foo.whl\n-r other.txt\n"
        names = {item["distribution_name"] for item in detector.extract_requirements_candidates(txt)}
        self.assertEqual(names, {"requests", "Pillow", "numpy"})

    def test_pypi_found(self):
        with patch.object(detector.urllib.request, "urlopen", return_value=FakeResponse(established_payload())):
            result = detector.check_pypi("requests", now=NOW)
        self.assertEqual(result.status, detector.FOUND)
        self.assertEqual(result.version, "2.0")
        self.assertEqual(result.risk_signals, [])

    def test_pypi_404_not_found(self):
        # v0.1 expected suggestions for any unknown name; v0.2 only suggests
        # sufficiently similar names, so a typo of a known package is used.
        err = urllib.error.HTTPError("https://pypi.org/", 404, "Not Found", {}, io.BytesIO(b""))
        with patch.object(detector.urllib.request, "urlopen", side_effect=err):
            result = detector.check_pypi("reqeusts")
        self.assertEqual(result.status, detector.NOT_FOUND)
        self.assertIn("requests", result.suggestions)

    def test_network_error_is_not_not_found(self):
        with patch.object(detector.urllib.request, "urlopen", side_effect=urllib.error.URLError("offline")), \
             patch.object(detector.time, "sleep"):
            result = detector.check_pypi("requests")
        self.assertEqual(result.status, detector.LOOKUP_ERROR)


class Bug1ByteOrderMarkTests(unittest.TestCase):
    """BUG-1: a UTF-8 BOM silently dropped the first requirement and broke .py parsing."""

    def test_bom_requirements_keeps_first_line(self):
        names = [c["distribution_name"] for c in detector.extract_requirements_candidates("\ufeffrequests>=2\nPillow\n")]
        self.assertEqual(sorted(names), ["Pillow", "requests"])

    def test_bom_python_source_parses(self):
        names = [c["distribution_name"] for c in detector.extract_import_candidates("\ufeffimport requests\n")]
        self.assertEqual(names, ["requests"])

    def test_bom_file_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "requirements.txt"
            path.write_bytes("requests\nPillow\n".encode("utf-8-sig"))
            with patch.object(detector, "check_pypi", side_effect=lambda n, **kw: detector.CheckResult(n, n, "FOUND", "")):
                results = detector.analyze_file(path, "requirements")
        self.assertEqual(sorted(r.requested_name for r in results), ["Pillow", "requests"])


class Bug2DirectReferenceTests(unittest.TestCase):
    """BUG-2: URL / VCS / path lines were turned into names like 'https', 'git', 'C'."""

    def test_direct_references_are_skipped(self):
        txt = "\n".join([
            "https://example.com/pkgs/foo-1.0-py3-none-any.whl",
            "git+https://github.com/org/repo.git",
            r"C:\wheels\bar-1.0.whl",
            "foo@https://example.com/foo.whl",
            "foo[extra] @ https://example.com/foo.whl",
            "dist/baz-1.0.tar.gz",
            "baz-1.0-py3-none-any.whl",
            "requests>=2 ; python_version >= '3.8'  # real package",
        ])
        names = [c["distribution_name"] for c in detector.extract_requirements_candidates(txt)]
        self.assertEqual(names, ["requests"])


class Bug3LocalAndNamespaceTests(unittest.TestCase):
    """BUG-3: local modules and namespace imports resolved to unrelated PyPI projects."""

    def test_local_modules_are_not_pypi_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "utils.py").write_text("x = 1\n")
            (root / "config").mkdir()
            candidates = detector.extract_import_candidates("import utils\nimport config\nimport requests\n", root)
        kinds = {c["distribution_name"]: c["kind"] for c in candidates}
        self.assertEqual(kinds, {"utils": "local", "config": "local", "requests": "pypi"})

    def test_namespace_imports_map_to_real_distributions(self):
        src = ("from google.cloud import storage\nimport google.cloud.bigquery\n"
               "from google.protobuf import message\nfrom azure.storage.blob import BlobClient\nimport attr\n")
        names = {c["distribution_name"] for c in detector.extract_import_candidates(src) if c["kind"] == "pypi"}
        self.assertEqual(names, {"google-cloud-storage", "google-cloud-bigquery", "protobuf",
                                 "azure-storage-blob", "attrs"})
        self.assertNotIn("google", names)

    def test_bare_namespace_needs_review_and_is_not_looked_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.py"
            path.write_text("import google\nimport utils\n")
            (Path(tmp) / "utils.py").write_text("")
            with patch.object(detector, "check_pypi") as lookup:
                results = detector.analyze_file(path, "python")
        lookup.assert_not_called()
        self.assertEqual({r.requested_name: r.status for r in results},
                         {"google": detector.NEEDS_REVIEW, "utils": detector.LOCAL})


def new_legit_payload(repo="https://github.com/acme/fresh-lib"):
    """A genuine library released three weeks ago: young, but properly documented."""
    return {
        "info": {"summary": "Fast parser for widget files", "version": "0.1.0",
                 "description": "Fresh-lib parses widget files quickly. " * 20,
                 "project_urls": {"Source": repo, "Documentation": "https://fresh-lib.readthedocs.io"},
                 "classifiers": ["License :: OSI Approved :: MIT License"], "license": "MIT"},
        "releases": {"0.1.0": [{"upload_time_iso_8601": "2026-10-20T00:00:00Z"}]},
    }


def new_squat_payload(repo=None):
    """A recently registered hallucinated name with thin metadata."""
    info = {"summary": "helper", "version": "0.1.0", "description": "helper", "project_urls": None, "home_page": ""}
    if repo:
        info["project_urls"] = {"Source": repo}
        info["description"] = "Copied text that looks like a real README for a helper library. " * 6
    return {"info": info, "releases": {"0.1.0": [{"upload_time_iso_8601": "2026-10-25T00:00:00Z"}]}}


class RiskSignalTests(unittest.TestCase):
    """An existing name can still be a squatted placeholder."""

    def test_placeholder_project_is_suspicious(self):
        with patch.object(detector.urllib.request, "urlopen", return_value=FakeResponse(placeholder_payload())):
            result = detector.check_pypi("hallucinated-helper", now=NOW)
        self.assertEqual(result.status, detector.FOUND_SUSPICIOUS)
        self.assertIn("empty_summary", result.risk_signals)
        self.assertIn("placeholder_version(0.0)", result.risk_signals)
        self.assertTrue(any(s.startswith("new_project") for s in result.risk_signals))

    def test_single_weak_signal_is_not_suspicious(self):
        payload = established_payload()
        payload["info"]["project_urls"] = None
        a = detector.assess_metadata(payload, NOW, verify_repo=False)
        self.assertEqual(a.risk_signals, ["no_project_links"])
        self.assertEqual(a.release_count, 6)
        self.assertFalse(a.is_suspicious())

    def test_no_files_is_always_suspicious(self):
        payload = new_legit_payload()
        payload["releases"] = {"0.0": []}
        a = detector.assess_metadata(payload, NOW, repo_checker=lambda url: True)
        self.assertIn("no_uploaded_files", a.risk_signals)
        self.assertTrue(a.is_suspicious())

    def test_placeholder_version_regex(self):
        for v in ["0", "0.0", "0.0.0", "0.0.1"]:
            self.assertTrue(detector.PLACEHOLDER_VERSION_RE.match(v), v)
        for v in ["0.1", "0.1.0", "1.0", "2.34.2"]:
            self.assertFalse(detector.PLACEHOLDER_VERSION_RE.match(v), v)


class NewButLegitimateTests(unittest.TestCase):
    """v0.3: newness alone must not make a project suspicious."""

    def test_new_legitimate_project_is_not_flagged(self):
        a = detector.assess_metadata(new_legit_payload(), NOW, repo_checker=lambda url: True)
        self.assertTrue(any(s.startswith("new_project") for s in a.risk_signals))
        self.assertIn("source_repo_link", a.trust_signals)
        self.assertIn("repo_verified", a.trust_signals)
        self.assertFalse(a.is_suspicious())
        self.assertTrue(a.is_suspicious_v02(), "the old v0.2 rule DID flag this project")

    def test_new_legitimate_project_without_repo_is_not_flagged(self):
        payload = new_legit_payload()
        payload["info"]["project_urls"] = {"Documentation": "https://fresh-lib.readthedocs.io"}
        a = detector.assess_metadata(payload, NOW, verify_repo=False)
        self.assertNotIn("source_repo_link", a.trust_signals)
        self.assertFalse(a.is_suspicious())

    def test_check_pypi_reports_young_but_trusted(self):
        with patch.object(detector.urllib.request, "urlopen", return_value=FakeResponse(new_legit_payload())):
            result = detector.check_pypi("fresh-lib", now=NOW, repo_checker=lambda url: True)
        self.assertEqual(result.status, detector.FOUND)
        self.assertIn("legitimacy indicators", result.summary)

    def test_thin_new_squat_is_flagged(self):
        a = detector.assess_metadata(new_squat_payload(), NOW, verify_repo=False)
        self.assertGreaterEqual(a.score, detector.SUSPICIOUS_THRESHOLD)
        self.assertTrue(a.is_suspicious())

    def test_fake_repo_link_is_caught(self):
        payload = new_squat_payload(repo="https://github.com/nobody/does-not-exist")
        trusted = detector.assess_metadata(payload, NOW, verify_repo=False)
        self.assertFalse(trusted.is_suspicious(), "without verification the fake link earns trust")
        verified = detector.assess_metadata(payload, NOW, repo_checker=lambda url: False)
        self.assertIn("repo_link_broken", verified.risk_signals)
        self.assertNotIn("source_repo_link", verified.trust_signals)
        self.assertTrue(verified.is_suspicious())

    def test_young_polished_readme_without_repo_is_flagged(self):
        """Case found in the benchmark: hallucinated name registered with a polished
        README and licence, but no source repository (homepage = its own PyPI page)."""
        payload = new_legit_payload()
        payload["info"]["project_urls"] = {"Homepage": "https://pypi.org/project/fresh-lib/"}
        a = detector.assess_metadata(payload, NOW, verify_repo=False)
        self.assertIn("no_project_links", a.risk_signals)
        self.assertNotIn("detailed_description", a.trust_signals)
        self.assertTrue(a.is_suspicious())

    def test_mature_project_keeps_self_asserted_trust(self):
        payload = established_payload()
        payload["info"].update({"project_urls": None, "classifiers": ["License :: OSI Approved"], "license": "MIT"})
        a = detector.assess_metadata(payload, NOW, verify_repo=False)
        self.assertIn("license_and_classifiers", a.trust_signals)
        self.assertFalse(a.is_suspicious())

    def test_repo_not_checked_for_established_projects(self):
        payload = established_payload()
        calls = []
        detector.assess_metadata(payload, NOW, repo_checker=lambda url: calls.append(url) or True)
        self.assertEqual(calls, [])

    def test_find_repo_url(self):
        info = {"project_urls": {"Homepage": "https://example.org",
                                 "Source": "https://www.github.com/psf/requests.git"}}
        self.assertEqual(detector.find_repo_url(info), "https://github.com/psf/requests")
        self.assertEqual(detector.find_repo_url({"home_page": "https://github.com/psf"}), "")


class SuggestionAndRetryTests(unittest.TestCase):
    def test_suggestions_deduplicated_and_thresholded(self):
        self.assertEqual(detector.suggestions_for("beautifulsoup").count("beautifulsoup4"), 1)
        self.assertEqual(detector.suggestions_for("fictional-g4-demo-package-92741"), [])

    def test_transient_error_is_retried(self):
        responses = [urllib.error.URLError("timed out"), FakeResponse(established_payload())]
        with patch.object(detector.urllib.request, "urlopen", side_effect=responses), \
             patch.object(detector.time, "sleep"):
            result = detector.check_pypi("requests", retries=1, now=NOW)
        self.assertEqual(result.status, detector.FOUND)

    def test_http_403_is_not_retried(self):
        err = urllib.error.HTTPError("https://pypi.org/", 403, "Forbidden", {}, io.BytesIO(b""))
        with patch.object(detector.urllib.request, "urlopen", side_effect=err) as mock, \
             patch.object(detector.time, "sleep"):
            result = detector.check_pypi("requests", retries=2)
        self.assertEqual(result.status, detector.LOOKUP_ERROR)
        self.assertEqual(mock.call_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
