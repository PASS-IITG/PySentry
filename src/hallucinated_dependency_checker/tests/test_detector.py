import io
import json
import unittest
import urllib.error
from unittest.mock import patch

import detector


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


class DetectorTests(unittest.TestCase):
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
        candidates = detector.extract_import_candidates(source)
        names = {item["distribution_name"] for item in candidates}
        self.assertNotIn("os", names)
        self.assertIn("requests", names)
        self.assertIn("Pillow", names)
        self.assertIn("scikit-learn", names)
        self.assertNotIn("local_module", names)

    def test_requirements_parser(self):
        txt = """# comment\nrequests>=2.31\nPillow[extra]\nnumpy~=1.26\nfoo @ https://example.invalid/foo.whl\n-r other.txt\n"""
        names = {item["distribution_name"] for item in detector.extract_requirements_candidates(txt)}
        self.assertEqual(names, {"requests", "Pillow", "numpy"})

    def test_pypi_found(self):
        with patch.object(detector.urllib.request, "urlopen", return_value=FakeResponse({"info": {"summary": "HTTP library", "version": "2.0"}})):
            result = detector.check_pypi("requests")
        self.assertEqual(result.status, "FOUND")
        self.assertEqual(result.version, "2.0")

    def test_pypi_404_not_found(self):
        err = urllib.error.HTTPError("https://pypi.org/", 404, "Not Found", {}, io.BytesIO(b""))
        with patch.object(detector.urllib.request, "urlopen", side_effect=err):
            result = detector.check_pypi("fictional-package-g4")
        self.assertEqual(result.status, "NOT_FOUND")
        self.assertTrue(result.suggestions)

    def test_network_error_is_not_not_found(self):
        with patch.object(detector.urllib.request, "urlopen", side_effect=urllib.error.URLError("offline")):
            result = detector.check_pypi("requests")
        self.assertEqual(result.status, "LOOKUP_ERROR")


if __name__ == "__main__":
    unittest.main(verbosity=2)
