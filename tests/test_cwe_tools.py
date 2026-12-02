import argparse
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "cwe-root-cause-mapping/scripts/cwe_tools.py"
SPEC = importlib.util.spec_from_file_location("cwe_tools", SCRIPT)
cwe_tools = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cwe_tools)


class GhsaReferencesTests(unittest.TestCase):
    @patch.object(cwe_tools, "_get")
    def test_string_and_object_references_are_printed(self, get):
        get.return_value = {
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "identifiers": [{"value": "CVE-2026-12345"}],
            "summary": "Example advisory",
            "cwes": [],
            "references": [
                "https://example.com/string-reference",
                {"url": "https://example.com/object-reference"},
                {"title": "No URL"},
                None,
            ],
        }
        args = argparse.Namespace(id="GHSA-aaaa-bbbb-cccc", timeout=1.0, json=False)
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            cwe_tools.cmd_ghsa(args)

        self.assertIn("https://example.com/string-reference", output.getvalue())
        self.assertIn("https://example.com/object-reference", output.getvalue())
        self.assertNotIn("No URL", output.getvalue())


if __name__ == "__main__":
    unittest.main()
