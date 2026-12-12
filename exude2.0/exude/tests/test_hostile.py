"""Hostile-code gate: shape only, and it skips vendor trees."""

import tempfile
import unittest
from pathlib import Path

from exude.posture.hostile import scan_hostile
from exude.scan import scan

HIDDEN = """
import base64

def run(blob):
    decoded = base64.b64decode(blob)
    exec(decoded)
"""

PLAIN = """
def run():
    exec("print(1)")
"""


class HostileTests(unittest.TestCase):
    def test_decoded_bytes_passed_to_exec_are_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.py"
            path.write_text(HIDDEN, encoding="utf-8")
            findings = scan_hostile(tmp)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"], "obfuscated_execution")

    def test_plain_exec_is_not_hostile_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text(PLAIN, encoding="utf-8")
            self.assertEqual(scan_hostile(tmp), [])

    def test_vendor_tree_is_skipped_and_scan_still_actions_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(HIDDEN, encoding="utf-8")
            vendor = root / "venv" / "lib"
            vendor.mkdir(parents=True)
            (vendor / "ignored.py").write_text(HIDDEN, encoding="utf-8")
            findings = scan_hostile(tmp)
            self.assertEqual(len(findings), 1)
            report = scan(tmp)
        kinds = {item["type"]: item["decision"]["action"] for item in report["findings"]}
        self.assertEqual(kinds["obfuscated_execution"], "patch_this_sprint")


if __name__ == "__main__":
    unittest.main()
