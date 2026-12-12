"""Unit, module, and end-to-end checks for the labeled benchmark."""

import json
import unittest
from pathlib import Path

from exude.bench.run import CASES, load_expected, run_benchmark, score_case
from exude.scan import scan


class ScoreTests(unittest.TestCase):
    def test_true_positive_false_positive_and_false_negative(self):
        case = Path(".")
        report = {
            "findings": [
                {"type": "slopsquat", "line": 1},
                {"type": "prompt_injection", "line": 4, "file": "app.py"},
            ]
        }
        expected = {
            "paths": [
                {
                    "shape": "slopsquat_reachable",
                    "entry": "requirements.txt:1",
                    "target": "app.py:5",
                    "status": "affected",
                },
                {
                    "shape": "missing_authz",
                    "entry": "app.py:2",
                    "target": "app.py:3",
                    "status": "affected",
                },
            ],
            "must_not_flag": ["app.py:4"],
        }
        counts = score_case(report, expected, case)
        self.assertEqual(counts["slopsquat_reachable"]["tp"], 1)
        self.assertEqual(counts["missing_authz"]["fn"], 1)
        self.assertEqual(counts["agent_tool_chain"]["fp"], 1)

    def test_finding_off_the_labeled_lines_is_a_miss(self):
        report = {
            "findings": [
                {"type": "sql_injection", "line": 9, "file": "app.py"},
            ]
        }
        expected = {
            "paths": [
                {
                    "shape": "cross_function_sql",
                    "entry": "app.py:2",
                    "target": "app.py:7",
                    "status": "affected",
                }
            ],
            "must_not_flag": [],
        }
        counts = score_case(report, expected, Path("."))
        self.assertEqual(counts["cross_function_sql"]["fn"], 1)
        self.assertEqual(counts["cross_function_sql"]["tp"], 0)


class CorpusTests(unittest.TestCase):
    def test_twelve_cases_half_guarded(self):
        folders = [path for path in CASES.iterdir() if (path / "expected.json").is_file()]
        self.assertGreaterEqual(len(folders), 12)
        affected = 0
        clear = 0
        for folder in folders:
            expected = load_expected(folder)
            self.assertIn("paths", expected)
            self.assertIn("must_not_flag", expected)
            if expected["paths"]:
                affected += 1
                for path in expected["paths"]:
                    self.assertEqual(path["status"], "affected")
                    self.assertIn(path["shape"], {
                        "missing_authz",
                        "cross_function_sql",
                        "risky_config_exposed",
                        "ssrf_verify_off",
                        "agent_tool_chain",
                        "slopsquat_reachable",
                    })
            else:
                clear += 1
                self.assertTrue(expected["must_not_flag"])
        self.assertGreaterEqual(affected, 6)
        self.assertGreaterEqual(clear, 6)

    def test_scan_case_end_to_end(self):
        case = CASES / "agent_tool_chain"
        report = scan(str(case))
        self.assertIn("summary", report)
        self.assertIn("findings", report)
        counts = score_case(report, load_expected(case), case)
        self.assertEqual(counts["agent_tool_chain"]["tp"], 1)

    def test_benchmark_runs(self):
        result = run_benchmark()
        self.assertEqual(result["summary"]["fn"], 0)
        self.assertLessEqual(result["summary"]["fp"], 3)
        self.assertGreaterEqual(result["summary"]["tp"], 6)
        json.dumps(result)
