"""Unit tests for the posture layer. No services required."""

import tempfile
import unittest
from pathlib import Path

from exude.posture.prioritize import prioritize_finding
from exude.posture.report import build_posture
from exude.posture.sbom import cyclonedx_from_requirements
from exude.posture.supply_chain import scan_requirements
from exude.posture.taxonomy import classify


class PrioritizeTests(unittest.TestCase):
    def test_kev_on_a_live_path_is_act_now(self):
        decision = prioritize_finding({
            "exploitability_grade": "EXPLOITABLE",
            "reachable": True,
            "kev": True,
            "epss": 0.1,
        })
        self.assertEqual(decision["action"], "act_now")
        self.assertEqual(decision["threat_intel"], "attached")

    def test_exploitable_without_intel_is_this_sprint_not_fake_kev(self):
        decision = prioritize_finding({
            "exploitability_grade": "EXPLOITABLE",
            "data_flow_path": [{"from": "request", "to": "cursor.execute"}],
        })
        self.assertEqual(decision["action"], "patch_this_sprint")
        self.assertEqual(decision["threat_intel"], "not_attached")
        self.assertIsNone(decision["kev"])

    def test_false_positive_is_dropped(self):
        decision = prioritize_finding({"exploitability_grade": "FALSE_POSITIVE"})
        self.assertEqual(decision["action"], "drop")

    def test_high_epss_on_dead_code_is_not_act_now(self):
        decision = prioritize_finding({
            "exploitability_grade": "NOT_EXPLOITABLE",
            "reachable": False,
            "epss": 0.9,
            "kev": False,
        })
        self.assertNotEqual(decision["action"], "act_now")


class TaxonomyTests(unittest.TestCase):
    def test_sql_maps_to_cwe_89(self):
        tax = classify("sql_injection")
        self.assertEqual(tax["cwe"], "CWE-89")
        self.assertEqual(tax["capec"], "CAPEC-66")

    def test_unknown_type_is_not_guessed(self):
        tax = classify("some_new_bug")
        self.assertIsNone(tax["attack"])
        self.assertIsNone(tax["capec"])


class SupplyChainTests(unittest.TestCase):
    def test_slopsquat_unpinned_and_extra_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text(
                "\n".join([
                    "--extra-index-url https://pkgs.example.internal/simple",
                    "reqeusts==2.31.0",
                    "flask",
                    "internal-auth==1.2.3",
                ]),
                encoding="utf-8",
            )
            findings = scan_requirements(str(req), internal_prefixes=("internal-",))
            kinds = {item["type"] for item in findings}
            self.assertIn("slopsquat", kinds)
            self.assertIn("unpinned", kinds)
            self.assertIn("dependency_confusion_index", kinds)

    def test_sbom_pins_exact_versions_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("requests==2.31.0\nflask\n", encoding="utf-8")
            bom = cyclonedx_from_requirements(str(req), app_name="demo")
            self.assertEqual(bom["bomFormat"], "CycloneDX")
            self.assertEqual(bom["specVersion"], "1.6")
            by_name = {c["name"]: c for c in bom["components"]}
            self.assertEqual(by_name["requests"]["version"], "2.31.0")
            self.assertNotIn("version", by_name["flask"])


class AgentRiskTests(unittest.TestCase):
    def test_prompt_interpolation_and_output_handling(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "agent.py"
            app.write_text(
                "\n".join([
                    "def run_tool(request, llm):",
                    "    prompt = f'Answer this: {request.user}'",
                    "    answer = llm.chat(prompt)",
                    "    eval(answer)",
                    "    return answer",
                    "",
                    "def shell_tool(cmd):",
                    "    import os",
                    "    os.system(cmd)",
                ]),
                encoding="utf-8",
            )
            report = build_posture(tmp)
            kinds = {item["type"] for item in report["findings"]}
            self.assertIn("prompt_injection", kinds)
            self.assertIn("unsafe_output", kinds)
            self.assertIn("excessive_agency", kinds)
            self.assertGreaterEqual(report["summary"]["track"] + report["summary"]["patch_this_sprint"], 1)


if __name__ == "__main__":
    unittest.main()
