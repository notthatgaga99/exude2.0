"""Module and API tests for the one scan path. No databases and no model."""

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from exude.api.main import app
from exude.scan import scan

FIXTURE = '''
def search(request):
    q = request.args.get("q")
    cursor.execute(f"SELECT * FROM items WHERE name = '{q}'")

def answer(request, llm):
    prompt = f"Answer this: {request.user}"
    text = llm.chat(prompt)
    eval(text)
    return text
'''


def _project(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text(FIXTURE, encoding="utf-8")
    (root / "requirements.txt").write_text("reqeusts==2.31.0\n", encoding="utf-8")


def _zip_bytes(root: Path) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for item in root.rglob("*"):
            if item.is_file():
                archive.write(item, item.relative_to(root).as_posix())
    return buffer.getvalue()


class ScanModuleTests(unittest.TestCase):
    def test_sql_is_this_sprint_and_slopsquat_is_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            _project(root)
            report = scan(str(root))

        actions = {item["type"]: item["decision"]["action"] for item in report["findings"]}
        self.assertEqual(actions["sql_injection"], "patch_this_sprint")
        self.assertEqual(actions["slopsquat"], "patch_this_sprint")
        self.assertEqual(report["summary"]["patch_this_sprint"], 2)
        self.assertEqual(report["summary"]["act_now"], 0)
        self.assertIn("prompt_injection", actions)
        self.assertIn("unsafe_output", actions)
        self.assertEqual(report["sbom"]["components"][0]["name"], "reqeusts")


class ScanApiTests(unittest.TestCase):
    def test_post_scan_returns_the_same_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            _project(root)
            expected = scan(str(root))["summary"]
            client = TestClient(app)
            response = client.post(
                "/scan",
                params={
                    "include_llm_analysis": "false",
                    "include_ast": "false",
                    "include_static_checks": "false",
                },
                files={"file": ("demo.zip", _zip_bytes(root), "application/zip")},
            )

        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["summary"], expected)
        sql = next(item for item in body["findings"] if item["type"] == "sql_injection")
        self.assertEqual(sql["decision"]["action"], "patch_this_sprint")


if __name__ == "__main__":
    unittest.main()
