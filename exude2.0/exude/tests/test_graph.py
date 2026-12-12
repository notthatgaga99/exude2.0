"""Unit, module, and end-to-end tests for the security graph."""

import tempfile
import unittest
from pathlib import Path

from exude.graph.build import build_graph
from exude.graph.infer import infer_paths, validate
from exude.graph.knowledge import weave
from exude.graph.model import EdgeType, Evidence, Graph, NodeType
from exude.graph.paths import find_paths
from exude.scan import scan


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class SchemaTests(unittest.TestCase):
    def test_illegal_edge_raises(self):
        graph = Graph()
        actor = graph.add_node(NodeType.actor, "user")
        other = graph.add_node(NodeType.actor, "peer")
        with self.assertRaises(ValueError):
            graph.add_edge(actor, other, EdgeType.depends_on, Evidence("a.py", 1, "test", "x"))

    def test_two_frontends_merge_evidence(self):
        graph = Graph()
        first = graph.add_node(NodeType.config, "debug", evidence=Evidence("a.py", 1, "python", "DEBUG = True"))
        second = graph.add_node(NodeType.config, "debug", evidence=Evidence("b.env", 2, "config", "DEBUG is set"))
        self.assertEqual(first, second)
        self.assertEqual(len(graph.attrs(first)["evidence"]), 2)


class FrontendTests(unittest.TestCase):
    def test_guards_present_and_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            _write(root, "app.py", '''
def open_record(request):
    record_id = request.args.get("id")
    return Record.query.get(record_id)

def owned(request, current_user):
    record_id = request.args.get("id")
    record = Record.query.get(record_id)
    if record.owner_id != current_user.id:
        raise PermissionError("owner mismatch")
    return record

def raw(request):
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")

def bound(request):
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = %s", (q,))
''')
            graph = build_graph(str(root))
            paths = find_paths(graph)
        authz = [item["target"] for item in paths if item["benchmark_shape"] == "missing_authz"]
        sql = [item["target"] for item in paths if item["kind"] == "sql"]
        self.assertEqual(authz, ["app.py:4"])
        self.assertEqual(sql, ["app.py:15"])

    def test_config_read_by_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            _write(root, "settings.py", "DEBUG = True\n")
            _write(root, "app.py", '''
def home(request):
    flag = settings.DEBUG
    return flag
''')
            graph = build_graph(str(root))
            configs = graph.nodes(NodeType.config)
            self.assertTrue(any(graph.attrs(node).get("risky") for node in configs))
            readers = []
            for config in configs:
                readers.extend(graph.inc(config, EdgeType.reads))
            self.assertTrue(readers)

    def test_compose_ports_expose_a_route_and_expose_does_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            published = Path(tmp) / "svc"
            _write(published, "app.py", '''
@app.route("/health")
def health(request):
    return "ok"
''')
            _write(published, "docker-compose.yml", '''
services:
  web:
    image: app:local
    ports:
      - "8080:8080"
''')
            graph = build_graph(str(published))
            ops = [node for node in graph.nodes(NodeType.operation) if graph.attrs(node).get("path") == "/health"]
            self.assertTrue(ops)
            self.assertTrue(graph.inc(ops[0], EdgeType.exposes))

            internal = Path(tmp) / "app"
            _write(internal, "app.py", '''
@app.route("/health")
def health(request):
    return "ok"
''')
            _write(internal, "docker-compose.yml", '''
services:
  web:
    image: app:local
    expose:
      - "8080"
''')
            quiet = build_graph(str(internal))
            ops = [node for node in quiet.nodes(NodeType.operation) if quiet.attrs(node).get("path") == "/health"]
            self.assertFalse(quiet.inc(ops[0], EdgeType.exposes))

    def test_npm_and_pypi_purls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            _write(root, "requirements.txt", "flask==3.0.0\n")
            _write(root, "package.json", '{"dependencies": {"express": "^4.18.0"}}\n')
            _write(root, "package-lock.json", '{"packages": {"node_modules/express": {"version": "4.18.2"}}}\n')
            graph = build_graph(str(root))
            names = {graph.attrs(node).get("name") for node in graph.nodes(NodeType.component)}
        self.assertIn("pkg:pypi/flask@3.0.0", names)
        self.assertIn("pkg:npm/express@4.18.2", names)


class InferenceTests(unittest.TestCase):
    def test_unknown_kind_is_unmapped(self):
        woven = weave({"shape": "not_a_shape", "kind": "not_a_kind", "node_ids": []})
        self.assertIsNone(woven["cwe"])
        self.assertIsNone(woven["capec"])
        self.assertIsNone(woven["attack"])
        self.assertEqual(woven["cwes"], [])

    def test_foreign_node_is_rejected_and_valid_affected_passes(self):
        path = {"node_ids": ["call:a"], "snippets": {"call:a": "cursor.execute(sql, (q,))"}}
        self.assertIsNone(validate(
            {"status": "affected", "because_node_ids": ["call:other"], "action_statement": "Bind the parameter.", "confidence": 80},
            path,
            path["snippets"],
        ))
        parsed = validate(
            {"status": "affected", "because_node_ids": ["call:a"], "action_statement": "Bind the parameter.", "confidence": 80},
            path,
            path["snippets"],
        )
        self.assertEqual(parsed["status"], "affected")

    def test_no_client_stays_under_investigation(self):
        judged = infer_paths([{"shape": "missing_authz", "node_ids": [], "exposure": "assumed", "fix_hint": "Check the owner.", "kev": False}])
        self.assertEqual(judged[0]["inference"]["status"], "under_investigation")
        self.assertEqual(judged[0]["action"], "track")


class EndToEndTests(unittest.TestCase):
    def test_missing_authz_case_has_a_path_sarif_and_action(self):
        case = Path(__file__).resolve().parents[1] / "bench" / "cases" / "missing_authz"
        report = scan(str(case))
        matched = [item for item in report["paths"] if item.get("benchmark_shape") == "missing_authz"]
        self.assertTrue(matched)
        self.assertEqual(matched[0]["entry"], "app.py:2")
        self.assertEqual(matched[0]["target"], "app.py:3")
        self.assertIn("action", matched[0])
        results = report["sarif"]["runs"][0]["results"]
        self.assertTrue(any(item["ruleId"] == "missing_authz" for item in results))
        self.assertEqual(report["sarif"]["runs"][0]["tool"]["driver"]["name"], "exude")
        self.assertTrue(report["vex"]["statements"])

    def test_guarded_twins_add_no_graph_path(self):
        root = Path(__file__).resolve().parents[1] / "bench" / "cases"
        for name in (
            "missing_authz_guarded",
            "cross_function_sql_guarded",
            "risky_config_internal",
            "ssrf_allowlist",
            "agent_tool_allowlist",
            "slopsquat_unused",
        ):
            report = scan(str(root / name))
            self.assertEqual(report["paths"], [], name)
