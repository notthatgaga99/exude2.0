"""Lower Python into operations, parameters, calls, guards, and flows.

Call-kind names live only in this file. The path query sees CallKind.
"""

import ast
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from exude.posture.files import python_files

from ..model import CallKind, EdgeType, Evidence, Graph, GuardKind, NodeType

_HTTP = {"get", "post", "put", "delete", "patch", "head", "options"}
_SQL_ATTRS = {"execute", "executemany", "raw"}
_SHELL_ATTRS = {("os", "system"), ("subprocess", "call"), ("subprocess", "run"), ("subprocess", "Popen"),
                ("subprocess", "check_output"), ("subprocess", "check_call")}
_LOAD_ATTRS = {"get", "filter", "find"}
_REQUEST_BAGS = {"args", "form", "json", "values", "headers", "cookies", "data", "params"}
_PROMPT_ATTRS = {"chat", "complete", "invoke", "generate"}
_PROMPT_OBJECTS = ("llm", "client", "openai", "ollama")
_OWNER_ATTRS = ("owner", "tenant", "user")
_ALLOW_NAMES = ("allow", "permit", "whitelist")


def _rel(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _line(source: str, lineno: int) -> str:
    lines = source.splitlines()
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:200]
    return ""


def _evidence(rel: str, lineno: int, source: str) -> Evidence:
    return Evidence(rel, lineno, "python", _line(source, lineno))


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _names(node: Optional[ast.AST]) -> Set[str]:
    found: Set[str] = set()
    if node is None:
        return found
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            found.add(child.id)
    return found


def _str_const(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _call_kind(call: ast.Call) -> Optional[CallKind]:
    func = call.func
    dotted = _dotted(func).lower()
    root = dotted.split(".", 1)[0]
    attr = func.attr if isinstance(func, ast.Attribute) else ""
    attr_l = attr.lower()
    if attr_l in _SQL_ATTRS or attr_l == "text" or (isinstance(func, ast.Name) and func.id == "text"):
        return CallKind.sql
    pair = None
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        pair = (func.value.id, func.attr)
    if pair in _SHELL_ATTRS or (isinstance(func, ast.Name) and func.id in {"system", "popen"}):
        return CallKind.shell
    for keyword in call.keywords:
        if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
            return CallKind.shell
    if dotted.endswith("pickle.loads") or dotted.endswith("marshal.loads") or dotted in {"pickle.loads", "marshal.loads"}:
        return CallKind.deserialize
    if root == "yaml" and attr_l == "load" and not _uses_safe_loader(call):
        return CallKind.deserialize
    if root in {"requests", "httpx"} and attr_l in _HTTP:
        return CallKind.fetch
    if dotted.endswith("urlopen") or attr_l == "urlopen":
        return CallKind.fetch
    if attr_l in {"open", "send_file"} or (isinstance(func, ast.Name) and func.id == "open"):
        return CallKind.file
    if attr_l == "redirect" or (isinstance(func, ast.Name) and func.id == "redirect"):
        return CallKind.redirect
    obj = dotted.rsplit(".", 1)[0] if "." in dotted else ""
    if attr_l in _PROMPT_ATTRS and any(token in obj for token in _PROMPT_OBJECTS):
        return CallKind.prompt
    if isinstance(func, ast.Name) and func.id == "get_object_or_404":
        return CallKind.load
    if attr_l in _LOAD_ATTRS and _receiver_is_store(func):
        return CallKind.load
    return None


def _uses_safe_loader(call: ast.Call) -> bool:
    for arg in list(call.args) + [kw.value for kw in call.keywords]:
        if "safeloader" in _dotted(arg).lower() or "safe_load" in _dotted(arg).lower():
            return True
    return False


def _receiver_is_store(func: ast.AST) -> bool:
    if not isinstance(func, ast.Attribute):
        return False
    chain = _dotted(func.value).lower()
    if not chain:
        return False
    head = chain.split(".", 1)[0]
    if head in {"request", "os", "self"} or head in _REQUEST_BAGS:
        return False
    if any(part in _REQUEST_BAGS for part in chain.split(".")):
        return False
    return "query" in chain or "objects" in chain or chain.endswith(".query") or "." in chain


def _request_param(call: ast.Call) -> Optional[Tuple[str, str]]:
    """Return (name, location) when this call reads a request bag."""
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr != "get":
        return None
    chain = _dotted(func.value)
    parts = chain.split(".")
    if not parts or parts[0] != "request" or len(parts) < 2:
        return None
    bag = parts[1]
    if bag not in _REQUEST_BAGS:
        return None
    if not call.args:
        return None
    name = _str_const(call.args[0])
    if not name:
        return None
    where = {"args": "query", "params": "query", "values": "query", "form": "body", "json": "body",
             "data": "body", "headers": "header", "cookies": "cookie"}.get(bag, "query")
    return name, where


def _request_attr(node: ast.AST) -> Optional[Tuple[str, str]]:
    for child in ast.walk(node):
        if isinstance(child, ast.Attribute) and isinstance(child.value, ast.Name) and child.value.id == "request":
            if child.attr not in _REQUEST_BAGS and child.attr != "get":
                return child.attr, "attribute"
    return None


def _route(decorator: ast.AST) -> Optional[Tuple[str, str]]:
    if not isinstance(decorator, ast.Call):
        return None
    func = decorator.func
    if not isinstance(func, ast.Attribute):
        return None
    attr = func.attr.lower()
    if attr not in _HTTP and attr != "route":
        return None
    path = _str_const(decorator.args[0]) if decorator.args else None
    if not path:
        return None
    if attr == "route":
        method = "GET"
        for keyword in decorator.keywords:
            if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple)) and keyword.value.elts:
                first = _str_const(keyword.value.elts[0])
                if first:
                    method = first.upper()
    else:
        method = attr.upper()
    return method, path


def _has_authn(fn: ast.AST) -> bool:
    for decorator in fn.decorator_list:
        name = _dotted(decorator.func if isinstance(decorator, ast.Call) else decorator).lower()
        if "login_required" in name or "requires_auth" in name:
            return True
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        called = _dotted(node.func).lower()
        if "depends" not in called:
            continue
        blob = _dotted(node).lower() + " ".join(_names(node))
        if "user" in blob or "auth" in blob:
            return True
    return False


def _raises_or_returns(body: List[ast.stmt]) -> bool:
    for stmt in body:
        if isinstance(stmt, (ast.Raise, ast.Return)):
            return True
    return False


def _owner_compare(test: ast.AST) -> bool:
    compares = [test] if isinstance(test, ast.Compare) else [n for n in ast.walk(test) if isinstance(n, ast.Compare)]
    for compare in compares:
        blobs = [_dotted(compare.left).lower()]
        blobs.extend(_dotted(item).lower() for item in compare.comparators)
        joined = " ".join(blobs)
        if any(token in joined for token in _OWNER_ATTRS) and "user" in joined:
            return True
    return False


def _has_owner_guard(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and _owner_compare(node.test):
            if _raises_or_returns(node.body) or _raises_or_returns(node.orelse):
                return True
    return False


def _allow_name(node: ast.AST) -> bool:
    return any(any(token in name.lower() for token in _ALLOW_NAMES) for name in _names(node))


def _allow_in_body(test: ast.AST) -> bool:
    return isinstance(test, ast.Compare) and any(isinstance(op, ast.In) for op in test.ops) and _allow_name(test)


def _allow_not_in(test: ast.AST) -> bool:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = test.operand
        return isinstance(inner, ast.Compare) and any(isinstance(op, ast.In) for op in inner.ops) and _allow_name(inner)
    return isinstance(test, ast.Compare) and any(isinstance(op, ast.NotIn) for op in test.ops) and _allow_name(test)


def _is_parameterized(call: ast.Call) -> bool:
    if not call.args:
        return False
    if not isinstance(call.args[0], ast.Constant) or not isinstance(call.args[0].value, str):
        return False
    return len(call.args) > 1 or bool(call.keywords)


def _url_tainted(call: ast.Call, tainted: Set[str]) -> bool:
    if call.args and _names(call.args[0]) & tainted:
        return True
    for keyword in call.keywords:
        if keyword.arg in {None, "url"} and _names(keyword.value) & tainted:
            return True
    return False


def _iter_stmts(body: List[ast.stmt]):
    for stmt in body:
        yield stmt
        for nested in (getattr(stmt, "body", None), getattr(stmt, "orelse", None)):
            if nested:
                yield from _iter_stmts(nested)


def load(root: str, graph: Graph) -> Dict[str, dict]:
    """Fill `graph` from Python files. Return process records for later frontends."""
    base = Path(root)
    records: Dict[str, dict] = {}
    if not base.exists():
        return records
    actor = graph.add_node(NodeType.actor, "user", kind="user")
    for path in python_files(base):
        rel = _rel(base, path)
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel)
        except (OSError, SyntaxError, UnicodeError):
            continue
        functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        by_name = {fn.name: fn for fn in functions}
        imports = _imports(tree)
        prepared = [_prepare(graph, rel, source, fn) for fn in functions]
        for item, fn in zip(prepared, functions):
            _walk_body(
                graph, actor, item["id"], item["operation"], rel, source, fn, by_name, imports,
                item["authn"], item["owner"], item["dominated"], item["inside_allow"],
                hop=False, seed={},
            )
            item["reads"] = _config_reads(fn, rel)
            item["imports"] = imports
            records[item["id"]] = item
    return records


def _imports(tree: ast.AST) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mapping[alias.asname or alias.name.split(".")[0]] = alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                mapping[alias.asname or alias.name] = node.module.split(".")[0]
    return mapping


def _config_reads(fn: ast.AST, rel: str) -> List[Tuple[str, str, int]]:
    found: List[Tuple[str, str, int]] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            key = _config_read(node)
            if key:
                found.append((key, rel, node.lineno))
        elif isinstance(node, ast.Subscript):
            key = _subscript_config(node)
            if key:
                found.append((key, rel, getattr(node, "lineno", fn.lineno)))
        elif isinstance(node, ast.Attribute) and _dotted(node.value) in {"settings", "config"}:
            found.append((node.attr, rel, getattr(node, "lineno", fn.lineno)))
    return found


def _prepare(graph, rel, source, fn) -> dict:
    route = None
    for decorator in fn.decorator_list:
        route = _route(decorator)
        if route:
            break
    if route:
        method, path = route
        implicit = False
    else:
        method, path = "GET", f"/{fn.name}"
        implicit = True
    op_key = f"{method} {path}"
    process_id = graph.add_node(
        NodeType.process,
        f"{rel}:{fn.name}",
        evidence=_evidence(rel, fn.lineno, source),
        operation_key=op_key,
        implicit=implicit,
    )
    op_id = graph.add_node(
        NodeType.operation,
        op_key,
        evidence=_evidence(rel, fn.lineno, source),
        method=method,
        path=path,
        implicit=implicit,
        process=process_id,
    )
    graph.attrs(process_id)["operation"] = op_id
    return {
        "id": process_id,
        "reads": [],
        "imports": {},
        "operation": op_id,
        "implicit": implicit,
        "authn": _has_authn(fn),
        "owner": _has_owner_guard(fn),
        "dominated": _dominated_lines(fn),
        "inside_allow": _lines_inside_allow(fn),
    }


def _config_read(call: ast.Call) -> Optional[str]:
    func = call.func
    dotted = _dotted(func)
    if dotted in {"os.getenv", "os.environ.get"} and call.args:
        return _str_const(call.args[0])
    if isinstance(func, ast.Attribute) and func.attr == "get" and _dotted(func.value) == "os.environ" and call.args:
        return _str_const(call.args[0])
    return None


def _subscript_config(node: ast.Subscript) -> Optional[str]:
    target = _dotted(node.value)
    if target in {"os.environ", "config"} and isinstance(node.slice, ast.Constant):
        if isinstance(node.slice.value, str):
            return node.slice.value
    return None


def _dominated_lines(fn: ast.AST) -> Set[int]:
    """Lines after an allowlist test whose failing branch raises or returns."""
    lines: Set[int] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and _allow_not_in(node.test) and _raises_or_returns(node.body):
            for stmt in _iter_stmts(fn.body):
                lineno = getattr(stmt, "lineno", 0)
                if lineno > node.lineno:
                    lines.add(lineno)
    return lines


def _lines_inside_allow(fn: ast.AST) -> Set[int]:
    lines: Set[int] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and _allow_in_body(node.test):
            for child in ast.walk(ast.Module(body=node.body, type_ignores=[])):
                lineno = getattr(child, "lineno", None)
                if lineno:
                    lines.add(lineno)
    return lines


def _walk_body(graph, actor, process_id, op_id, rel, source, fn, by_name, imports,
               authn, owner, dominated, inside_allow, hop, seed):
    tainted: Dict[str, Set[str]] = {name: set(ids) for name, ids in seed.items()}
    origin: Dict[str, Set[str]] = {}
    created: Dict[str, str] = {}

    def ensure_param(name: str, where: str, lineno: int) -> str:
        if name in created:
            return created[name]
        param = graph.add_node(
            NodeType.parameter,
            f"{graph.attrs(op_id)['key']}|{name}|{where}",
            evidence=_evidence(rel, lineno, source),
            name=name,
            where=where,
        )
        graph.add_edge(op_id, param, EdgeType.accepts, _evidence(rel, lineno, source))
        graph.add_edge(actor, param, EdgeType.flows_to, _evidence(rel, lineno, source))
        created[name] = param
        return param

    for stmt in _iter_stmts(fn.body):
        value = getattr(stmt, "value", None)
        if isinstance(stmt, ast.Assign) and isinstance(value, ast.Call):
            got = _request_param(value)
            if got and isinstance(stmt.targets[0], ast.Name):
                param = ensure_param(got[0], got[1], value.lineno)
                tainted.setdefault(stmt.targets[0].id, set()).add(param)
        if isinstance(stmt, ast.Assign):
            attr = _request_attr(value) if value is not None else None
            if attr and isinstance(stmt.targets[0], ast.Name):
                param = ensure_param(attr[0], attr[1], stmt.lineno)
                tainted.setdefault(stmt.targets[0].id, set()).add(param)
            if isinstance(value, ast.JoinedStr) and isinstance(stmt.targets[0], ast.Name):
                found = _request_attr(value)
                if found:
                    param = ensure_param(found[0], found[1], stmt.lineno)
                    tainted.setdefault(stmt.targets[0].id, set()).add(param)
        if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
            for node in ast.walk(stmt):
                if isinstance(node, ast.Subscript):
                    key = _subscript_config(node)
                    if key:
                        graph.attrs(process_id).setdefault("config_keys", []).append((key, rel, node.lineno))
        calls = [node for node in ast.walk(stmt) if isinstance(node, ast.Call)]
        for call in calls:
            got = _request_param(call)
            if got:
                param = ensure_param(got[0], got[1], call.lineno)
                if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
                    tainted.setdefault(stmt.targets[0].id, set()).add(param)
            kind = _call_kind(call)
            if kind is None:
                _maybe_hop(graph, call, tainted, by_name, rel, source, imports, hop, actor)
                continue
            if kind == CallKind.fetch and not _url_tainted(call, {name for name, ids in tainted.items() if ids}):
                _tag_package(graph, None, call, imports)
                continue
            call_id = graph.add_node(
                NodeType.call,
                f"{rel}:{call.lineno}:{kind.value}",
                evidence=_evidence(rel, call.lineno, source),
                kind=kind.value,
                package=_package_of(call, imports),
            )
            graph.add_edge(process_id, call_id, EdgeType.invokes, _evidence(rel, call.lineno, source))
            arg_names = set()
            for arg in list(call.args) + [kw.value for kw in call.keywords]:
                arg_names |= _names(arg)
            for name in arg_names:
                for param in tainted.get(name, ()):
                    graph.add_edge(param, call_id, EdgeType.flows_to, _evidence(rel, call.lineno, source))
                for src_call in origin.get(name, ()):
                    graph.add_edge(src_call, call_id, EdgeType.flows_to, _evidence(rel, call.lineno, source))
            _attach_guards(
                graph, call, call_id, rel, source, kind, authn, owner, dominated, inside_allow, op_id,
            )
            if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
                origin.setdefault(stmt.targets[0].id, set()).add(call_id)
                tainted.setdefault(stmt.targets[0].id, set())
            _maybe_hop(graph, call, tainted, by_name, rel, source, imports, hop, actor, call_id)


def _package_of(call: ast.Call, imports: Dict[str, str]) -> Optional[str]:
    root = _dotted(call.func).split(".", 1)[0]
    return imports.get(root)


def _tag_package(graph, call_id, call, imports) -> None:
    return None


def _attach_guards(graph, call, call_id, rel, source, kind, authn, owner, dominated, inside_allow, op_id) -> None:
    line = call.lineno
    if authn:
        _guard(graph, call_id, rel, source, line, GuardKind.authn, op_id)
    if owner and kind == CallKind.load:
        _guard(graph, call_id, rel, source, line, GuardKind.authz_owner, op_id)
    if kind == CallKind.sql and _is_parameterized(call):
        _guard(graph, call_id, rel, source, line, GuardKind.parameterized, op_id)
    if line in dominated or line in inside_allow:
        _guard(graph, call_id, rel, source, line, GuardKind.allowlist, op_id)


def _guard(graph, call_id, rel, source, line, kind: GuardKind, op_id) -> None:
    guard = graph.add_node(
        NodeType.guard,
        f"{call_id}:{kind.value}",
        evidence=_evidence(rel, line, source),
        kind=kind.value,
    )
    graph.add_edge(guard, call_id, EdgeType.guards, _evidence(rel, line, source))
    if kind == GuardKind.authn:
        graph.add_edge(guard, op_id, EdgeType.guards, _evidence(rel, line, source))


def _maybe_hop(graph, call, tainted, by_name, rel, source, imports, hop, actor, call_id=None) -> None:
    if hop or not isinstance(call.func, ast.Name):
        return
    callee = by_name.get(call.func.id)
    if callee is None:
        return
    seed: Dict[str, Set[str]] = {}
    for arg_name, arg in zip(_arg_names(callee), call.args):
        ids: Set[str] = set()
        for name in _names(arg):
            ids |= tainted.get(name, set())
        if ids:
            seed[arg_name] = ids
    if not seed:
        return
    # One hop only. The callee's own calls already exist or are created with the seed.
    process_nodes = [node for node in graph.nodes(NodeType.process) if graph.attrs(node).get("key", "").endswith(f":{callee.name}")]
    if not process_nodes:
        return
    process_id = process_nodes[0]
    op_id = graph.attrs(process_id).get("operation")
    _walk_body(
        graph, actor, process_id, op_id, rel, source, callee, by_name, imports,
        False, _has_owner_guard(callee), _dominated_lines(callee), _lines_inside_allow(callee),
        hop=True, seed=seed,
    )


def _arg_names(fn: ast.AST) -> List[str]:
    names = []
    for arg in fn.args.args:
        if arg.arg in {"self", "cls", "request"}:
            continue
        names.append(arg.arg)
    return names
