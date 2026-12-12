"""SARIF 2.1 and OpenVEX for paths that already carry a weakness id."""

from datetime import datetime, timezone
from typing import Any, Dict, List


def _uri_and_line(location: str):
    if ":" not in location:
        return location, 1
    uri, _, line = location.rpartition(":")
    try:
        return uri, int(line)
    except ValueError:
        return location, 1


def to_sarif(paths: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One run. Each path is a result plus a run-level graph traversal."""
    graphs = []
    results = []
    rules = []
    seen_rules = set()
    for index, path in enumerate(paths):
        rule_id = path.get("shape") or "path"
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({"id": rule_id, "name": rule_id})
        nodes = []
        edges = []
        for offset, node_id in enumerate(path.get("node_ids") or []):
            nodes.append({"id": node_id, "label": {"text": node_id}})
            if offset:
                edges.append({
                    "id": f"e{index}-{offset}",
                    "sourceNodeId": path["node_ids"][offset - 1],
                    "targetNodeId": node_id,
                })
        graphs.append({"id": f"path-{index}", "nodes": nodes, "edges": edges})
        target_uri, target_line = _uri_and_line(path.get("target") or "")
        thread = []
        for node_id in path.get("node_ids") or []:
            snippet = (path.get("snippets") or {}).get(node_id, "")
            if ":" not in node_id:
                continue
            # Node ids are type:key. Locations live on entry and target.
        entry_uri, entry_line = _uri_and_line(path.get("entry") or "")
        for uri, line, text in (
            (entry_uri, entry_line, path.get("entry") or ""),
            (target_uri, target_line, path.get("target") or ""),
        ):
            if not uri:
                continue
            thread.append({
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": line, "snippet": {"text": text}},
                    }
                }
            })
        results.append({
            "ruleId": rule_id,
            "level": "warning",
            "message": {"text": path.get("fix_hint") or rule_id},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": target_uri or "unknown"},
                    "region": {"startLine": target_line},
                }
            }],
            "codeFlows": [{"threadFlows": [{"locations": thread}]}] if thread else [],
            "graphTraversals": [{
                "runGraphIndex": index,
                "edgeTraversals": [{"edgeId": edge["id"]} for edge in edges],
            }],
            "properties": {
                "stride": path.get("stride"),
                "cwe": path.get("cwe"),
                "exposure": path.get("exposure"),
                "action": path.get("action"),
            },
        })
    return {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "exude", "rules": rules}},
            "graphs": graphs,
            "results": results,
        }],
    }


def to_vex(paths: List[Dict[str, Any]], product: str) -> Dict[str, Any]:
    """One statement per path that names a CWE or a vulnerability."""
    statements = []
    for path in paths:
        name = path.get("cwe") or path.get("vulnerability")
        if not name:
            continue
        status = (path.get("inference") or {}).get("status") or "under_investigation"
        statement = {
            "vulnerability": {"name": name},
            "products": [{"@id": product}],
            "status": status if status in {"affected", "not_affected", "under_investigation", "fixed"} else "under_investigation",
        }
        inference = path.get("inference") or {}
        if statement["status"] == "not_affected" and inference.get("justification"):
            statement["justification"] = inference["justification"]
        if statement["status"] == "affected" and inference.get("action_statement"):
            statement["action_statement"] = inference["action_statement"]
        elif inference.get("action_statement"):
            statement["status_notes"] = inference["action_statement"]
        statements.append(statement)
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:exude:{product}",
        "author": "exude",
        "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "version": 1,
        "statements": statements,
    }
