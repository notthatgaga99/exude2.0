"""One model call per path. The answer may cite only nodes on that path."""

import json
from typing import Any, Dict, List, Optional

_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
_BANNED = ("curl", "http://", "' OR", "<script", ";--")
_ORDER = {
    "unguarded_sink": 0,
    "missing_authz": 1,
    "agent_tool_chain": 2,
    "risky_config_exposed": 3,
    "vulnerable_component_reached": 4,
}
_CAP = 25


def _action(status: str, exposure: str, kev: bool) -> str:
    if status == "not_affected":
        return "drop"
    if status == "affected" and kev:
        return "act_now"
    if status == "affected" and exposure == "confirmed":
        return "patch_this_sprint"
    return "track"


def _fallback(path: Dict[str, Any], reason: str) -> Dict[str, Any]:
    judged = dict(path)
    judged["inference"] = {
        "status": "under_investigation",
        "justification": None,
        "because_node_ids": [],
        "action_statement": path.get("fix_hint") or "",
        "confidence": 0,
        "rejected": reason,
    }
    judged["action"] = _action("under_investigation", path.get("exposure") or "", False)
    return judged


def _cites_mitigation(path: Dict[str, Any], node_ids: List[str], snippets: Dict[str, str]) -> bool:
    for node_id in node_ids:
        if ":guard:" in node_id or node_id.startswith("guard:"):
            return True
        text = snippets.get(node_id, "")
        if any(token in text for token in ("allow", "%s", "verify=True", "SafeLoader")):
            return True
    return False


def validate(raw: Any, path: Dict[str, Any], snippets: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """Return the model object when it stays on the path, else None."""
    if not isinstance(raw, dict):
        return None
    status = raw.get("status")
    if status not in {"affected", "not_affected", "under_investigation"}:
        return None
    blob = json.dumps(raw)
    if any(token in blob for token in _BANNED):
        return None
    cited = raw.get("because_node_ids") or []
    if not isinstance(cited, list) or any(node_id not in set(path.get("node_ids") or []) for node_id in cited):
        return None
    if status == "affected" and not str(raw.get("action_statement") or "").strip():
        return None
    if status == "not_affected":
        justification = raw.get("justification")
        if justification not in _JUSTIFICATIONS:
            return None
        if justification == "inline_mitigations_already_exist" and not _cites_mitigation(path, cited, snippets):
            return None
    confidence = raw.get("confidence", 0)
    if not isinstance(confidence, int) or isinstance(confidence, bool) or not 0 <= confidence <= 100:
        confidence = 0
    return {
        "status": status,
        "justification": raw.get("justification"),
        "because_node_ids": cited,
        "action_statement": str(raw.get("action_statement") or path.get("fix_hint") or ""),
        "confidence": confidence,
        "rejected": None,
    }


def _prompt(path: Dict[str, Any], snippets: Dict[str, str]) -> str:
    lines = []
    for node_id in path.get("node_ids") or []:
        snippet = snippets.get(node_id, "")
        if snippet:
            lines.append(f"{node_id}: {snippet}")
    body = "\n".join(lines[:40])
    return (
        "You are judging one path in a program.\n"
        f"Shape: {path.get('shape')}. Missing control: {path.get('missing_guard')}.\n"
        f"Known weakness: {path.get('cwe')}. Fix already proposed: {path.get('fix_hint')}.\n"
        "Cite only node ids from the path. Describe the fix, not an attack.\n"
        "Reply as JSON with status, justification, because_node_ids, action_statement, confidence.\n"
        f"Path:\n{body}"
    )


def infer_paths(paths: List[Dict[str, Any]], client: Any = None, snippets: Optional[Dict[str, Dict[str, str]]] = None) -> List[Dict[str, Any]]:
    """Judge up to 25 paths. Without a client every path stays under investigation."""
    ordered = sorted(paths, key=lambda item: _ORDER.get(item.get("shape"), 9))
    judged = []
    for index, path in enumerate(ordered):
        local = (snippets or {}).get(id(path), {})
        if local == {} and path.get("snippets"):
            local = path["snippets"]
        if client is None or index >= _CAP:
            judged.append(_fallback(path, "no_model" if client is None else "cap"))
            continue
        try:
            raw = client.generate_json(_prompt(path, local))
        except Exception:
            judged.append(_fallback(path, "model_error"))
            continue
        parsed = validate(raw, path, local)
        if parsed is None:
            judged.append(_fallback(path, "rejected"))
            continue
        done = dict(path)
        done["inference"] = parsed
        kev = bool(path.get("kev"))
        done["action"] = _action(parsed["status"], path.get("exposure") or "", kev)
        judged.append(done)
    return judged
