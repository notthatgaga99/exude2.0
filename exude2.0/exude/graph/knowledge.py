"""Attach confirmed identifiers to a path. Unknown kinds stay unmapped.

Titles checked against CWE 5.0:
CWE-639 Authorization Bypass Through User-Controlled Key
CWE-862 Missing Authorization
CWE-489 Active Debug Code
CWE-942 Permissive Cross-domain Security Policy with Untrusted Domains
CWE-295 Improper Certificate Validation
"""

from typing import Any, Dict, Optional

from exude.posture.taxonomy import classify

_FIX = {
    "missing_authz": "Compare the loaded record's owner with the caller before using it.",
    "sql": "Pass the query and the user value as separate arguments so the driver binds the parameter.",
    "shell": "Run a fixed command and pass user data as data, not as part of the command string.",
    "fetch": "Fetch only hosts on an allowlist, and leave TLS verification on.",
    "deserialize": "Load untrusted data with a loader that does not construct arbitrary objects.",
    "file": "Keep the opened path inside a fixed directory.",
    "redirect": "Send the user only to destinations on a fixed list.",
    "debug": "Turn debug off on any service that is published.",
    "cors": "Restrict the allowed origin to the application host.",
    "tls_verify_off": "Leave TLS certificate verification on.",
    "allowed_hosts": "Set the allowed hosts to the application's own host names.",
    "short_secret": "Replace the short secret with a long random value supplied outside the source tree.",
    "agent_tool_chain": "Allow only known tool names before a model reply can run a command.",
    "prompt": "Allow only known tool names before a model reply can run a command.",
}


def _tax(kind: str) -> Dict[str, Optional[str]]:
    found = classify(kind)
    if found.get("name") == kind and found.get("cwe") is None and found.get("capec") is None:
        return {"cwe": None, "capec": None, "attack": None, "owasp_llm": None}
    return {
        "cwe": found.get("cwe"),
        "capec": found.get("capec"),
        "attack": found.get("attack"),
        "owasp_llm": found.get("owasp_llm"),
    }


def weave(path: Dict[str, Any]) -> Dict[str, Any]:
    """Return the path plus STRIDE, weakness ids, and a one-line fix."""
    shape = path.get("shape") or ""
    kind = path.get("kind") or ""
    record = dict(path)
    record["cwe"] = None
    record["cwes"] = []
    record["capec"] = None
    record["attack"] = None
    record["owasp_llm"] = None
    record["stride"] = None
    record["fix_hint"] = _FIX.get(kind) or _FIX.get(shape) or "Remove the path from outside input to this operation."

    if shape == "missing_authz":
        record["cwes"] = ["CWE-639", "CWE-862"]
        record["cwe"] = "CWE-639"
        record["stride"] = "elevation of privilege"
        record["fix_hint"] = _FIX["missing_authz"]
        return record

    if shape == "risky_config_exposed":
        record["stride"] = "information disclosure"
        if kind == "debug":
            record["cwe"] = "CWE-489"
            record["cwes"] = ["CWE-489"]
            record["fix_hint"] = _FIX["debug"]
        elif kind == "cors":
            record["cwe"] = "CWE-942"
            record["cwes"] = ["CWE-942"]
            record["fix_hint"] = _FIX["cors"]
        elif kind == "tls_verify_off":
            record["cwe"] = "CWE-295"
            record["cwes"] = ["CWE-295"]
            record["fix_hint"] = _FIX["tls_verify_off"]
        elif kind in _FIX:
            record["fix_hint"] = _FIX[kind]
        return record

    if shape == "agent_tool_chain":
        tax = _tax("unsafe_output")
        record.update(tax)
        record["cwes"] = [tax["cwe"]] if tax.get("cwe") else []
        record["stride"] = "elevation of privilege"
        record["fix_hint"] = _FIX["agent_tool_chain"]
        return record

    if shape == "unguarded_sink":
        lookup = {"sql": "sql", "shell": "shell", "fetch": "ssrf", "deserialize": "deserial", "file": "path"}.get(kind, "")
        tax = _tax(lookup) if lookup else {"cwe": None, "capec": None, "attack": None, "owasp_llm": None}
        record.update(tax)
        record["cwes"] = [tax["cwe"]] if tax.get("cwe") else []
        if kind in {"sql", "shell"}:
            record["stride"] = "tampering"
        elif kind == "fetch":
            record["stride"] = "information disclosure"
        record["fix_hint"] = _FIX.get(kind, record["fix_hint"])
        return record

    if shape == "vulnerable_component_reached":
        tax = _tax("slopsquat")
        record.update(tax)
        record["cwes"] = [tax["cwe"]] if tax.get("cwe") else []
        record["stride"] = "tampering"
        return record

    return record
