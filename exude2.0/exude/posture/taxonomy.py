"""Map scanner finding types to CWE, CAPEC, ATT&CK, and OWASP LLM 2026.

Only identifiers this module is sure about are emitted. Unknown types stay
unmapped instead of receiving a guessed technique.
"""

from typing import Any, Dict, Optional

# Keys are substrings matched against a normalized finding type.
_RULES = (
    {
        "match": ("sql", "sqli"),
        "cwe": "CWE-89",
        "capec": "CAPEC-66",
        "attack": "T1190",
        "name": "SQL injection",
    },
    {
        "match": ("command", "os_system", "shell", "subprocess"),
        "cwe": "CWE-78",
        "capec": "CAPEC-88",
        "attack": "T1059",
        "name": "OS command injection",
    },
    {
        "match": ("path", "traversal", "open"),
        "cwe": "CWE-22",
        "capec": "CAPEC-126",
        "attack": None,
        "name": "Path traversal",
    },
    {
        "match": ("obfuscated",),
        "cwe": "CWE-506",
        "capec": None,
        "attack": "T1059",
        "name": "Embedded malicious code",
    },
    {
        "match": ("eval", "exec", "code_injection"),
        "cwe": "CWE-95",
        "capec": "CAPEC-242",
        "attack": "T1059",
        "name": "Code injection",
    },
    {
        "match": ("pickle", "deserial"),
        "cwe": "CWE-502",
        "capec": "CAPEC-586",
        "attack": "T1059",
        "name": "Deserialization of untrusted data",
    },
    {
        "match": ("secret", "password", "hardcoded", "credential", "api_key"),
        "cwe": "CWE-798",
        "capec": None,
        "attack": "T1552.001",
        "name": "Hardcoded credentials",
    },
    {
        "match": ("ssrf",),
        "cwe": "CWE-918",
        "capec": "CAPEC-664",
        "attack": "T1190",
        "name": "Server-side request forgery",
    },
    {
        "match": ("xss",),
        "cwe": "CWE-79",
        "capec": "CAPEC-63",
        "attack": None,
        "name": "Cross-site scripting",
    },
    {
        "match": ("prompt_injection", "llm01"),
        "cwe": None,
        "capec": None,
        "attack": None,
        "owasp_llm": "LLM01:2026",
        "name": "Prompt injection",
    },
    {
        "match": ("excessive_agency", "llm03"),
        "cwe": None,
        "capec": None,
        "attack": None,
        "owasp_llm": "LLM03:2026",
        "name": "Excessive agency",
    },
    {
        "match": ("unsafe_output", "llm10", "improper_output"),
        "cwe": "CWE-94",
        "capec": "CAPEC-242",
        "attack": "T1059",
        "owasp_llm": "LLM10:2026",
        "name": "Improper output handling",
    },
    {
        "match": ("slopsquat", "typosquat", "dependency_confusion", "unpinned"),
        "cwe": "CWE-829",
        "capec": None,
        "attack": "T1195.001",
        "owasp_llm": "LLM04:2026",
        "name": "Inclusion of untrusted code / AI supply chain",
    },
)


def classify(finding_type: str, existing_cwe: Optional[str] = None) -> Dict[str, Any]:
    """Return taxonomy fields for a finding type."""
    key = (finding_type or "").lower().replace("-", "_").replace(" ", "_")
    chosen = None
    for rule in _RULES:
        if any(token in key for token in rule["match"]):
            chosen = rule
            break

    if chosen is None:
        return {
            "name": finding_type or "unclassified",
            "cwe": existing_cwe,
            "capec": None,
            "attack": None,
            "owasp_llm": None,
        }

    return {
        "name": chosen["name"],
        "cwe": existing_cwe or chosen.get("cwe"),
        "capec": chosen.get("capec"),
        "attack": chosen.get("attack"),
        "owasp_llm": chosen.get("owasp_llm"),
    }
