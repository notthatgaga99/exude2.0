"""One posture report: code findings, supply chain, SBOM, and an action list."""

from pathlib import Path
from typing import Any, Dict, List, Optional

from .agent_risks import scan_agent_risks
from .hostile import scan_hostile
from .prioritize import prioritize_finding
from .sbom import cyclonedx_from_requirements
from .supply_chain import scan_requirements
from .taxonomy import classify


def _annotate(finding: Dict[str, Any]) -> Dict[str, Any]:
    tax = classify(str(finding.get("type") or finding.get("vulnerability_type") or ""), finding.get("cwe"))
    decision = prioritize_finding(finding)
    annotated = dict(finding)
    annotated["taxonomy"] = tax
    annotated["decision"] = decision
    return annotated


def build_posture(
    codebase_path: str,
    findings: Optional[List[Dict[str, Any]]] = None,
    requirements_path: Optional[str] = None,
    app_name: Optional[str] = None,
    internal_prefixes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Build a prioritised posture report.

    `findings` are existing scanner results. Agent-risk and manifest checks
    are added here. KEV and EPSS stay empty unless a finding already has them.
    """
    code_findings = list(findings or [])
    code_findings.extend(scan_hostile(codebase_path))
    code_findings.extend(scan_agent_risks(codebase_path))

    manifest_findings: List[Dict[str, Any]] = []
    sbom = None
    req = Path(requirements_path) if requirements_path else None
    if req is None:
        candidate = Path(codebase_path) / "requirements.txt"
        if candidate.is_file():
            req = candidate
    if req and req.is_file():
        manifest_findings = scan_requirements(str(req), internal_prefixes or ())
        sbom = cyclonedx_from_requirements(str(req), app_name or Path(codebase_path).name)

    annotated = [_annotate(item) for item in code_findings + manifest_findings]
    counts = {"act_now": 0, "patch_this_sprint": 0, "track": 0, "drop": 0}
    for item in annotated:
        action = item["decision"]["action"]
        counts[action] = counts.get(action, 0) + 1

    return {
        "application": app_name or Path(codebase_path).name,
        "summary": counts,
        "findings": annotated,
        "sbom": sbom,
        "notes": [
            "Actions use reachability plus optional KEV/EPSS. Missing intel is labeled not_attached.",
            "Agent findings are reviews against OWASP LLM Top 10 2026, not confirmed exploits.",
            "The SBOM lists direct requirements only.",
            "Hostile-code findings are a shape check: decoded or downloaded bytes passed to exec, eval, or a shell. No model is called.",
        ],
    }
