"""Turn a finding into an action, using reachability plus optional threat intel.

This follows the 2026 prioritization stack used by AppSec teams:

- Reachability: is the bad code on a live path? (from the exploitability grader)
- KEV: has CISA confirmed exploitation in the wild? (caller-supplied, never guessed)
- EPSS: probability of exploitation in the next 30 days (caller-supplied, 0..1)

SSVC is a decision tree, not a score. The actions below are a small local
tree in that spirit. They are not a certified SSVC implementation.
"""

from typing import Any, Dict, Optional

_EXPLOITABLE = {"EXPLOITABLE", "LIKELY_EXPLOITABLE"}
_DEAD = {"NOT_EXPLOITABLE", "FALSE_POSITIVE"}

# FIRST treats higher EPSS as more likely. 0.5 is a deliberate "likely soon"
# bar for this POC, not an official FIRST threshold.
_HIGH_EPSS = 0.5


def _reachable(finding: Dict[str, Any]) -> Optional[bool]:
    if "reachable" in finding and finding["reachable"] is not None:
        return bool(finding["reachable"])
    grade = str(finding.get("exploitability_grade") or "").upper()
    if grade in _DEAD:
        return False
    if finding.get("data_flow_path"):
        return True
    if grade in _EXPLOITABLE or grade == "POTENTIALLY_EXPLOITABLE":
        return True
    return None


def prioritize_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Attach an action and the evidence used to choose it.

    Actions:
    - act_now: confirmed exploitation (KEV) on a reachable path, or a high
      EPSS on a reachable exploitable path
    - patch_this_sprint: reachable and graded exploitable, intel not required
    - track: everything else, including unreachable library CVEs
    - drop: graded false positive or dead code
    """
    grade = str(finding.get("exploitability_grade") or "UNKNOWN").upper()
    reachable = _reachable(finding)
    kev = finding.get("kev")
    epss = finding.get("epss")
    intel_attached = kev is not None or epss is not None

    reasons = []
    if grade in _DEAD or reachable is False:
        action = "drop" if grade == "FALSE_POSITIVE" else "track"
        if grade in _DEAD:
            action = "drop"
        reasons.append("No live path, or the grader marked this a false positive.")
    elif kev is True and reachable is not False:
        action = "act_now"
        reasons.append("CISA KEV: exploitation has been observed, and the path is not dead.")
    elif (
        isinstance(epss, (int, float))
        and epss >= _HIGH_EPSS
        and reachable is True
        and grade in _EXPLOITABLE
    ):
        action = "act_now"
        reasons.append(
            f"EPSS {epss:.2f} and a reachable exploitable sink. Patch before the 30-day window."
        )
    elif reachable is True and grade in _EXPLOITABLE:
        action = "patch_this_sprint"
        reasons.append("User-controlled data reaches a dangerous sink. Threat intel was not required for this call.")
    else:
        action = "track"
        reasons.append("Keep it on the backlog until reachability or threat intel changes the decision.")

    if not intel_attached:
        reasons.append("KEV/EPSS not attached. Do not treat the absence of intel as 'not exploited'.")

    return {
        "action": action,
        "reachable": reachable,
        "exploitability_grade": grade,
        "kev": kev if kev is not None else None,
        "epss": epss if isinstance(epss, (int, float)) else None,
        "threat_intel": "attached" if intel_attached else "not_attached",
        "reasons": reasons,
    }
