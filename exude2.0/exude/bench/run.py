"""Score the current scanner against the labeled cases.

A true positive is one expected path whose entry or target line carries a
finding of a type this scanner can emit for that shape. A false negative is
an expected path with no such finding. A false positive is a finding of
that type on a line the case marks must_not_flag. Shapes this scanner cannot
represent stay at zero true positives. The process exits non-zero only when
a case cannot be scanned.
"""

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from exude.scan import scan

CASES = Path(__file__).resolve().parent / "cases"

# Finding types the scanner emits today, per labeled shape.
# An empty set means the scanner has no detector for that shape.
SHAPE_TYPES = {
    "missing_authz": set(),
    "cross_function_sql": {"sql_injection"},
    "risky_config_exposed": set(),
    "ssrf_verify_off": set(),
    "agent_tool_chain": {"prompt_injection", "unsafe_output", "excessive_agency"},
    "slopsquat_reachable": {"slopsquat"},
}

MANIFEST_TYPES = {"slopsquat", "unpinned", "dependency_confusion_index"}


def finding_location(finding: Dict[str, Any], case_dir: Path) -> str:
    """Return `relative/path:line` for one finding."""
    line = finding.get("line")
    raw = finding.get("file")
    if not raw:
        if finding.get("type") in MANIFEST_TYPES:
            return f"requirements.txt:{line}"
        return f"unknown:{line}"
    path = Path(str(raw))
    if path.is_absolute():
        try:
            rel = path.resolve().relative_to(case_dir.resolve()).as_posix()
        except ValueError:
            rel = path.name
    else:
        rel = path.as_posix()
    return f"{rel}:{line}"


def _blank() -> Dict[str, Dict[str, int]]:
    return {shape: {"tp": 0, "fp": 0, "fn": 0} for shape in SHAPE_TYPES}


def score_case(report: Dict[str, Any], expected: Dict[str, Any], case_dir: Path) -> Dict[str, Dict[str, int]]:
    """Score one scan report against one expected.json."""
    counts = _blank()
    findings = report.get("findings") or []
    located = [(finding, finding_location(finding, case_dir)) for finding in findings]
    blocked = set(expected.get("must_not_flag") or [])
    paths = [item for item in (expected.get("paths") or []) if item.get("status") == "affected"]

    for path in paths:
        shape = path["shape"]
        accepted = SHAPE_TYPES.get(shape, set())
        wanted = {path["entry"], path["target"]}
        hit = any(
            finding.get("type") in accepted and loc in wanted
            for finding, loc in located
        )
        if shape not in counts:
            counts[shape] = {"tp": 0, "fp": 0, "fn": 0}
        if hit:
            counts[shape]["tp"] += 1
            path["_hit"] = True
        else:
            counts[shape]["fn"] += 1

    for graph_path in report.get("paths") or []:
        bench = graph_path.get("benchmark_shape") or graph_path.get("shape")
        entry = graph_path.get("entry")
        target = graph_path.get("target")
        if entry in blocked or target in blocked:
            counts.setdefault(bench, {"tp": 0, "fp": 0, "fn": 0})
            counts[bench]["fp"] += 1
            continue
        for path in paths:
            if path.get("_hit"):
                continue
            if path.get("shape") != bench:
                continue
            if path.get("entry") == entry and path.get("target") == target:
                counts[path["shape"]]["fn"] -= 1
                counts[path["shape"]]["tp"] += 1
                path["_hit"] = True
                break

    for finding, loc in located:
        if loc not in blocked:
            continue
        kind = finding.get("type")
        for shape, accepted in SHAPE_TYPES.items():
            if kind in accepted:
                counts[shape]["fp"] += 1
    return counts


def _add(total: Dict[str, Dict[str, int]], part: Dict[str, Dict[str, int]]) -> None:
    for shape, row in part.items():
        bucket = total.setdefault(shape, {"tp": 0, "fp": 0, "fn": 0})
        for key in ("tp", "fp", "fn"):
            bucket[key] += row[key]


def load_expected(case_dir: Path) -> Dict[str, Any]:
    return json.loads((case_dir / "expected.json").read_text(encoding="utf-8"))


def iter_cases(root: Optional[Path] = None) -> Iterable[Path]:
    base = root or CASES
    return sorted(path for path in base.iterdir() if (path / "expected.json").is_file())


def run_benchmark(root: Optional[Path] = None) -> Dict[str, Any]:
    """Scan every case and return per-shape counts."""
    totals = _blank()
    cases: List[Dict[str, Any]] = []
    for case_dir in iter_cases(root):
        expected = load_expected(case_dir)
        report = scan(str(case_dir))
        part = score_case(report, expected, case_dir)
        _add(totals, part)
        cases.append({"id": case_dir.name, "shapes": part})
    summary = {"tp": 0, "fp": 0, "fn": 0}
    for row in totals.values():
        for key in summary:
            summary[key] += row[key]
    return {"shapes": totals, "summary": summary, "cases": cases}


def main() -> None:
    print(json.dumps(run_benchmark(), indent=2))


if __name__ == "__main__":
    main()
