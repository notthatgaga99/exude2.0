"""Dependency-manifest checks that match the current supply-chain news.

- Typosquats / slopsquats: AI coding tools invent package names one edit away
  from a real library. Those names get registered by attackers.
- Dependency confusion: a private name resolved from a public index.
- Unpinned dependencies and plaintext VCS URLs.

This is a manifest heuristic. It does not query PyPI.
"""

from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence

from packaging.requirements import Requirement

# High-traffic names attackers and slopsquat research actually target.
POPULAR = (
    "requests",
    "urllib3",
    "django",
    "flask",
    "fastapi",
    "numpy",
    "pandas",
    "pillow",
    "cryptography",
    "pyyaml",
    "setuptools",
    "boto3",
    "redis",
    "celery",
    "sqlalchemy",
    "jinja2",
    "werkzeug",
    "aiohttp",
    "httpx",
    "pydantic",
    "tensorflow",
    "torch",
    "scikit-learn",
    "matplotlib",
    "beautifulsoup4",
)


def _distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def closest_popular(name: str, popular: Sequence[str] = POPULAR) -> tuple:
    best = None
    best_d = 3
    for candidate in popular:
        if candidate == name:
            return candidate, 0
        dist = _distance(name, candidate)
        if dist < best_d:
            best, best_d = candidate, dist
    return best, best_d


def scan_requirements(requirements_path: str, internal_prefixes: Iterable[str] = ()) -> List[Dict[str, Any]]:
    """Return supply-chain findings for one requirements file."""
    path = Path(requirements_path)
    if not path.is_file():
        return []

    prefixes = tuple(p.lower() for p in internal_prefixes)
    findings: List[Dict[str, Any]] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = raw.strip()
        lower = stripped.lower()
        if lower.startswith("--extra-index-url") or lower.startswith("--index-url"):
            if "pypi.org" not in lower and "pypi.python.org" not in lower:
                findings.append(_finding(
                    "dependency_confusion_index",
                    line_no,
                    "A non-default package index is configured. Private names can be shadowed by a public upload.",
                ))
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("-"):
            continue
        if lower.startswith("git+http://") or "http://" in lower.split("@", 1)[0]:
            findings.append(_finding(
                "unpinned",
                line_no,
                "Plaintext VCS URL. Pin a commit and use https.",
            ))
            continue
        try:
            req = Requirement(stripped.split("#", 1)[0].strip())
        except Exception:
            continue
        name = req.name.lower()
        if not req.specifier:
            findings.append(_finding(
                "unpinned",
                line_no,
                f"{req.name} has no version pin. A later release can change behavior under you.",
            ))
        if prefixes and name.startswith(prefixes):
            findings.append(_finding(
                "dependency_confusion_index",
                line_no,
                f"{req.name} matches an internal prefix. Confirm it cannot be installed from the public index.",
            ))
        popular, dist = closest_popular(name)
        if popular and 0 < dist <= 2:
            findings.append(_finding(
                "slopsquat",
                line_no,
                f"{req.name} is edit-distance {dist} from {popular}. This is the slopsquat/typosquat pattern.",
            ))
    return findings


def _finding(kind: str, line: int, description: str) -> Dict[str, Any]:
    return {
        "type": kind,
        "line": line,
        "severity": "HIGH" if kind != "unpinned" else "MEDIUM",
        "description": description,
        "reachable": True,
        "exploitability_grade": "LIKELY_EXPLOITABLE",
    }
