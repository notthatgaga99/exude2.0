"""Minimal CycloneDX 1.6 SBOM from a Python requirements file.

EU CRA and most enterprise AppSec programs now expect an SBOM next to the
scan. This writer records what the manifest declares. It does not resolve
transitive dependencies or contact a registry.
"""

import json
from pathlib import Path
from typing import Any, Dict, List
from uuid import uuid4

from packaging.requirements import Requirement


def _components(requirements_path: Path) -> List[Dict[str, Any]]:
    components = []
    text = requirements_path.read_text(encoding="utf-8")
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        try:
            req = Requirement(line)
        except Exception:
            continue
        specs = list(req.specifier)
        version = str(specs[0].version) if len(specs) == 1 and specs[0].operator == "==" else None
        purl = f"pkg:pypi/{req.name.lower()}"
        if version:
            purl = f"{purl}@{version}"
        component: Dict[str, Any] = {
            "type": "library",
            "name": req.name,
            "purl": purl,
            "bom-ref": purl,
        }
        if version:
            component["version"] = version
        else:
            component["properties"] = [
                {"name": "exude:version-constraint", "value": str(req.specifier) or "*"}
            ]
        components.append(component)
    return components


def cyclonedx_from_requirements(requirements_path: str, app_name: str = "application") -> Dict[str, Any]:
    """Build a CycloneDX JSON document from a requirements file."""
    path = Path(requirements_path)
    components = _components(path) if path.is_file() else []
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": app_name,
            },
            "properties": [
                {
                    "name": "exude:scope",
                    "value": "direct requirements only; transitive deps are not resolved",
                }
            ],
        },
        "components": components,
    }


def write_sbom(requirements_path: str, output_path: str, app_name: str = "application") -> str:
    """Write the SBOM and return the output path."""
    document = cyclonedx_from_requirements(requirements_path, app_name=app_name)
    dest = Path(output_path)
    dest.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return str(dest)
