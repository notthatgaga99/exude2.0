"""Requirements.txt parser with full pip support."""

import re
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from packaging import version as pkg_version
from packaging.requirements import Requirement

logger = logging.getLogger(__name__)


class RequirementsParser:
    """Parser for requirements.txt files with full pip support."""
    
    def __init__(self):
        """Initialize requirements parser."""
        pass
    
    def parse_requirements_file(self, requirements_path: str) -> Dict[str, Any]:
        """Parse a requirements.txt file.
        
        Args:
            requirements_path: Path to requirements.txt file
            
        Returns:
            Dictionary with parsed requirements
        """
        path = Path(requirements_path)
        if not path.exists():
            logger.error(f"Requirements file not found: {requirements_path}")
            return {"packages": {}, "errors": []}
        
        packages = {}
        errors = []
        
        with open(path, 'r', encoding='utf-8') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                
                # Skip comments and empty lines
                if not line or line.startswith('#'):
                    continue
                
                # Remove inline comments
                if '#' in line:
                    line = line.split('#')[0].strip()
                
                try:
                    # Parse requirement
                    req = Requirement(line)
                    package_name = req.name.lower()
                    
                    # Extract version specifiers
                    version_specs = []
                    for spec in req.specifier:
                        version_specs.append(str(spec))
                    
                    # Combine specs into constraint string
                    if version_specs:
                        constraint = ",".join(version_specs)
                    else:
                        constraint = "*"
                    
                    packages[package_name] = {
                        "name": package_name,
                        "original_name": req.name,
                        "constraint": constraint,
                        "specifiers": version_specs,
                        "extras": list(req.extras) if req.extras else [],
                        "marker": str(req.marker) if req.marker else None,
                        "line_number": line_num,
                        "original_line": line
                    }
                    
                except Exception as e:
                    error_msg = f"Error parsing line {line_num}: {line} - {e}"
                    logger.warning(error_msg)
                    errors.append({
                        "line_number": line_num,
                        "line": line,
                        "error": str(e)
                    })
        
        return {
            "packages": packages,
            "errors": errors,
            "total_packages": len(packages)
        }
    
    def find_package_version(self, constraint: str, available_versions: List[str]) -> Optional[str]:
        """Find a specific version that satisfies a constraint.
        
        Args:
            constraint: Version constraint string
            available_versions: List of available versions
            
        Returns:
            Best matching version or None
        """
        if not available_versions:
            return None
        
        if constraint == "*":
            # Return latest version
            try:
                versions = sorted(available_versions, key=lambda v: pkg_version.parse(v), reverse=True)
                return versions[0]
            except:
                return available_versions[-1]
        
        try:
            req = Requirement(f"package{constraint}")
            spec = req.specifier
            
            # Find best matching version
            matching_versions = [v for v in available_versions if spec.contains(v)]
            
            if not matching_versions:
                return None
            
            # Return latest matching version
            try:
                matching_versions.sort(key=lambda v: pkg_version.parse(v), reverse=True)
                return matching_versions[0]
            except:
                return matching_versions[-1]
                
        except Exception as e:
            logger.warning(f"Error finding version for constraint {constraint}: {e}")
            return None
    
    def generate_requirements_file(self, packages: Dict[str, Dict[str, Any]]) -> str:
        """Generate a requirements.txt file from package dictionary.
        
        Args:
            packages: Dictionary of package information
            
        Returns:
            Requirements.txt file content as string
        """
        lines = []
        
        for package_name, package_info in sorted(packages.items()):
            line_parts = [package_info.get("original_name", package_name)]
            
            # Add version constraint
            constraint = package_info.get("constraint", "*")
            if constraint != "*":
                line_parts.append(constraint)
            
            # Add extras
            extras = package_info.get("extras", [])
            if extras:
                line_parts[0] += f"[{','.join(extras)}]"
            
            # Add marker
            marker = package_info.get("marker")
            if marker:
                line_parts.append(f"; {marker}")
            
            lines.append("".join(line_parts))
        
        return "\n".join(lines)
    
    def extract_version_from_constraint(self, constraint: str) -> Optional[str]:
        """Extract a specific version from a constraint string.
        
        Args:
            constraint: Version constraint (e.g., "==2.0.0", ">=2.0.0,<3.0.0")
            
        Returns:
            Extracted version string or None
        """
        # Try to extract == version first
        match = re.search(r'==\s*([^\s,]+)', constraint)
        if match:
            return match.group(1)
        
        # Try to extract >= version
        match = re.search(r'>=\s*([^\s,]+)', constraint)
        if match:
            return match.group(1)
        
        # Try to extract > version
        match = re.search(r'>\s*([^\s,]+)', constraint)
        if match:
            return match.group(1)
        
        return None








