"""Solution generator for dependency resolution results."""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path

logger = logging.getLogger(__name__)


class SolutionGenerator:
    """Generator for dependency resolution solutions."""
    
    def __init__(self):
        """Initialize solution generator."""
        pass
    
    def generate_solution(
        self,
        best_path: Dict[str, Any],
        original_requirements: Dict[str, Dict[str, Any]],
        vulnerabilities: Dict[str, List[Dict[str, Any]]]
    ) -> Dict[str, Any]:
        """Generate solution output from best path.
        
        Args:
            best_path: Best upgrade path dictionary
            original_requirements: Original requirements dictionary
            vulnerabilities: Dictionary of vulnerabilities
            
        Returns:
            Solution dictionary with requirements.txt and migration guide
        """
        solution = {
            "status": "success",
            "updated_requirements": best_path["packages"],
            "migration_steps": [],
            "vulnerabilities_fixed": list(best_path.get("vulnerabilities_fixed", set())),
            "conflicts": best_path.get("conflicts", []),
            "changes": []
        }
        
        # Generate migration steps
        path = best_path.get("path", [])
        for step in path:
            migration_step = {
                "package": step["package"],
                "from_version": step["from_version"],
                "to_version": step["to_version"],
                "reason": step.get("reason", "Fix vulnerability"),
                "command": f"pip install {step['package']}=={step['to_version']}"
            }
            
            # Find vulnerabilities fixed by this step
            package_name = step["package"].lower()
            if package_name in vulnerabilities:
                vuln_list = vulnerabilities[package_name]
                fixed_vulns = []
                for vuln in vuln_list:
                    version_constraint = vuln.get("library_version", "")
                    if version_constraint:
                        try:
                            from packaging.specifiers import SpecifierSet
                            spec = SpecifierSet(version_constraint)
                            if spec.contains(step["from_version"]) and not spec.contains(step["to_version"]):
                                fixed_vulns.append({
                                    "cve_id": vuln.get("cve_id"),
                                    "severity": vuln.get("severity"),
                                    "description": vuln.get("description")
                                })
                        except:
                            pass
                
                migration_step["vulnerabilities_fixed"] = fixed_vulns
            
            solution["migration_steps"].append(migration_step)
            solution["changes"].append({
                "package": step["package"],
                "action": "upgrade",
                "from": step["from_version"],
                "to": step["to_version"]
            })
        
        # Generate updated requirements.txt content
        solution["requirements_txt"] = self._generate_requirements_txt(
            best_path["packages"]
        )
        
        # Generate migration guide
        solution["migration_guide"] = self._generate_migration_guide(solution)
        
        return solution
    
    def generate_wrapper_suggestion(
        self,
        package_name: str,
        vulnerability: Dict[str, Any],
        reason: str
    ) -> Dict[str, Any]:
        """Generate wrapper suggestion when no solution exists.
        
        Args:
            package_name: Name of the package
            vulnerability: Vulnerability dictionary
            reason: Reason why wrapper is needed
            
        Returns:
            Wrapper suggestion dictionary
        """
        wrapper = {
            "type": "wrapper",
            "package": package_name,
            "vulnerability": vulnerability,
            "reason": reason,
            "suggestion": f"Create a wrapper for {package_name} to minimize attack surface",
            "template": self._get_wrapper_template(package_name, vulnerability)
        }
        
        return wrapper
    
    def _generate_requirements_txt(
        self, 
        packages: Dict[str, Dict[str, Any]]
    ) -> str:
        """Generate requirements.txt content from packages.
        
        Args:
            packages: Dictionary of package information
            
        Returns:
            Requirements.txt content as string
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
    
    def _generate_migration_guide(self, solution: Dict[str, Any]) -> str:
        """Generate migration guide text.
        
        Args:
            solution: Solution dictionary
            
        Returns:
            Migration guide as string
        """
        guide_lines = [
            "# Dependency Migration Guide",
            "",
            "## Summary",
            f"- Vulnerabilities Fixed: {len(solution['vulnerabilities_fixed'])}",
            f"- Packages Updated: {len(solution['changes'])}",
            f"- Conflicts: {len(solution['conflicts'])}",
            "",
            "## Migration Steps",
            ""
        ]
        
        for i, step in enumerate(solution["migration_steps"], 1):
            guide_lines.append(f"### Step {i}: Update {step['package']}")
            guide_lines.append(f"- **From:** {step['from_version']}")
            guide_lines.append(f"- **To:** {step['to_version']}")
            guide_lines.append(f"- **Reason:** {step['reason']}")
            guide_lines.append(f"- **Command:** `{step['command']}`")
            
            if step.get("vulnerabilities_fixed"):
                guide_lines.append("- **Vulnerabilities Fixed:**")
                for vuln in step["vulnerabilities_fixed"]:
                    guide_lines.append(f"  - {vuln['cve_id']}: {vuln['description']}")
            
            guide_lines.append("")
        
        if solution["conflicts"]:
            guide_lines.append("## Conflicts")
            guide_lines.append("")
            for conflict in solution["conflicts"]:
                guide_lines.append(f"- {conflict['package']} requires {conflict['dependency']} {conflict['required']}, but {conflict['existing']} is installed")
            guide_lines.append("")
        
        guide_lines.append("## Updated Requirements")
        guide_lines.append("")
        guide_lines.append("```")
        guide_lines.append(solution["requirements_txt"])
        guide_lines.append("```")
        
        return "\n".join(guide_lines)
    
    def _get_wrapper_template(
        self, 
        package_name: str, 
        vulnerability: Dict[str, Any]
    ) -> str:
        """Get wrapper template code.
        
        Args:
            package_name: Name of the package
            vulnerability: Vulnerability dictionary
            
        Returns:
            Wrapper template code as string
        """
        template = f'''"""
Wrapper for {package_name} to minimize attack surface.
Vulnerability: {vulnerability.get('cve_id', 'Unknown')} - {vulnerability.get('description', '')}
"""

import warnings
from typing import Any, Optional

# Import only safe functions from {package_name}
# from {package_name} import safe_function1, safe_function2

class {package_name.title()}Wrapper:
    """Wrapper class for {package_name} with security restrictions."""
    
    def __init__(self):
        """Initialize wrapper."""
        warnings.warn(
            f"Using wrapper for {package_name} due to vulnerability {vulnerability.get('cve_id', 'Unknown')}",
            SecurityWarning
        )
        # Initialize only safe components
    
    # Implement wrapper methods that expose only safe functionality
    # Example:
    # def safe_method(self, *args, **kwargs):
    #     # Validate inputs
    #     # Call original method with restrictions
    #     # Return result
    #     pass

# Usage example:
# wrapper = {package_name.title()}Wrapper()
# result = wrapper.safe_method(...)
'''
        return template

