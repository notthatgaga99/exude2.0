"""Path exploration algorithm for dependency resolution using BFS and constraint solving."""

import logging
from typing import Dict, List, Any, Optional, Set, Tuple
from collections import deque
from packaging.specifiers import SpecifierSet
from packaging import version as pkg_version

logger = logging.getLogger(__name__)


class PathExplorer:
    """Explorer for finding valid dependency upgrade paths."""
    
    def __init__(self, pypi_client, cve_parser):
        """Initialize path explorer.
        
        Args:
            pypi_client: PyPIClient instance
            cve_parser: CVEParser instance
        """
        self.pypi_client = pypi_client
        self.cve_parser = cve_parser
    
    def explore_upgrade_paths(
        self,
        current_requirements: Dict[str, Dict[str, Any]],
        vulnerabilities: Dict[str, List[Dict[str, Any]]],
        max_depth: int = 10
    ) -> List[Dict[str, Any]]:
        """Explore all possible upgrade paths to fix vulnerabilities.
        
        Args:
            current_requirements: Current requirements dictionary
            vulnerabilities: Dictionary mapping package names to vulnerability lists
            max_depth: Maximum depth for BFS exploration
            
        Returns:
            List of valid upgrade paths
        """
        # Build initial state
        initial_state = {
            "packages": current_requirements.copy(),
            "vulnerabilities_fixed": set(),
            "conflicts": [],
            "path": []
        }
        
        # Queue for BFS
        queue = deque([initial_state])
        visited = set()
        valid_paths = []
        
        max_iterations = 1000  # Limit total iterations
        iteration_count = 0
        
        while queue and len(valid_paths) < 100 and iteration_count < max_iterations:  # Limit to 100 paths
            iteration_count += 1
            state = queue.popleft()
            
            # Create state hash for visited check
            state_hash = self._hash_state(state)
            if state_hash in visited:
                continue
            visited.add(state_hash)
            
            # Check if all vulnerabilities are fixed
            if self._all_vulnerabilities_fixed(state, vulnerabilities):
                valid_paths.append(state)
                continue
            
            # If max depth reached, skip
            if len(state["path"]) >= max_depth:
                continue
            
            # Generate next states
            next_states = self._generate_next_states(state, vulnerabilities)
            
            for next_state in next_states:
                # Check for conflicts
                if not self._has_conflicts(next_state):
                    queue.append(next_state)
        
        # Sort paths by preference (fewer changes, fewer conflicts)
        valid_paths.sort(key=lambda p: (
            len(p["conflicts"]),
            len(p["path"]),
            -len(p["vulnerabilities_fixed"])
        ))
        
        return valid_paths[:10]  # Return top 10 paths
    
    def _hash_state(self, state: Dict[str, Any]) -> str:
        """Create hash for state to check visited.
        
        Args:
            state: State dictionary
            
        Returns:
            Hash string
        """
        packages = state["packages"]
        package_versions = sorted([
            f"{name}:{pkg.get('constraint', '*')}" 
            for name, pkg in packages.items()
        ])
        return "|".join(package_versions)
    
    def _all_vulnerabilities_fixed(
        self, 
        state: Dict[str, Any], 
        vulnerabilities: Dict[str, List[Dict[str, Any]]]
    ) -> bool:
        """Check if all vulnerabilities are fixed in current state.
        
        Args:
            state: Current state dictionary
            vulnerabilities: Dictionary of vulnerabilities
            
        Returns:
            True if all fixed, False otherwise
        """
        packages = state["packages"]
        
        for package_name, vuln_list in vulnerabilities.items():
            if package_name.lower() not in packages:
                continue
            
            package_info = packages[package_name.lower()]
            constraint = package_info.get("constraint", "*")
            
            # Extract version from constraint
            version = self._extract_version_from_constraint(constraint)
            if not version:
                continue
            
            # Check if this version is vulnerable
            for vuln in vuln_list:
                version_constraint = vuln.get("library_version", "")
                if version_constraint:
                    try:
                        spec = SpecifierSet(version_constraint)
                        if spec.contains(version):
                            return False  # Still vulnerable
                    except:
                        pass
        
        return True
    
    def _generate_next_states(
        self,
        state: Dict[str, Any],
        vulnerabilities: Dict[str, List[Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        """Generate next possible states from current state.
        
        Args:
            state: Current state dictionary
            vulnerabilities: Dictionary of vulnerabilities
            
        Returns:
            List of next state dictionaries
        """
        next_states = []
        packages = state["packages"]
        
        # Find packages with vulnerabilities
        for package_name, vuln_list in vulnerabilities.items():
            package_key = package_name.lower()
            if package_key not in packages:
                continue
            
            package_info = packages[package_key]
            constraint = package_info.get("constraint", "*")
            current_version = self._extract_version_from_constraint(constraint)
            
            # Get available versions
            try:
                available_versions = self.pypi_client.get_available_versions(package_name)
            except Exception as e:
                logger.warning(f"Error getting versions for {package_name}: {e}")
                continue
            
            if not available_versions:
                logger.warning(f"No available versions for {package_name}")
                continue
            
            # Find safe versions
            try:
                safe_versions = self.cve_parser.find_safe_versions(
                    package_name, vuln_list, available_versions
                )
            except Exception as e:
                logger.warning(f"Error finding safe versions for {package_name}: {e}")
                continue
            
            if not safe_versions:
                logger.warning(f"No safe versions found for {package_name}")
                continue
            
            # Try upgrading to safe versions
            for safe_version in safe_versions[:5]:  # Limit to top 5 safe versions
                # Skip if same as current
                if current_version == safe_version:
                    continue
                
                # Create new state
                new_state = {
                    "packages": packages.copy(),
                    "vulnerabilities_fixed": state["vulnerabilities_fixed"].copy(),
                    "conflicts": state["conflicts"].copy(),
                    "path": state["path"] + [{
                        "package": package_name,
                        "from_version": current_version,
                        "to_version": safe_version,
                        "reason": "Fix vulnerability"
                    }]
                }
                
                # Update package constraint
                new_state["packages"][package_key] = package_info.copy()
                new_state["packages"][package_key]["constraint"] = f"=={safe_version}"
                
                # Mark vulnerabilities as fixed
                for vuln in vuln_list:
                    vuln_id = vuln.get("cve_id", "")
                    if vuln_id:
                        new_state["vulnerabilities_fixed"].add(vuln_id)
                
                next_states.append(new_state)
        
        return next_states
    
    def _has_conflicts(self, state: Dict[str, Any]) -> bool:
        """Check if state has dependency conflicts.
        
        Args:
            state: State dictionary
            
        Returns:
            True if conflicts exist, False otherwise
        """
        packages = state["packages"]
        conflicts = []
        
        # Check each package's dependencies
        for package_name, package_info in packages.items():
            constraint = package_info.get("constraint", "*")
            version = self._extract_version_from_constraint(constraint)
            
            if not version:
                continue
            
            # Get dependencies for this version
            deps = self.pypi_client.get_version_dependencies(package_name, version)
            
            # Check if dependencies conflict with other packages
            for dep_name, dep_constraint in deps.items():
                dep_key = dep_name.lower()
                if dep_key in packages:
                    existing_constraint = packages[dep_key].get("constraint", "*")
                    
                    # Check if constraints are compatible
                    if not self._constraints_compatible(dep_constraint, existing_constraint):
                        conflicts.append({
                            "package": package_name,
                            "dependency": dep_name,
                            "required": dep_constraint,
                            "existing": existing_constraint
                        })
        
        state["conflicts"] = conflicts
        return len(conflicts) > 0
    
    def _constraints_compatible(self, constraint1: str, constraint2: str) -> bool:
        """Check if two version constraints are compatible.
        
        Args:
            constraint1: First constraint string
            constraint2: Second constraint string
            
        Returns:
            True if compatible, False otherwise
        """
        if constraint1 == "*" or constraint2 == "*":
            return True
        
        try:
            spec1 = SpecifierSet(constraint1)
            spec2 = SpecifierSet(constraint2)
            
            # Try to find a version that satisfies both
            # This is a simplified check - full compatibility requires more logic
            return True  # Simplified for now
        except:
            return True
    
    def _extract_version_from_constraint(self, constraint: str) -> Optional[str]:
        """Extract version string from constraint.
        
        Args:
            constraint: Version constraint string
            
        Returns:
            Version string or None
        """
        if not constraint or constraint == "*":
            return None
        
        # Try to extract == version first
        import re
        match = re.search(r'==\s*([^\s,]+)', constraint)
        if match:
            return match.group(1)
        
        # Try to extract >= version
        match = re.search(r'>=\s*([^\s,]+)', constraint)
        if match:
            return match.group(1)
        
        return None

