"""PyPI API client for fetching package dependency information dynamically."""

import requests
import logging
from typing import Dict, List, Any, Optional
from packaging import version as pkg_version
from packaging.specifiers import SpecifierSet

logger = logging.getLogger(__name__)


class PyPIClient:
    """Client for interacting with PyPI API to fetch package dependencies."""
    
    BASE_URL = "https://pypi.org/pypi"
    
    def __init__(self):
        """Initialize PyPI client."""
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Exude-Dependency-Resolver/1.0"
        })
        self._cache = {}  # Cache for package metadata
    
    def get_package_info(self, package_name: str) -> Optional[Dict[str, Any]]:
        """Get package information from PyPI.
        
        Args:
            package_name: Name of the package
            
        Returns:
            Package metadata dictionary or None if not found
        """
        if package_name in self._cache:
            return self._cache[package_name]
        
        try:
            url = f"{self.BASE_URL}/{package_name}/json"
            response = self.session.get(url, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            self._cache[package_name] = data
            return data
        except requests.exceptions.RequestException as e:
            logger.error(f"Error fetching package info for {package_name}: {e}")
            return None
    
    def get_available_versions(self, package_name: str) -> List[str]:
        """Get all available versions of a package.
        
        Args:
            package_name: Name of the package
            
        Returns:
            List of version strings, sorted
        """
        package_info = self.get_package_info(package_name)
        if not package_info:
            return []
        
        versions = list(package_info.get("releases", {}).keys())
        try:
            versions.sort(key=lambda v: pkg_version.parse(v))
        except Exception as e:
            logger.warning(f"Error sorting versions for {package_name}: {e}")
        
        return versions
    
    def get_version_dependencies(self, package_name: str, version: str) -> Dict[str, str]:
        """Get dependencies for a specific package version.
        
        Args:
            package_name: Name of the package
            version: Version string
            
        Returns:
            Dictionary mapping dependency names to version specifiers
        """
        package_info = self.get_package_info(package_name)
        if not package_info:
            return {}
        
        releases = package_info.get("releases", {})
        if version not in releases:
            logger.warning(f"Version {version} not found for {package_name}")
            return {}
        
        release_files = releases[version]
        if not release_files:
            return {}
        
        # Try to get dependencies from the first release file
        for file_info in release_files:
            if file_info.get("packagetype") == "sdist":
                # For source distributions, we need to parse setup.py or pyproject.toml
                # For now, try to get from info
                pass
        
        # Try to get from info section
        info = package_info.get("info", {})
        if version == info.get("version"):
            requires_dist = info.get("requires_dist", [])
            dependencies = {}
            
            for req in requires_dist:
                # Parse requirement string like "requests>=2.25.0"
                parts = req.split(";")
                req_part = parts[0].strip()
                
                # Extract package name and version specifier
                if ">=" in req_part:
                    dep_name, dep_version = req_part.split(">=", 1)
                    dependencies[dep_name.strip()] = f">={dep_version.strip()}"
                elif "==" in req_part:
                    dep_name, dep_version = req_part.split("==", 1)
                    dependencies[dep_name.strip()] = f"=={dep_version.strip()}"
                elif ">" in req_part:
                    dep_name, dep_version = req_part.split(">", 1)
                    dependencies[dep_name.strip()] = f">{dep_version.strip()}"
                elif "<=" in req_part:
                    dep_name, dep_version = req_part.split("<=", 1)
                    dependencies[dep_name.strip()] = f"<={dep_version.strip()}"
                elif "<" in req_part:
                    dep_name, dep_version = req_part.split("<", 1)
                    dependencies[dep_name.strip()] = f"<{dep_version.strip()}"
                else:
                    dependencies[req_part] = "*"
            
            return dependencies
        
        return {}
    
    def get_latest_version(self, package_name: str) -> Optional[str]:
        """Get the latest version of a package.
        
        Args:
            package_name: Name of the package
            
        Returns:
            Latest version string or None
        """
        package_info = self.get_package_info(package_name)
        if not package_info:
            return None
        
        info = package_info.get("info", {})
        return info.get("version")
    
    def find_compatible_versions(
        self, 
        package_name: str, 
        constraint: str,
        target_dependencies: Dict[str, str] = None
    ) -> List[str]:
        """Find versions of a package that satisfy a constraint.
        
        Args:
            package_name: Name of the package
            constraint: Version constraint (e.g., ">=2.0.0,<3.0.0")
            target_dependencies: Dependencies that must be satisfied
            
        Returns:
            List of compatible version strings
        """
        available_versions = self.get_available_versions(package_name)
        if not available_versions:
            return []
        
        try:
            specifier = SpecifierSet(constraint)
            compatible = [v for v in available_versions if specifier.contains(v)]
        except Exception as e:
            logger.warning(f"Error parsing constraint {constraint}: {e}")
            compatible = available_versions
        
        # Filter by target dependencies if provided
        if target_dependencies:
            filtered = []
            for version in compatible:
                deps = self.get_version_dependencies(package_name, version)
                # Check if this version's dependencies are compatible
                compatible_deps = True
                for dep_name, dep_constraint in target_dependencies.items():
                    if dep_name in deps:
                        # Check if dependency constraint is satisfied
                        try:
                            dep_spec = SpecifierSet(deps[dep_name])
                            if not dep_spec.contains(dep_constraint):
                                compatible_deps = False
                                break
                        except:
                            pass
                
                if compatible_deps:
                    filtered.append(version)
            
            return filtered
        
        return compatible
    
    def check_version_compatibility(
        self, 
        package_name: str, 
        version: str, 
        required_deps: Dict[str, str]
    ) -> bool:
        """Check if a package version is compatible with required dependencies.
        
        Args:
            package_name: Name of the package
            version: Version to check
            required_deps: Dictionary of required dependencies and their versions
            
        Returns:
            True if compatible, False otherwise
        """
        deps = self.get_version_dependencies(package_name, version)
        
        for dep_name, dep_version in required_deps.items():
            if dep_name in deps:
                dep_constraint = deps[dep_name]
                try:
                    spec = SpecifierSet(dep_constraint)
                    if not spec.contains(dep_version):
                        return False
                except:
                    pass
        
        return True








