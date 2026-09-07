"""CVE parser to extract version ranges and vulnerability information."""

import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional
from packaging.specifiers import SpecifierSet
import re

logger = logging.getLogger(__name__)


class CVEParser:
    """Parser for CVE database to extract version ranges and vulnerability info."""
    
    def __init__(self, cve_db_path: str = None):
        """Initialize CVE parser.
        
        Args:
            cve_db_path: Path to CVE database JSON file
        """
        self.cve_db_path = cve_db_path
        self.cve_data = None
        if cve_db_path:
            self.load_cve_database(cve_db_path)
    
    def load_cve_database(self, cve_db_path: str):
        """Load CVE database from JSON file.
        
        Args:
            cve_db_path: Path to CVE database JSON file
        """
        path = Path(cve_db_path)
        if not path.exists():
            logger.warning(f"CVE database not found: {cve_db_path}")
            return
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.cve_data = data
                logger.info(f"Loaded CVE database with {len(data.get('cve_information', []))} entries")
        except Exception as e:
            logger.error(f"Error loading CVE database: {e}")
            self.cve_data = None
    
    def parse_version_constraint(self, version_string: str) -> Dict[str, Any]:
        """Parse version constraint string into structured format.
        
        Args:
            version_string: Version constraint string (e.g., "<2.31.0", ">=2.0.0,<3.0.0")
            
        Returns:
            Dictionary with parsed constraint information
        """
        if not version_string:
            return {"constraint": "*", "vulnerable": True, "fixed_in": []}
        
        # Extract version ranges
        vulnerable_versions = []
        fixed_versions = []
        
        # Patterns for version constraints
        patterns = [
            (r'<([\d.]+)', 'less_than'),
            (r'<=([\d.]+)', 'less_equal'),
            (r'>([\d.]+)', 'greater_than'),
            (r'>=([\d.]+)', 'greater_equal'),
            (r'==([\d.]+)', 'equal'),
        ]
        
        # Split by comma for multiple constraints
        parts = [p.strip() for p in version_string.split(',')]
        
        constraints = []
        for part in parts:
            for pattern, constraint_type in patterns:
                match = re.search(pattern, part)
                if match:
                    version = match.group(1)
                    constraints.append({
                        "type": constraint_type,
                        "version": version,
                        "original": part
                    })
                    break
        
        return {
            "constraint": version_string,
            "vulnerable": True,
            "constraints": constraints,
            "fixed_in": fixed_versions
        }
    
    def get_vulnerabilities_for_package(
        self, 
        package_name: str, 
        package_version: str = None
    ) -> List[Dict[str, Any]]:
        """Get vulnerabilities for a specific package.
        
        Args:
            package_name: Name of the package
            package_version: Optional version to check
            
        Returns:
            List of vulnerability dictionaries
        """
        if not self.cve_data:
            return []
        
        vulnerabilities = []
        cve_info = self.cve_data.get("cve_information", [])
        
        for cve_entry in cve_info:
            lib_name = cve_entry.get("library_name", "").lower()
            if lib_name == package_name.lower():
                # Parse version constraint
                version_constraint = cve_entry.get("library_version", "")
                parsed_constraint = self.parse_version_constraint(version_constraint)
                
                # Check if package version is vulnerable
                is_vulnerable = True
                if package_version and version_constraint:
                    try:
                        spec = SpecifierSet(version_constraint)
                        is_vulnerable = spec.contains(package_version)
                    except:
                        pass
                
                vulnerability = {
                    "cve_id": cve_entry.get("cve_id"),
                    "library_name": cve_entry.get("library_name"),
                    "library_version": version_constraint,
                    "description": cve_entry.get("description"),
                    "severity": cve_entry.get("severity"),
                    "cwe": cve_entry.get("cwe"),
                    "cvss_score": cve_entry.get("cvss_score"),
                    "remediation": cve_entry.get("possible_remediation"),
                    "parsed_constraint": parsed_constraint,
                    "is_vulnerable": is_vulnerable if package_version else None
                }
                
                vulnerabilities.append(vulnerability)
        
        return vulnerabilities
    
    def get_fixed_version(self, vulnerability: Dict[str, Any]) -> Optional[str]:
        """Extract fixed version from vulnerability remediation.
        
        Args:
            vulnerability: Vulnerability dictionary
            
        Returns:
            Fixed version string or None
        """
        remediation = vulnerability.get("remediation", "")
        
        # Try to extract version from remediation text
        patterns = [
            r'version\s+([\d.]+)',
            r'([\d.]+)\s+or\s+later',
            r'update.*?to\s+([\d.]+)',
            r'>=([\d.]+)',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, remediation, re.IGNORECASE)
            if match:
                return match.group(1)
        
        # Try to extract from library_version constraint
        version_constraint = vulnerability.get("library_version", "")
        if version_constraint.startswith("<"):
            # Extract version after <
            match = re.search(r'<([\d.]+)', version_constraint)
            if match:
                return match.group(1)
        
        return None
    
    def find_safe_versions(
        self, 
        package_name: str, 
        vulnerabilities: List[Dict[str, Any]],
        available_versions: List[str]
    ) -> List[str]:
        """Find safe versions that are not vulnerable.
        
        Args:
            package_name: Name of the package
            vulnerabilities: List of vulnerability dictionaries
            available_versions: List of available versions
            
        Returns:
            List of safe version strings
        """
        if not vulnerabilities or not available_versions:
            return available_versions
        
        safe_versions = []
        
        for version in available_versions:
            is_safe = True
            
            for vuln in vulnerabilities:
                version_constraint = vuln.get("library_version", "")
                if version_constraint:
                    try:
                        spec = SpecifierSet(version_constraint)
                        if spec.contains(version):
                            is_safe = False
                            break
                    except:
                        pass
            
            if is_safe:
                safe_versions.append(version)
        
        return safe_versions
    
    def get_all_vulnerable_packages(self) -> Dict[str, List[Dict[str, Any]]]:
        """Get all vulnerable packages from CVE database.
        
        Returns:
            Dictionary mapping package names to vulnerability lists
        """
        if not self.cve_data:
            return {}
        
        vulnerable_packages = {}
        cve_info = self.cve_data.get("cve_information", [])
        
        for cve_entry in cve_info:
            lib_name = cve_entry.get("library_name", "").lower()
            if lib_name not in vulnerable_packages:
                vulnerable_packages[lib_name] = []
            
            vulnerability = {
                "cve_id": cve_entry.get("cve_id"),
                "library_name": cve_entry.get("library_name"),
                "library_version": cve_entry.get("library_version"),
                "description": cve_entry.get("description"),
                "severity": cve_entry.get("severity"),
                "cwe": cve_entry.get("cwe"),
                "cvss_score": cve_entry.get("cvss_score"),
                "remediation": cve_entry.get("possible_remediation")
            }
            
            vulnerable_packages[lib_name].append(vulnerability)
        
        return vulnerable_packages








