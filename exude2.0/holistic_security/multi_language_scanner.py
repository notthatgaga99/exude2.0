"""Multi-language dependency scanner."""

import json
import re
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
import xml.etree.ElementTree as ET
import toml

from production_cve_client import ProductionCVEClient

logger = logging.getLogger(__name__)


class MultiLanguageDependencyScanner:
    """Scan dependencies across all languages."""
    
    def __init__(self):
        self.cve_client = ProductionCVEClient()
        self.scanners = {
            "python": PythonPackageScanner(),
            "javascript": JavaScriptPackageScanner(),
            "java": JavaPackageScanner(),
            "dotnet": DotNetPackageScanner(),
            "go": GoPackageScanner(),
            "rust": RustPackageScanner()
        }
    
    def scan_project(self, project_path: str) -> Dict[str, Any]:
        """Scan project for all language dependencies."""
        results = {
            "languages": [],
            "total_dependencies": 0,
            "total_vulnerable": 0,
            "vulnerabilities": []
        }
        
        # Detect languages
        detected_languages = self._detect_languages(project_path)
        
        # Scan each language
        for language in detected_languages:
            if language in self.scanners:
                scanner = self.scanners[language]
                scan_result = scanner.scan(project_path)
                
                # Query vulnerabilities
                vulnerabilities = []
                for dep in scan_result["dependencies"]:
                    vuln_result = self.cve_client.query_vulnerability(
                        dep["name"],
                        dep["version"],
                        dep["ecosystem"]
                    )
                    
                    if vuln_result.get("vulns"):
                        vulnerabilities.append({
                            "package": dep,
                            "vulnerabilities": vuln_result["vulns"]
                        })
                
                results["languages"].append({
                    "language": language,
                    "dependencies": scan_result["dependencies"],
                    "vulnerabilities": vulnerabilities,
                    "total_vulnerable": len(vulnerabilities)
                })
                
                results["total_dependencies"] += len(scan_result["dependencies"])
                results["total_vulnerable"] += len(vulnerabilities)
                results["vulnerabilities"].extend(vulnerabilities)
        
        return results
    
    def _detect_languages(self, project_path: str) -> List[str]:
        """Detect languages in project."""
        languages = []
        path = Path(project_path)
        
        # Python
        if (path / "requirements.txt").exists() or (path / "setup.py").exists() or (path / "pyproject.toml").exists():
            languages.append("python")
        
        # JavaScript
        if (path / "package.json").exists():
            languages.append("javascript")
        
        # Java
        if (path / "pom.xml").exists() or (path / "build.gradle").exists():
            languages.append("java")
        
        # .NET
        if list(path.rglob("*.csproj")) or (path / "packages.config").exists():
            languages.append("dotnet")
        
        # Go
        if (path / "go.mod").exists():
            languages.append("go")
        
        # Rust
        if (path / "Cargo.toml").exists():
            languages.append("rust")
        
        return languages


class PythonPackageScanner:
    """Scan Python dependencies."""
    
    def scan(self, project_path: str) -> Dict[str, Any]:
        """Scan Python dependencies."""
        dependencies = []
        path = Path(project_path)
        
        # requirements.txt
        req_file = path / "requirements.txt"
        if req_file.exists():
            dependencies.extend(self._parse_requirements(req_file))
        
        # setup.py (basic parsing)
        setup_file = path / "setup.py"
        if setup_file.exists():
            dependencies.extend(self._parse_setup_py(setup_file))
        
        # pyproject.toml
        pyproject_file = path / "pyproject.toml"
        if pyproject_file.exists():
            dependencies.extend(self._parse_pyproject(pyproject_file))
        
        return {
            "language": "python",
            "ecosystem": "PyPI",
            "dependencies": dependencies
        }
    
    def _parse_requirements(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse requirements.txt."""
        dependencies = []
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        # Parse package==version
                        if '==' in line:
                            name, version = line.split('==', 1)
                            dependencies.append({
                                "name": name.strip(),
                                "version": version.strip(),
                                "ecosystem": "PyPI",
                                "source": "requirements.txt"
                            })
        except Exception as e:
            logger.error(f"Error parsing requirements.txt: {e}")
        
        return dependencies
    
    def _parse_setup_py(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse setup.py (basic)."""
        dependencies = []
        # Basic parsing - can be enhanced
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                # Look for install_requires
                matches = re.findall(r'install_requires\s*=\s*\[(.*?)\]', content, re.DOTALL)
                for match in matches:
                    # Parse package strings
                    packages = re.findall(r'["\']([^"\']+)["\']', match)
                    for pkg in packages:
                        if '==' in pkg:
                            name, version = pkg.split('==', 1)
                            dependencies.append({
                                "name": name.strip(),
                                "version": version.strip(),
                                "ecosystem": "PyPI",
                                "source": "setup.py"
                            })
        except Exception as e:
            logger.error(f"Error parsing setup.py: {e}")
        
        return dependencies
    
    def _parse_pyproject(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse pyproject.toml."""
        dependencies = []
        try:
            data = toml.load(file_path)
            project = data.get("project", {})
            deps = project.get("dependencies", [])
            
            for dep in deps:
                if '==' in dep:
                    name, version = dep.split('==', 1)
                    dependencies.append({
                        "name": name.strip(),
                        "version": version.strip(),
                        "ecosystem": "PyPI",
                        "source": "pyproject.toml"
                    })
        except Exception as e:
            logger.error(f"Error parsing pyproject.toml: {e}")
        
        return dependencies


class JavaScriptPackageScanner:
    """Scan JavaScript/Node.js dependencies."""
    
    def scan(self, project_path: str) -> Dict[str, Any]:
        """Scan JavaScript dependencies."""
        dependencies = []
        path = Path(project_path)
        
        package_file = path / "package.json"
        if package_file.exists():
            dependencies.extend(self._parse_package_json(package_file))
        
        return {
            "language": "javascript",
            "ecosystem": "npm",
            "dependencies": dependencies
        }
    
    def _parse_package_json(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse package.json."""
        dependencies = []
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                package_data = json.load(f)
                
                # Dependencies
                deps = package_data.get("dependencies", {})
                for name, version in deps.items():
                    dependencies.append({
                        "name": name,
                        "version": self._normalize_version(version),
                        "ecosystem": "npm",
                        "source": "package.json"
                    })
                
                # DevDependencies
                dev_deps = package_data.get("devDependencies", {})
                for name, version in dev_deps.items():
                    dependencies.append({
                        "name": name,
                        "version": self._normalize_version(version),
                        "ecosystem": "npm",
                        "source": "package.json (dev)"
                    })
        except Exception as e:
            logger.error(f"Error parsing package.json: {e}")
        
        return dependencies
    
    def _normalize_version(self, version: str) -> str:
        """Normalize version string."""
        # Remove ^, ~, etc.
        version = version.lstrip('^~>=<')
        return version


class JavaPackageScanner:
    """Scan Java/Maven dependencies."""
    
    def scan(self, project_path: str) -> Dict[str, Any]:
        """Scan Java dependencies."""
        dependencies = []
        path = Path(project_path)
        
        # pom.xml
        pom_file = path / "pom.xml"
        if pom_file.exists():
            dependencies.extend(self._parse_pom_xml(pom_file))
        
        return {
            "language": "java",
            "ecosystem": "Maven",
            "dependencies": dependencies
        }
    
    def _parse_pom_xml(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse pom.xml."""
        dependencies = []
        try:
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            # Handle namespaces
            ns = {'maven': 'http://maven.apache.org/POM/4.0.0'}
            
            for dep in root.findall('.//maven:dependency', ns):
                group_id = dep.find('maven:groupId', ns)
                artifact_id = dep.find('maven:artifactId', ns)
                version = dep.find('maven:version', ns)
                
                if group_id is not None and artifact_id is not None and version is not None:
                    # Maven format: groupId:artifactId
                    name = f"{group_id.text}:{artifact_id.text}"
                    dependencies.append({
                        "name": name,
                        "version": version.text,
                        "ecosystem": "Maven",
                        "source": "pom.xml"
                    })
        except Exception as e:
            logger.error(f"Error parsing pom.xml: {e}")
        
        return dependencies


class DotNetPackageScanner:
    """Scan .NET/NuGet dependencies."""
    
    def scan(self, project_path: str) -> Dict[str, Any]:
        """Scan .NET dependencies."""
        dependencies = []
        path = Path(project_path)
        
        # .csproj files
        for csproj_file in path.rglob("*.csproj"):
            dependencies.extend(self._parse_csproj(csproj_file))
        
        return {
            "language": "dotnet",
            "ecosystem": "NuGet",
            "dependencies": dependencies
        }
    
    def _parse_csproj(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse .csproj file."""
        dependencies = []
        try:
            tree = ET.parse(file_path)
            root = tree.getroot()
            
            # Find PackageReference elements
            for pkg_ref in root.findall('.//PackageReference'):
                name = pkg_ref.get('Include')
                version = pkg_ref.get('Version')
                
                if name and version:
                    dependencies.append({
                        "name": name,
                        "version": version,
                        "ecosystem": "NuGet",
                        "source": str(file_path)
                    })
        except Exception as e:
            logger.error(f"Error parsing .csproj: {e}")
        
        return dependencies


class GoPackageScanner:
    """Scan Go dependencies."""
    
    def scan(self, project_path: str) -> Dict[str, Any]:
        """Scan Go dependencies."""
        dependencies = []
        path = Path(project_path)
        
        go_mod_file = path / "go.mod"
        if go_mod_file.exists():
            dependencies.extend(self._parse_go_mod(go_mod_file))
        
        return {
            "language": "go",
            "ecosystem": "Go",
            "dependencies": dependencies
        }
    
    def _parse_go_mod(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse go.mod."""
        dependencies = []
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line.startswith('require '):
                        # Parse: require module/path v1.2.3
                        parts = line.split()
                        if len(parts) >= 3:
                            name = parts[1]
                            version = parts[2]
                            dependencies.append({
                                "name": name,
                                "version": version,
                                "ecosystem": "Go",
                                "source": "go.mod"
                            })
        except Exception as e:
            logger.error(f"Error parsing go.mod: {e}")
        
        return dependencies


class RustPackageScanner:
    """Scan Rust/Cargo dependencies."""
    
    def scan(self, project_path: str) -> Dict[str, Any]:
        """Scan Rust dependencies."""
        dependencies = []
        path = Path(project_path)
        
        cargo_file = path / "Cargo.toml"
        if cargo_file.exists():
            dependencies.extend(self._parse_cargo_toml(cargo_file))
        
        return {
            "language": "rust",
            "ecosystem": "crates.io",
            "dependencies": dependencies
        }
    
    def _parse_cargo_toml(self, file_path: Path) -> List[Dict[str, str]]:
        """Parse Cargo.toml."""
        dependencies = []
        try:
            data = toml.load(file_path)
            deps = data.get("dependencies", {})
            
            for name, version_spec in deps.items():
                if isinstance(version_spec, str):
                    # Version string
                    version = version_spec.lstrip('^~>=<')
                    dependencies.append({
                        "name": name,
                        "version": version,
                        "ecosystem": "crates.io",
                        "source": "Cargo.toml"
                    })
                elif isinstance(version_spec, dict) and "version" in version_spec:
                    # Version in dict
                    version = version_spec["version"].lstrip('^~>=<')
                    dependencies.append({
                        "name": name,
                        "version": version,
                        "ecosystem": "crates.io",
                        "source": "Cargo.toml"
                    })
        except Exception as e:
            logger.error(f"Error parsing Cargo.toml: {e}")
        
        return dependencies



