"""Main dependency resolver that orchestrates the resolution process."""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path

from .pypi_client import PyPIClient
from .requirements_parser import RequirementsParser
from .cve_parser import CVEParser
from .path_explorer import PathExplorer
from .dependency_graph import DependencyGraphBuilder
from .solution_generator import SolutionGenerator
from exude.rag.conversational_prompts import ConversationalPrompts

logger = logging.getLogger(__name__)


class DependencyResolver:
    """Main dependency resolver for Exude."""
    
    def __init__(self, cve_db_path: str = None):
        """Initialize dependency resolver.
        
        Args:
            cve_db_path: Path to CVE database JSON file
        """
        self.pypi_client = PyPIClient()
        self.requirements_parser = RequirementsParser()
        self.cve_parser = CVEParser(cve_db_path)
        self.path_explorer = PathExplorer(self.pypi_client, self.cve_parser)
        self.graph_builder = DependencyGraphBuilder()
        self.solution_generator = SolutionGenerator()
        self.rag_system = None  # Will be initialized when needed
    
    def resolve_dependencies(
        self,
        requirements_path: str,
        codebase_path: str = None,
        use_rag: bool = True
    ) -> Dict[str, Any]:
        """Resolve dependencies and find upgrade paths.
        
        Args:
            requirements_path: Path to requirements.txt file
            codebase_path: Optional path to codebase for AST analysis
            use_rag: Whether to use RAG for context-aware resolution
            
        Returns:
            Resolution result dictionary
        """
        try:
            # Step 1: Parse requirements.txt
            logger.info(f"Parsing requirements from: {requirements_path}")
            requirements = self.requirements_parser.parse_requirements_file(requirements_path)
            
            if requirements.get("errors"):
                logger.warning(f"Errors parsing requirements: {requirements['errors']}")
            
            packages = requirements.get("packages", {})
            logger.info(f"Found {len(packages)} packages in requirements.txt")
            
            # Step 2: Find vulnerabilities for each package
            logger.info("Scanning for vulnerabilities...")
            vulnerabilities = {}
            vulnerable_packages = {}
            
            for package_name, package_info in packages.items():
                constraint = package_info.get("constraint", "*")
                version = self.requirements_parser.extract_version_from_constraint(constraint)
                
                # Get vulnerabilities for this package
                vuln_list = self.cve_parser.get_vulnerabilities_for_package(
                    package_info.get("original_name", package_name),
                    version
                )
                
                if vuln_list:
                    vulnerabilities[package_name] = vuln_list
                    vulnerable_packages[package_name] = package_info
                    logger.info(f"Found {len(vuln_list)} vulnerabilities in {package_name}")
            
            if not vulnerabilities:
                return {
                    "status": "success",
                    "message": "No vulnerabilities found in dependencies",
                    "packages": packages,
                    "vulnerabilities": {}
                }
            
            # Step 3: Fetch dependency information from PyPI
            logger.info("Fetching dependency information from PyPI...")
            package_dependencies = {}
            
            for package_name, package_info in packages.items():
                original_name = package_info.get("original_name", package_name)
                constraint = package_info.get("constraint", "*")
                version = self.requirements_parser.extract_version_from_constraint(constraint)
                
                if version:
                    deps = self.pypi_client.get_version_dependencies(original_name, version)
                    if deps:
                        package_dependencies[package_name] = deps
                        logger.debug(f"Found {len(deps)} dependencies for {package_name}")
            
            # Step 4: Build dependency graph in Neo4j
            logger.info("Building dependency graph...")
            try:
                self.graph_builder.build_dependency_graph(packages, package_dependencies)
            except Exception as e:
                logger.warning(f"Error building dependency graph: {e}")
            
            # Step 5: Explore upgrade paths
            logger.info("Exploring upgrade paths...")
            upgrade_paths = self.path_explorer.explore_upgrade_paths(
                packages,
                vulnerabilities
            )
            
            if not upgrade_paths:
                # No solution found - suggest wrappers
                logger.warning("No upgrade paths found. Suggesting wrappers...")
                wrapper_suggestions = []
                
                for package_name, vuln_list in vulnerabilities.items():
                    for vuln in vuln_list:
                        wrapper = self.solution_generator.generate_wrapper_suggestion(
                            package_name,
                            vuln,
                            "No compatible upgrade path found"
                        )
                        wrapper_suggestions.append(wrapper)
                
                return {
                    "status": "no_solution",
                    "message": "No upgrade paths found. Wrapper suggestions provided.",
                    "packages": packages,
                    "vulnerabilities": vulnerabilities,
                    "wrapper_suggestions": wrapper_suggestions
                }
            
            # Step 6: Use RAG for context-aware validation (if enabled)
            best_path = upgrade_paths[0]  # Best path is first after sorting
            
            if use_rag:
                logger.info("Using RAG for context-aware validation...")
                try:
                    # Lazy import RAG system
                    from exude.rag.rag_system import RAGSystem
                    
                    if not self.rag_system:
                        self.rag_system = RAGSystem()
                    
                    # Validate solution with RAG
                    validated_path = self._validate_with_rag(
                        best_path,
                        packages,
                        vulnerabilities,
                        codebase_path
                    )
                    
                    if validated_path:
                        best_path = validated_path
                except ImportError as e:
                    logger.warning(f"RAG system not available: {e}. Continuing without RAG validation.")
                except Exception as e:
                    logger.warning(f"Error in RAG validation: {e}")
            
            # Step 7: Generate solution
            logger.info("Generating solution...")
            solution = self.solution_generator.generate_solution(
                best_path,
                packages,
                vulnerabilities
            )
            
            return {
                "status": "success",
                "message": "Dependency resolution completed",
                "solution": solution,
                "alternative_paths": upgrade_paths[1:5],  # Top 5 alternative paths
                "packages": packages,
                "vulnerabilities": vulnerabilities
            }
            
        except Exception as e:
            logger.error(f"Error resolving dependencies: {e}")
            return {
                "status": "error",
                "message": f"Error resolving dependencies: {str(e)}",
                "error": str(e)
            }
    
    def _validate_with_rag(
        self,
        path: Dict[str, Any],
        packages: Dict[str, Dict[str, Any]],
        vulnerabilities: Dict[str, List[Dict[str, Any]]],
        codebase_path: str = None
    ) -> Optional[Dict[str, Any]]:
        """Validate upgrade path using RAG.
        
        Args:
            path: Upgrade path dictionary
            packages: Packages dictionary
            vulnerabilities: Vulnerabilities dictionary
            codebase_path: Optional codebase path for AST context
            
        Returns:
            Validated path or None
        """
        try:
            # Build context for RAG query
            context = {
                "upgrade_path": path,
                "packages": packages,
                "vulnerabilities": vulnerabilities
            }
            
            # Query RAG system for validation with verbose prompt
            import json
            query = f"""I need you to validate and analyze this dependency upgrade path in detail:

Upgrade Path:
{json.dumps(path.get('path', []), indent=2)}

Current Packages:
{json.dumps(packages, indent=2)}

Vulnerabilities to Fix:
{json.dumps(vulnerabilities, indent=2)}

Please provide a VERBOSE and DETAILED analysis that:
1. DIRECTLY answers: Is this upgrade path valid and safe?
2. EXPLAIN in detail: Compatibility with codebase (if AST available)
3. ANALYZE: Dependency constraints from Python ecosystem
4. EVALUATE: Whether all vulnerabilities are properly fixed
5. RECOMMEND: Specific improvements or confirm if this is the best path
6. PROVIDE: Detailed reasoning for each recommendation

Be comprehensive and thorough in your analysis. Cite specific versions, CVEs, and dependencies."""
            
            # Use RAG to get validation
            try:
                response = self.rag_system.query(query, context=[json.dumps(context)])
                if response and response.get("response"):
                    logger.info(f"RAG validation response: {response['response'][:200]}...")
                    # The response contains detailed validation
            except Exception as e:
                logger.warning(f"RAG query failed: {e}")
                response = None
            
            # Parse response and update path if needed
            # For now, return original path
            return path
            
        except Exception as e:
            logger.warning(f"Error in RAG validation: {e}")
            return path

