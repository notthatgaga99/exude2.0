"""Dependency graph builder for Neo4j."""

import logging
from typing import Dict, List, Any, Optional
from shared.graph_db import get_neo4j_client

logger = logging.getLogger(__name__)


class DependencyGraphBuilder:
    """Builder for dependency graph in Neo4j."""
    
    def __init__(self):
        """Initialize dependency graph builder."""
        try:
            self.graph_client = get_neo4j_client()
            self.neo4j_available = True
        except Exception as e:
            logger.warning(f"Neo4j not available: {e}. Graph building will be disabled.")
            self.graph_client = None
            self.neo4j_available = False
    
    def build_dependency_graph(
        self,
        requirements: Dict[str, Dict[str, Any]],
        package_dependencies: Dict[str, Dict[str, str]]
    ):
        """Build dependency graph in Neo4j.
        
        Args:
            requirements: Requirements dictionary from parser
            package_dependencies: Dictionary mapping packages to their dependencies
        """
        if not self.neo4j_available:
            logger.warning("Neo4j not available. Skipping graph building.")
            return
        
        try:
            # Clear existing dependency nodes
            self._clear_dependency_graph()
            
            # Create package nodes
            for package_name, package_info in requirements.items():
                self._create_package_node(package_name, package_info)
            
            # Create dependency relationships
            for package_name, deps in package_dependencies.items():
                package_key = package_name.lower()
                if package_key in requirements:
                    for dep_name, dep_constraint in deps.items():
                        self._create_dependency_relationship(
                            package_name, dep_name, dep_constraint
                        )
        except Exception as e:
            logger.warning(f"Error building dependency graph: {e}")
    
    def _create_package_node(self, package_name: str, package_info: Dict[str, Any]):
        """Create a package node in Neo4j.
        
        Args:
            package_name: Name of the package
            package_info: Package information dictionary
        """
        constraint = package_info.get("constraint", "*")
        version = self._extract_version(constraint)
        
        node_id = f"package_{package_name}"
        
        properties = {
            "name": package_name,
            "type": "Package",
            "constraint": constraint,
            "version": version or "unknown",
            "extras": package_info.get("extras", []),
            "marker": package_info.get("marker")
        }
        
        try:
            # Create or update node
            query = """
            MERGE (p:Package {name: $name})
            SET p.constraint = $constraint,
                p.version = $version,
                p.extras = $extras,
                p.marker = $marker
            RETURN p
            """
            
            self.graph_client.execute_query(
                query,
                parameters={
                    "name": package_name,
                    "constraint": constraint,
                    "version": version or "unknown",
                    "extras": package_info.get("extras", []),
                    "marker": package_info.get("marker")
                }
            )
            
            logger.debug(f"Created package node: {package_name}")
        except Exception as e:
            logger.error(f"Error creating package node {package_name}: {e}")
    
    def _create_dependency_relationship(
        self, 
        package_name: str, 
        dep_name: str, 
        dep_constraint: str
    ):
        """Create a dependency relationship in Neo4j.
        
        Args:
            package_name: Name of the parent package
            dep_name: Name of the dependency
            dep_constraint: Version constraint for dependency
        """
        try:
            query = """
            MATCH (p:Package {name: $package_name})
            MERGE (d:Package {name: $dep_name})
            MERGE (p)-[r:DEPENDS_ON {constraint: $constraint}]->(d)
            RETURN r
            """
            
            self.graph_client.execute_query(
                query,
                parameters={
                    "package_name": package_name,
                    "dep_name": dep_name,
                    "constraint": dep_constraint
                }
            )
            
            logger.debug(f"Created dependency: {package_name} -> {dep_name}")
        except Exception as e:
            logger.error(f"Error creating dependency relationship: {e}")
    
    def find_dependency_path(
        self, 
        from_package: str, 
        to_package: str
    ) -> List[List[str]]:
        """Find dependency paths between two packages.
        
        Args:
            from_package: Starting package name
            to_package: Target package name
            
        Returns:
            List of dependency paths
        """
        if not self.neo4j_available:
            return []
        
        try:
            query = """
            MATCH path = (p1:Package {name: $from_package})-[*]->(p2:Package {name: $to_package})
            RETURN path
            LIMIT 10
            """
            
            results = self.graph_client.execute_query(
                query,
                parameters={
                    "from_package": from_package,
                    "to_package": to_package
                }
            )
            
            paths = []
            for result in results:
                path = result.get("path", [])
                if path:
                    path_nodes = [node.get("name") for node in path if "name" in node]
                    paths.append(path_nodes)
            
            return paths
        except Exception as e:
            logger.error(f"Error finding dependency path: {e}")
            return []
    
    def get_package_dependencies(self, package_name: str) -> List[Dict[str, Any]]:
        """Get all dependencies of a package.
        
        Args:
            package_name: Name of the package
            
        Returns:
            List of dependency dictionaries
        """
        if not self.neo4j_available:
            return []
        
        try:
            query = """
            MATCH (p:Package {name: $package_name})-[r:DEPENDS_ON]->(d:Package)
            RETURN d.name as name, r.constraint as constraint
            """
            
            results = self.graph_client.execute_query(
                query,
                parameters={"package_name": package_name}
            )
            
            dependencies = []
            for result in results:
                dependencies.append({
                    "name": result.get("name"),
                    "constraint": result.get("constraint")
                })
            
            return dependencies
        except Exception as e:
            logger.error(f"Error getting package dependencies: {e}")
            return []
    
    def _clear_dependency_graph(self):
        """Clear existing dependency graph nodes."""
        if not self.neo4j_available:
            return
        
        try:
            query = "MATCH (p:Package) DETACH DELETE p"
            self.graph_client.execute_query(query, parameters={})
            logger.info("Cleared dependency graph")
        except Exception as e:
            logger.warning(f"Error clearing dependency graph: {e}")
    
    def _extract_version(self, constraint: str) -> Optional[str]:
        """Extract version from constraint string.
        
        Args:
            constraint: Version constraint string
            
        Returns:
            Version string or None
        """
        if not constraint or constraint == "*":
            return None
        
        import re
        match = re.search(r'==\s*([^\s,]+)', constraint)
        if match:
            return match.group(1)
        
        match = re.search(r'>=\s*([^\s,]+)', constraint)
        if match:
            return match.group(1)
        
        return None

