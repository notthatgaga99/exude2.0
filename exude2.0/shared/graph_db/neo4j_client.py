"""Neo4j graph database client for storing AST graphs and relationships."""

import logging
from typing import List, Dict, Any, Optional
from neo4j import GraphDatabase
from neo4j.exceptions import ServiceUnavailable

from ..config import get_config

logger = logging.getLogger(__name__)


class Neo4jClient:
    """Efficient Neo4j client for graph database operations."""
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize Neo4j client.
        
        Args:
            config: Optional configuration dictionary. If None, loads from global config.
        """
        if config is None:
            config = get_config()
            graph_db_config = config.get_section("graph_db")
        else:
            graph_db_config = config
        
        self.uri = graph_db_config.get("uri", "bolt://localhost:7687")
        self.user = graph_db_config.get("user", "neo4j")
        self.password = graph_db_config.get("password", "password")
        self.database = graph_db_config.get("database", "neo4j")
        
        # Connect to Neo4j
        try:
            self.driver = GraphDatabase.driver(
                self.uri,
                auth=(self.user, self.password)
            )
            # Verify connection
            self.driver.verify_connectivity()
            logger.info(f"Connected to Neo4j at {self.uri}")
        except ServiceUnavailable as e:
            logger.error(f"Failed to connect to Neo4j: {e}")
            raise
        except Exception as e:
            logger.error(f"Error connecting to Neo4j: {e}")
            raise
    
    def close(self):
        """Close Neo4j connection."""
        if self.driver:
            self.driver.close()
            logger.info("Neo4j connection closed")
    
    def execute_query(self, query: str, parameters: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """Execute a Cypher query.
        
        Args:
            query: Cypher query string
            parameters: Optional query parameters
            
        Returns:
            List of result records
        """
        try:
            with self.driver.session(database=self.database) as session:
                result = session.run(query, parameters or {})
                records = []
                for record in result:
                    records.append(dict(record))
                return records
        except Exception as e:
            logger.error(f"Error executing query: {e}")
            raise
    
    def create_ast_node(
        self,
        node_id: str,
        node_type: str,
        node_description: str,
        associated_library: str = None,
        associated_function: str = None,
        parent_node: str = None,
        file_path: str = None
    ) -> Dict[str, Any]:
        """Create an AST node in the graph.
        
        Args:
            node_id: Unique node identifier
            node_type: Type of node (Module, Library, Function, etc.)
            node_description: Description of the node
            associated_library: Associated library name (if applicable)
            associated_function: Associated function name (if applicable)
            parent_node: Parent node ID (if applicable)
            file_path: File path (if applicable)
            
        Returns:
            Created node record
        """
        try:
            query = """
            MERGE (n:ASTNode {node_id: $node_id})
            SET n.node_type = $node_type,
                n.node_description = $node_description,
                n.associated_library = $associated_library,
                n.associated_function = $associated_function,
                n.file_path = $file_path,
                n.updated_at = datetime()
            RETURN n
            """
            
            parameters = {
                "node_id": node_id,
                "node_type": node_type,
                "node_description": node_description,
                "associated_library": associated_library or "",
                "associated_function": associated_function or "",
                "file_path": file_path or ""
            }
            
            result = self.execute_query(query, parameters)
            
            # Create parent relationship if specified
            if parent_node:
                self.create_relationship(parent_node, node_id, "CONTAINS")
            
            logger.debug(f"Created AST node: {node_id}")
            return result[0] if result else {}
        
        except Exception as e:
            logger.error(f"Error creating AST node: {e}")
            raise
    
    def create_relationship(
        self,
        from_node_id: str,
        to_node_id: str,
        relationship_type: str,
        properties: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """Create a relationship between two nodes.
        
        Args:
            from_node_id: Source node ID
            to_node_id: Target node ID
            relationship_type: Type of relationship (CONTAINS, CALLS, DEPENDS_ON, etc.)
            properties: Optional relationship properties
            
        Returns:
            Created relationship record
        """
        try:
            query = f"""
            MATCH (from:ASTNode {{node_id: $from_node_id}})
            MATCH (to:ASTNode {{node_id: $to_node_id}})
            MERGE (from)-[r:{relationship_type}]->(to)
            SET r.updated_at = datetime()
            """
            
            if properties:
                for key, value in properties.items():
                    query += f" SET r.{key} = ${key}"
            
            query += " RETURN r"
            
            parameters = {
                "from_node_id": from_node_id,
                "to_node_id": to_node_id,
                **(properties or {})
            }
            
            result = self.execute_query(query, parameters)
            logger.debug(f"Created relationship: {from_node_id} -[{relationship_type}]-> {to_node_id}")
            return result[0] if result else {}
        
        except Exception as e:
            logger.error(f"Error creating relationship: {e}")
            raise
    
    def get_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        """Get a node by ID.
        
        Args:
            node_id: Node identifier
            
        Returns:
            Node record or None
        """
        try:
            query = """
            MATCH (n:ASTNode {node_id: $node_id})
            RETURN n
            """
            
            result = self.execute_query(query, {"node_id": node_id})
            return result[0] if result else None
        
        except Exception as e:
            logger.error(f"Error getting node: {e}")
            return None
    
    def get_node_relationships(
        self,
        node_id: str,
        direction: str = "both"
    ) -> List[Dict[str, Any]]:
        """Get all relationships for a node.
        
        Args:
            node_id: Node identifier
            direction: Relationship direction ('in', 'out', or 'both')
            
        Returns:
            List of relationship records
        """
        try:
            if direction == "in":
                query = """
                MATCH (n:ASTNode {node_id: $node_id})<-[r]-()
                RETURN type(r) as relationship_type, startNode(r) as from_node, endNode(r) as to_node, r
                """
            elif direction == "out":
                query = """
                MATCH (n:ASTNode {node_id: $node_id})-[r]->()
                RETURN type(r) as relationship_type, startNode(r) as from_node, endNode(r) as to_node, r
                """
            else:
                query = """
                MATCH (n:ASTNode {node_id: $node_id})-[r]-()
                RETURN type(r) as relationship_type, startNode(r) as from_node, endNode(r) as to_node, r
                """
            
            result = self.execute_query(query, {"node_id": node_id})
            return result
        
        except Exception as e:
            logger.error(f"Error getting relationships: {e}")
            return []
    
    def find_path(
        self,
        from_node_id: str,
        to_node_id: str,
        max_depth: int = 10
    ) -> List[Dict[str, Any]]:
        """Find shortest path between two nodes.
        
        Args:
            from_node_id: Source node ID
            to_node_id: Target node ID
            max_depth: Maximum path depth
            
        Returns:
            List of path records
        """
        try:
            query = """
            MATCH path = shortestPath(
                (from:ASTNode {node_id: $from_node_id})-[*..$max_depth]-(to:ASTNode {node_id: $to_node_id})
            )
            RETURN path, length(path) as path_length
            """
            
            result = self.execute_query(query, {
                "from_node_id": from_node_id,
                "to_node_id": to_node_id,
                "max_depth": max_depth
            })
            return result
        
        except Exception as e:
            logger.error(f"Error finding path: {e}")
            return []
    
    def delete_node(self, node_id: str, cascade: bool = False):
        """Delete a node and optionally its relationships.
        
        Args:
            node_id: Node identifier
            cascade: If True, delete all relationships
        """
        try:
            if cascade:
                query = """
                MATCH (n:ASTNode {node_id: $node_id})
                DETACH DELETE n
                """
            else:
                query = """
                MATCH (n:ASTNode {node_id: $node_id})
                DELETE n
                """
            
            self.execute_query(query, {"node_id": node_id})
            logger.debug(f"Deleted node: {node_id}")
        
        except Exception as e:
            logger.error(f"Error deleting node: {e}")
            raise
    
    def clear_graph(self):
        """Clear all nodes and relationships (use with caution!)."""
        try:
            query = "MATCH (n) DETACH DELETE n"
            self.execute_query(query)
            logger.warning("Cleared entire graph database")
        
        except Exception as e:
            logger.error(f"Error clearing graph: {e}")
            raise


# Global Neo4j client instance
_neo4j_client_instance: Neo4jClient = None


def get_neo4j_client(config: Dict[str, Any] = None) -> Neo4jClient:
    """Get global Neo4j client instance.
    
    Args:
        config: Optional configuration dictionary
        
    Returns:
        Neo4jClient instance
    """
    global _neo4j_client_instance
    
    if _neo4j_client_instance is None:
        _neo4j_client_instance = Neo4jClient(config)
    
    return _neo4j_client_instance








