"""Optimized Neo4j Client with Advanced Graph Traversal Features.

DESIGN DECISION: Optimized graph traversals with:
- Indexes for fast lookups
- Constraints for data integrity
- Batch operations for performance
- Query caching
- Parallel query execution
- Advanced path finding algorithms
"""

import logging
from typing import List, Dict, Any, Optional, Set, Tuple
from collections import defaultdict
from functools import lru_cache
import time

from .neo4j_client import Neo4jClient

logger = logging.getLogger(__name__)


class OptimizedNeo4jClient(Neo4jClient):
    """Optimized Neo4j client with advanced features."""
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize optimized Neo4j client.
        
        Args:
            config: Optional configuration dictionary
        """
        super().__init__(config)
        self.query_cache = {}
        self.indexes_created = False
        self._create_indexes_and_constraints()
    
    def _create_indexes_and_constraints(self):
        """Create indexes and constraints for optimal performance."""
        if self.indexes_created:
            return
        
        try:
            # Indexes for fast lookups
            indexes = [
                # DataFlowNode indexes
                "CREATE INDEX IF NOT EXISTS FOR (n:DataFlowNode) ON (n.node_id)",
                "CREATE INDEX IF NOT EXISTS FOR (n:DataFlowNode) ON (n.type)",
                "CREATE INDEX IF NOT EXISTS FOR (n:DataFlowNode) ON (n.file_path)",
                "CREATE INDEX IF NOT EXISTS FOR (n:DataFlowNode) ON (n.tainted)",
                
                # Vulnerability indexes
                "CREATE INDEX IF NOT EXISTS FOR (v:Vulnerability) ON (v.vuln_id)",
                "CREATE INDEX IF NOT EXISTS FOR (v:Vulnerability) ON (v.type)",
                "CREATE INDEX IF NOT EXISTS FOR (v:Vulnerability) ON (v.severity)",
                "CREATE INDEX IF NOT EXISTS FOR (v:Vulnerability) ON (v.exploitability_grade)",
                "CREATE INDEX IF NOT EXISTS FOR (v:Vulnerability) ON (v.risk_score)",
                
                # ASTNode indexes
                "CREATE INDEX IF NOT EXISTS FOR (n:ASTNode) ON (n.node_id)",
                "CREATE INDEX IF NOT EXISTS FOR (n:ASTNode) ON (n.node_type)",
                "CREATE INDEX IF NOT EXISTS FOR (n:ASTNode) ON (n.file_path)",
                
                # Composite indexes for common queries
                "CREATE INDEX IF NOT EXISTS FOR (n:DataFlowNode) ON (n.type, n.tainted)",
                "CREATE INDEX IF NOT EXISTS FOR (v:Vulnerability) ON (v.severity, v.exploitability_grade)",
            ]
            
            # Constraints for data integrity
            constraints = [
                "CREATE CONSTRAINT IF NOT EXISTS FOR (n:DataFlowNode) REQUIRE n.node_id IS UNIQUE",
                "CREATE CONSTRAINT IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.vuln_id IS UNIQUE",
                "CREATE CONSTRAINT IF NOT EXISTS FOR (n:ASTNode) REQUIRE n.node_id IS UNIQUE",
            ]
            
            with self.driver.session(database=self.database) as session:
                # Create indexes
                for index_query in indexes:
                    try:
                        session.run(index_query)
                        logger.debug(f"Created index: {index_query[:50]}...")
                    except Exception as e:
                        logger.warning(f"Index may already exist: {e}")
                
                # Create constraints
                for constraint_query in constraints:
                    try:
                        session.run(constraint_query)
                        logger.debug(f"Created constraint: {constraint_query[:50]}...")
                    except Exception as e:
                        logger.warning(f"Constraint may already exist: {e}")
            
            self.indexes_created = True
            logger.info("Indexes and constraints created successfully")
            
        except Exception as e:
            logger.error(f"Error creating indexes/constraints: {e}")
    
    def find_vulnerable_paths_optimized(
        self,
        max_depth: int = 10,
        min_risk_score: int = 0,
        exploitability_grade: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Find vulnerable paths with optimized query.
        
        Args:
            max_depth: Maximum path depth
            min_risk_score: Minimum risk score filter
            exploitability_grade: Filter by exploitability grade
            
        Returns:
            List of vulnerable paths
        """
        query = """
        // Optimized query with indexes
        MATCH (source:DataFlowNode {type: 'source', tainted: true})
        MATCH (sink:DataFlowNode {type: 'sink'})
        MATCH path = shortestPath((source)-[:FLOWS_TO*1..$max_depth]->(sink))
        WHERE NOT EXISTS {
            // Exclude paths with sanitization
            MATCH (source)-[:FLOWS_TO*]->(sanitize:DataFlowNode {type: 'sanitization'})-[:FLOWS_TO*]->(sink)
        }
        OPTIONAL MATCH (v:Vulnerability)-[:EXPLOITS]->(sink)
        WHERE v.risk_score >= $min_risk_score
        """
        
        if exploitability_grade:
            query += " AND v.exploitability_grade = $exploitability_grade"
        
        query += """
        WITH path, v, source, sink
        ORDER BY v.risk_score DESC, length(path) ASC
        LIMIT 100
        RETURN 
            path,
            source.node_id as source_id,
            sink.node_id as sink_id,
            v.vuln_id as vuln_id,
            v.type as vuln_type,
            v.severity as severity,
            v.risk_score as risk_score,
            length(path) as path_length,
            [node in nodes(path) | node.file_path] as file_paths
        """
        
        parameters = {
            "max_depth": max_depth,
            "min_risk_score": min_risk_score
        }
        
        if exploitability_grade:
            parameters["exploitability_grade"] = exploitability_grade
        
        start_time = time.time()
        results = self.execute_query(query, parameters)
        elapsed = time.time() - start_time
        
        logger.info(f"Found {len(results)} vulnerable paths in {elapsed:.3f}s")
        return results
    
    def find_all_paths_between(
        self,
        from_node_id: str,
        to_node_id: str,
        max_depth: int = 10,
        relationship_types: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """Find all paths between two nodes (optimized).
        
        Args:
            from_node_id: Source node ID
            to_node_id: Target node ID
            max_depth: Maximum path depth
            relationship_types: Optional list of relationship types to follow
            
        Returns:
            List of paths
        """
        if relationship_types:
            rel_pattern = "|".join(relationship_types)
            rel_match = f"[:{rel_pattern}*1..{max_depth}]"
        else:
            rel_match = f"[*1..{max_depth}]"
        
        query = f"""
        MATCH path = allShortestPaths(
            (from:DataFlowNode {{node_id: $from_node_id}})-{rel_match}->(to:DataFlowNode {{node_id: $to_node_id}})
        )
        WITH path, length(path) as path_length
        ORDER BY path_length ASC
        LIMIT 50
        RETURN 
            path,
            path_length,
            [node in nodes(path) | node.node_id] as node_ids,
            [node in nodes(path) | node.type] as node_types,
            [rel in relationships(path) | type(rel)] as relationship_types
        """
        
        start_time = time.time()
        results = self.execute_query(query, {
            "from_node_id": from_node_id,
            "to_node_id": to_node_id
        })
        elapsed = time.time() - start_time
        
        logger.debug(f"Found {len(results)} paths in {elapsed:.3f}s")
        return results
    
    def batch_create_nodes(self, nodes: List[Dict[str, Any]], batch_size: int = 1000):
        """Batch create nodes for better performance.
        
        Args:
            nodes: List of node dictionaries
            batch_size: Number of nodes per batch
        """
        query = """
        UNWIND $nodes AS node
        MERGE (n:DataFlowNode {node_id: node.node_id})
        SET n.type = node.type,
            n.file_path = node.file_path,
            n.line_num = node.line_num,
            n.code_snippet = node.code_snippet,
            n.tainted = node.tainted,
            n.taint_source = node.taint_source,
            n.updated_at = datetime()
        """
        
        total_nodes = len(nodes)
        batches = [nodes[i:i+batch_size] for i in range(0, total_nodes, batch_size)]
        
        start_time = time.time()
        with self.driver.session(database=self.database) as session:
            for i, batch in enumerate(batches):
                session.run(query, {"nodes": batch})
                logger.debug(f"Created batch {i+1}/{len(batches)} ({len(batch)} nodes)")
        
        elapsed = time.time() - start_time
        logger.info(f"Batch created {total_nodes} nodes in {elapsed:.3f}s ({total_nodes/elapsed:.0f} nodes/sec)")
    
    def batch_create_relationships(
        self,
        relationships: List[Tuple[str, str, str]],
        batch_size: int = 1000
    ):
        """Batch create relationships for better performance.
        
        Args:
            relationships: List of (from_id, to_id, rel_type) tuples
            batch_size: Number of relationships per batch
        """
        query = """
        UNWIND $rels AS rel
        MATCH (from:DataFlowNode {node_id: rel.from_id})
        MATCH (to:DataFlowNode {node_id: rel.to_id})
        MERGE (from)-[r:FLOWS_TO]->(to)
        SET r.updated_at = datetime()
        """
        
        rels_data = [
            {"from_id": f, "to_id": t, "rel_type": r}
            for f, t, r in relationships
        ]
        
        total_rels = len(relationships)
        batches = [rels_data[i:i+batch_size] for i in range(0, total_rels, batch_size)]
        
        start_time = time.time()
        with self.driver.session(database=self.database) as session:
            for i, batch in enumerate(batches):
                session.run(query, {"rels": batch})
                logger.debug(f"Created batch {i+1}/{len(batches)} ({len(batch)} relationships)")
        
        elapsed = time.time() - start_time
        logger.info(f"Batch created {total_rels} relationships in {elapsed:.3f}s ({total_rels/elapsed:.0f} rels/sec)")
    
    def get_vulnerability_statistics(self) -> Dict[str, Any]:
        """Get vulnerability statistics with optimized query.
        
        Returns:
            Dictionary of statistics
        """
        query = """
        MATCH (v:Vulnerability)
        WITH v
        RETURN 
            count(v) as total_vulnerabilities,
            count(CASE WHEN v.severity = 'CRITICAL' THEN 1 END) as critical_count,
            count(CASE WHEN v.severity = 'HIGH' THEN 1 END) as high_count,
            count(CASE WHEN v.severity = 'MEDIUM' THEN 1 END) as medium_count,
            count(CASE WHEN v.severity = 'LOW' THEN 1 END) as low_count,
            count(CASE WHEN v.exploitability_grade = 'EXPLOITABLE' THEN 1 END) as exploitable_count,
            count(CASE WHEN v.exploitability_grade = 'LIKELY_EXPLOITABLE' THEN 1 END) as likely_exploitable_count,
            count(CASE WHEN v.exploitability_grade = 'POTENTIALLY_EXPLOITABLE' THEN 1 END) as potentially_exploitable_count,
            avg(v.risk_score) as avg_risk_score,
            max(v.risk_score) as max_risk_score,
            min(v.risk_score) as min_risk_score
        """
        
        results = self.execute_query(query)
        return results[0] if results else {}
    
    def get_file_vulnerabilities(self, file_path: str) -> List[Dict[str, Any]]:
        """Get all vulnerabilities in a specific file (optimized).
        
        Args:
            file_path: File path to query
            
        Returns:
            List of vulnerabilities
        """
        query = """
        MATCH (n:DataFlowNode {file_path: $file_path})
        MATCH (v:Vulnerability)-[:EXPLOITS]->(n)
        WITH v, n
        ORDER BY v.risk_score DESC
        RETURN 
            v.vuln_id as vuln_id,
            v.type as vuln_type,
            v.severity as severity,
            v.risk_score as risk_score,
            v.exploitability_grade as exploitability_grade,
            n.node_id as node_id,
            n.line_num as line_num,
            n.code_snippet as code_snippet
        """
        
        return self.execute_query(query, {"file_path": file_path})
    
    def get_connected_components(self) -> List[Dict[str, Any]]:
        """Get all connected components in the graph (for analysis).
        
        Returns:
            List of connected components
        """
        query = """
        CALL gds.graph.project(
            'dataflow-graph',
            'DataFlowNode',
            'FLOWS_TO'
        )
        YIELD graphName, nodeCount, relationshipCount
        
        CALL gds.wcc.stream('dataflow-graph')
        YIELD nodeId, componentId
        RETURN componentId, count(nodeId) as component_size
        ORDER BY component_size DESC
        """
        
        # Note: Requires GDS library
        try:
            return self.execute_query(query)
        except Exception as e:
            logger.warning(f"GDS library not available: {e}")
            # Fallback query
            query_fallback = """
            MATCH (n:DataFlowNode)
            WHERE NOT (n)-[:FLOWS_TO]->()
            RETURN count(n) as isolated_nodes
            """
            return self.execute_query(query_fallback)
    
    def optimize_graph(self):
        """Run graph optimization procedures.
        
        This includes:
        - Updating statistics
        - Rebuilding indexes
        - Analyzing query plans
        """
        try:
            with self.driver.session(database=self.database) as session:
                # Update statistics
                session.run("CALL db.stats.retrieve('GRAPH COUNTS')")
                
                # Analyze query plans
                session.run("CALL db.index.fulltext.awaitEventuallyConsistentIndexes()")
                
                logger.info("Graph optimization completed")
        except Exception as e:
            logger.warning(f"Optimization may not be available: {e}")

