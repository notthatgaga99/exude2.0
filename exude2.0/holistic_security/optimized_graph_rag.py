"""Optimized graph RAG for performance and accuracy."""

import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from neo4j import GraphDatabase

logger = logging.getLogger(__name__)


class OptimizedGraphRAG:
    """Optimized graph RAG for performance."""
    
    def __init__(self, uri: str, user: str, password: str):
        """Initialize optimized graph RAG.
        
        Args:
            uri: Neo4j connection URI
            user: Neo4j username
            password: Neo4j password
        """
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        self.query_cache = {}
        
        # Create indexes for performance
        self._create_indexes()
        
        logger.info("Optimized graph RAG initialized")
    
    def _create_indexes(self):
        """Create indexes for fast queries."""
        indexes = [
            "CREATE INDEX IF NOT EXISTS FOR (n:Vulnerability) ON (n.cve_id)",
            "CREATE INDEX IF NOT EXISTS FOR (n:Vulnerability) ON (n.severity)",
            "CREATE INDEX IF NOT EXISTS FOR (n:Package) ON (n.name)",
            "CREATE INDEX IF NOT EXISTS FOR (n:Package) ON (n.ecosystem)",
            "CREATE INDEX IF NOT EXISTS FOR (n:Attack) ON (n.timestamp)",
            "CREATE INDEX IF NOT EXISTS FOR (n:Attack) ON (n.attack_type)",
            "CREATE INDEX IF NOT EXISTS FOR (n:CodePattern) ON (n.pattern_type)",
            "CREATE INDEX IF NOT EXISTS FOR (n:CodePattern) ON (n.cwe_id)"
        ]
        
        with self.driver.session() as session:
            for index_query in indexes:
                try:
                    session.run(index_query)
                    logger.info(f"Created index: {index_query}")
                except Exception as e:
                    logger.warning(f"Index creation failed: {e}")
    
    def find_vulnerability_path(self, package_name: str, version: str, 
                               max_depth: int = 3) -> List[Dict]:
        """Find vulnerability path - OPTIMIZED.
        
        Args:
            package_name: Package name
            version: Package version
            max_depth: Maximum path depth
        
        Returns:
            List of vulnerability paths
        """
        query = """
        MATCH path = (p:Package {name: $package_name, version: $version})
                   -[:HAS_VULNERABILITY*1..$max_depth]-(v:Vulnerability)
        RETURN path, v, length(path) as path_length
        ORDER BY path_length ASC
        LIMIT 10
        """
        
        with self.driver.session() as session:
            result = session.run(query, package_name=package_name, 
                                version=version, max_depth=max_depth)
            
            paths = []
            for record in result:
                paths.append({
                    "vulnerability": dict(record["v"]),
                    "path_length": record["path_length"]
                })
            
            return paths
    
    def find_attack_correlation(self, attack_id: str, 
                               time_window_hours: int = 24) -> List[Dict]:
        """Find correlated attacks - OPTIMIZED.
        
        Args:
            attack_id: Attack ID
            time_window_hours: Time window for correlation
        
        Returns:
            List of correlated attacks
        """
        query = """
        MATCH (a:Attack {id: $attack_id})
        MATCH (related:Attack)
        WHERE related.timestamp >= datetime() - duration({hours: $hours})
          AND related.id <> $attack_id
          AND (
            (a)-[:CORRELATED_WITH]-(related)
            OR a.source_ip = related.source_ip
            OR a.target = related.target
            OR a.attack_type = related.attack_type
          )
        RETURN related, 
               CASE 
                 WHEN (a)-[:CORRELATED_WITH]-(related) THEN 1.0
                 WHEN a.source_ip = related.source_ip THEN 0.8
                 WHEN a.target = related.target THEN 0.6
                 ELSE 0.4
               END as correlation_score
        ORDER BY correlation_score DESC, related.timestamp DESC
        LIMIT 20
        """
        
        with self.driver.session() as session:
            result = session.run(query, attack_id=attack_id, hours=time_window_hours)
            
            correlations = []
            for record in result:
                correlations.append({
                    "attack": dict(record["related"]),
                    "correlation_score": record["correlation_score"]
                })
            
            return correlations
    
    def find_code_vulnerability_chain(self, file_path: str, 
                                     function_name: str) -> List[Dict]:
        """Find vulnerability chain in code - OPTIMIZED.
        
        Args:
            file_path: File path
            function_name: Function name
        
        Returns:
            List of vulnerability chains
        """
        query = """
        MATCH (f:Function {file: $file_path, name: $function_name})
        MATCH path = (f)-[:CALLS*1..5]-(v:Vulnerability)
        RETURN path, v, length(path) as chain_length
        ORDER BY chain_length ASC
        LIMIT 10
        """
        
        with self.driver.session() as session:
            result = session.run(query, file_path=file_path, 
                                function_name=function_name)
            
            chains = []
            for record in result:
                chains.append({
                    "vulnerability": dict(record["v"]),
                    "chain_length": record["chain_length"]
                })
            
            return chains
    
    def find_related_vulnerabilities(self, cve_id: str) -> List[Dict]:
        """Find related vulnerabilities - OPTIMIZED.
        
        Args:
            cve_id: CVE ID
        
        Returns:
            List of related vulnerabilities
        """
        query = """
        MATCH (v:Vulnerability {cve_id: $cve_id})
        MATCH (related:Vulnerability)
        WHERE related.cve_id <> $cve_id
          AND (
            (v)-[:RELATED_TO]-(related)
            OR v.cwe_id = related.cwe_id
            OR v.package_name = related.package_name
          )
        RETURN related,
               CASE
                 WHEN (v)-[:RELATED_TO]-(related) THEN 1.0
                 WHEN v.cwe_id = related.cwe_id THEN 0.7
                 ELSE 0.5
               END as similarity_score
        ORDER BY similarity_score DESC
        LIMIT 10
        """
        
        with self.driver.session() as session:
            result = session.run(query, cve_id=cve_id)
            
            related = []
            for record in result:
                related.append({
                    "vulnerability": dict(record["related"]),
                    "similarity_score": record["similarity_score"]
                })
            
            return related
    
    def batch_query(self, queries: List[Dict]) -> List[Dict]:
        """Batch queries for performance.
        
        Args:
            queries: List of query dictionaries with 'query' and 'params' keys
        
        Returns:
            List of query results
        """
        results = []
        
        with self.driver.session() as session:
            for query_data in queries:
                query = query_data["query"]
                params = query_data.get("params", {})
                
                try:
                    result = session.run(query, params)
                    results.append([dict(record) for record in result])
                except Exception as e:
                    logger.error(f"Batch query failed: {e}")
                    results.append([])
        
        return results
    
    def close(self):
        """Close database connection."""
        self.driver.close()



