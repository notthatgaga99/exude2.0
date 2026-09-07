"""
Context Providers for Exude2.0 MAF

Provides context from Neo4j and Milvus for agents.
Reuses Exude2.0 infrastructure.
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path
import sys

# Add exude2.0 to path
exude2_path = Path(__file__).parent.parent.parent.parent / "exude2.0"
sys.path.insert(0, str(exude2_path))

logger = logging.getLogger(__name__)

try:
    from shared.vector_db import get_milvus_client
    from shared.graph_db import get_neo4j_client
    from shared.embeddings import get_embedding_client
    from shared.config import get_config
    INFRASTRUCTURE_AVAILABLE = True
except ImportError:
    INFRASTRUCTURE_AVAILABLE = False
    logger.warning("Exude2.0 shared components not available")


class Neo4jContextProvider:
    """Provides context from Neo4j graph database for agents"""
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize Neo4j context provider"""
        if not INFRASTRUCTURE_AVAILABLE:
            self.neo4j_client = None
            logger.warning("Neo4j not available - context provider disabled")
            return
        
        try:
            self.neo4j_client = get_neo4j_client(config)
            logger.info("Neo4j context provider initialized")
        except Exception as e:
            logger.warning(f"Neo4j context provider failed to initialize: {e}")
            self.neo4j_client = None
    
    def get_code_structure(self, codebase_path: str) -> Dict[str, Any]:
        """Get code structure from Neo4j"""
        if not self.neo4j_client:
            return {"status": "unavailable", "error": "Neo4j not available"}
        
        try:
            query = """
            MATCH (n:DataFlowNode {file_path: $file_path})
            RETURN n
            LIMIT 100
            """
            results = self.neo4j_client.execute_query(query, {"file_path": codebase_path})
            return {
                "status": "success",
                "nodes": results,
                "count": len(results)
            }
        except Exception as e:
            logger.error(f"Neo4j query failed: {e}")
            return {"status": "error", "error": str(e)}
    
    def get_data_flows(self, codebase_path: str) -> Dict[str, Any]:
        """Get data flows from Neo4j"""
        if not self.neo4j_client:
            return {"status": "unavailable", "error": "Neo4j not available"}
        
        try:
            query = """
            MATCH path = (source:DataFlowNode)-[:FLOWS_TO*]->(sink:DataFlowNode)
            WHERE source.file_path = $file_path
            RETURN path
            LIMIT 50
            """
            results = self.neo4j_client.execute_query(query, {"file_path": codebase_path})
            return {
                "status": "success",
                "paths": results,
                "count": len(results)
            }
        except Exception as e:
            logger.error(f"Neo4j query failed: {e}")
            return {"status": "error", "error": str(e)}


class MilvusContextProvider:
    """Provides context from Milvus vector database for agents"""
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize Milvus context provider"""
        if not INFRASTRUCTURE_AVAILABLE:
            self.milvus_client = None
            logger.warning("Milvus not available - context provider disabled")
            return
        
        try:
            self.milvus_client = get_milvus_client(config)
            self.embedding_client = get_embedding_client(config)
            logger.info("Milvus context provider initialized")
        except Exception as e:
            logger.warning(f"Milvus context provider failed to initialize: {e}")
            self.milvus_client = None
            self.embedding_client = None
    
    def search_cve(self, query: str, limit: int = 10) -> Dict[str, Any]:
        """Search CVE collection in Milvus"""
        if not self.milvus_client:
            return {"status": "unavailable", "error": "Milvus not available"}
        
        try:
            # Generate embedding
            query_embedding = self.embedding_client.embed_text(query)
            
            # Search in CVE collection
            collection_name = f"{self.milvus_client.collection_prefix}_cve_table"
            results = self.milvus_client.search(
                collection_name=collection_name,
                query_vectors=[query_embedding],
                limit=limit
            )
            
            return {
                "status": "success",
                "results": results,
                "count": len(results)
            }
        except Exception as e:
            logger.error(f"Milvus CVE search failed: {e}")
            return {"status": "error", "error": str(e)}
    
    def search_dependencies(self, query: str, limit: int = 10) -> Dict[str, Any]:
        """Search dependency collection in Milvus"""
        if not self.milvus_client:
            return {"status": "unavailable", "error": "Milvus not available"}
        
        try:
            # Generate embedding
            query_embedding = self.embedding_client.embed_text(query)
            
            # Search in dependency collection
            collection_name = f"{self.milvus_client.collection_prefix}_dependency_info"
            results = self.milvus_client.search(
                collection_name=collection_name,
                query_vectors=[query_embedding],
                limit=limit
            )
            
            return {
                "status": "success",
                "results": results,
                "count": len(results)
            }
        except Exception as e:
            logger.error(f"Milvus dependency search failed: {e}")
            return {"status": "error", "error": str(e)}


class RAGContextProvider:
    """Provides RAG context using Milvus and embeddings"""
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize RAG context provider"""
        self.milvus_provider = MilvusContextProvider(config)
        self.config = config or get_config()
    
    def query(self, query: str, collection_type: str = "cve") -> Dict[str, Any]:
        """Query RAG system"""
        if collection_type == "cve":
            return self.milvus_provider.search_cve(query)
        elif collection_type == "dependency":
            return self.milvus_provider.search_dependencies(query)
        else:
            return {"status": "error", "error": f"Unknown collection type: {collection_type}"}


