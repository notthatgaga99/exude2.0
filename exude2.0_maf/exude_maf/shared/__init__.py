"""
Shared utilities for Exude2.0 MAF

Reuses Exude2.0 shared components.
"""

# Re-export from exude2.0 shared
import sys
from pathlib import Path

# Add exude2.0 to path
exude2_path = Path(__file__).parent.parent.parent.parent / "exude2.0"
sys.path.insert(0, str(exude2_path))

# Re-export shared components
from shared.config import get_config
from shared.llm import get_llm_client, LLMClient
from shared.vector_db import get_milvus_client, MilvusClient
from shared.graph_db import get_neo4j_client, Neo4jClient
from shared.embeddings import get_embedding_client, EmbeddingClient

__all__ = [
    "get_config",
    "get_llm_client",
    "LLMClient",
    "get_milvus_client",
    "MilvusClient",
    "get_neo4j_client",
    "Neo4jClient",
    "get_embedding_client",
    "EmbeddingClient",
]






