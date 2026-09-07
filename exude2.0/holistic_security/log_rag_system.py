"""
Log Analysis RAG System
Stores both log analysis knowledge AND actual log data
"""

import logging
from typing import List, Dict, Any, Optional
from pathlib import Path
import pandas as pd
import json
import numpy as np
from datetime import datetime

from shared.embeddings import get_embedding_client
from shared.vector_db import get_milvus_client
from shared.llm import get_llm_client
from shared.config import get_config

logger = logging.getLogger(__name__)


class LogRAGSystem:
    """
    RAG system for log analysis with two collections:
    1. log_analysis_knowledge - Patterns, techniques, best practices
    2. log_data - Actual log entries (chunked)
    """
    
    COLLECTIONS = {
        "knowledge": "log_analysis_knowledge",
        "log_data": "log_data_entries"
    }
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize Log RAG System"""
        if config is None:
            config = get_config()
        
        self.config = config
        self.embedding_client = get_embedding_client(config)
        self.milvus_client = get_milvus_client(config)
        self.llm_client = get_llm_client(config)
        
        self._initialize_collections()
        self._load_analysis_knowledge()
    
    def _initialize_collections(self):
        """Initialize vector collections"""
        dimension = self.embedding_client.get_embedding_dimension()
        
        # Knowledge collection
        try:
            self.milvus_client.create_collection(
                collection_name=self.COLLECTIONS["knowledge"],
                dimension=dimension,
                description="Log analysis patterns, techniques, and best practices"
            )
        except Exception as e:
            logger.info(f"Knowledge collection may already exist: {e}")
        
        # Log data collection
        try:
            self.milvus_client.create_collection(
                collection_name=self.COLLECTIONS["log_data"],
                dimension=dimension,
                description="Actual log entries for analysis"
            )
        except Exception as e:
            logger.info(f"Log data collection may already exist: {e}")
    
    def _load_analysis_knowledge(self):
        """Load log analysis knowledge base"""
        knowledge_docs = [
            {
                "text": """
                Log Analysis Pattern: Brute Force Detection
                
                Indicators:
                - Repeated authentication failures from same IP
                - Progressive failure attempts (401, 403 errors)
                - High failure rate (>20%) from single IP
                - Time-based clustering of failures
                
                Analysis Technique:
                1. Group by IP address and time window
                2. Count failed authentication attempts
                3. Check for progressive patterns
                4. Correlate with success rate
                
                Context: In microservices, 0.0.0.0 IP may represent internal traffic.
                High failure rate from 0.0.0.0 indicates internal service issues.
                """,
                "metadata": {
                    "type": "security_pattern",
                    "category": "brute_force",
                    "severity": "HIGH"
                }
            },
            {
                "text": """
                Log Analysis Pattern: IDOR (Insecure Direct Object Reference)
                
                Indicators:
                - Sequential ID access patterns
                - Same IP accessing multiple object IDs
                - Unauthorized access attempts (403 errors)
                - Predictable ID patterns in URLs
                
                Analysis Technique:
                1. Extract IDs from URLs (work order IDs, user IDs, etc.)
                2. Group by IP address
                3. Check for sequential access
                4. Verify authorization for each access
                
                Context: In work order systems, IDs in URLs = HIGH severity.
                Work order IDs visible in URLs allow potential unauthorized access.
                """,
                "metadata": {
                    "type": "security_pattern",
                    "category": "idor",
                    "severity": "HIGH"
                }
            },
            {
                "text": """
                Log Analysis Pattern: Injection Attacks
                
                Indicators:
                - SQL keywords in URLs (union, select, drop)
                - Script tags in requests (<script>, javascript:)
                - Command injection patterns (exec, eval, system)
                - Path traversal (../, ..\\)
                
                Analysis Technique:
                1. Search for suspicious patterns in URLs
                2. Check request bodies and query parameters
                3. Correlate with error responses
                4. Identify attack type (SQL, XSS, Command, Path)
                
                Context: GraphQL endpoints are vulnerable to query complexity attacks.
                High dependency volume amplifies resource exhaustion impact.
                """,
                "metadata": {
                    "type": "security_pattern",
                    "category": "injection",
                    "severity": "HIGH"
                }
            },
            {
                "text": """
                Log Analysis Pattern: IP Address Analysis
                
                Special IP Addresses:
                - 0.0.0.0: Internal/proxy traffic, load balancer
                - :: (IPv6): Internal IPv6 traffic
                - Private IPs (10.x, 172.16-31.x, 192.168.x): Internal network
                - Public IPs: External traffic
                
                Analysis Technique:
                1. Categorize IPs by type
                2. Analyze failure rates by IP type
                3. Internal traffic (0.0.0.0) failures = service issues
                4. External traffic failures = potential attacks
                
                Context: 0.0.0.0 with high failure rate indicates internal service problems.
                """,
                "metadata": {
                    "type": "analysis_technique",
                    "category": "ip_analysis"
                }
            },
            {
                "text": """
                Log Analysis Pattern: Exception Analysis
                
                Indicators:
                - Information disclosure in error messages
                - Stack traces exposing file paths
                - Database errors revealing schema
                - Authentication errors leaking user info
                
                Analysis Technique:
                1. Extract exception messages
                2. Check for sensitive information
                3. Identify patterns (password, token, key, secret)
                4. Correlate with request context
                
                Context: Repetitive exceptions (low diversity) may leak system information.
                """,
                "metadata": {
                    "type": "security_pattern",
                    "category": "info_disclosure",
                    "severity": "MEDIUM"
                }
            },
            {
                "text": """
                Software Architecture Context:
                
                System Type: Microservices with high inter-service communication
                Traffic Volume: 4.6M requests/day
                Dependency Calls: 18M+ calls/day
                Authentication: SharePoint AD token-based
                Data Type: Work order management (business-critical)
                
                Security Context Adjustments:
                - IDOR: Standard MEDIUM → This software: HIGH (work order IDs in URLs)
                - Authentication: Standard HIGH → This software: CRITICAL (business-critical data)
                - DoS: Standard MEDIUM → This software: HIGH (high traffic volume)
                - GraphQL: Standard MEDIUM → This software: HIGH (complex queries amplify impact)
                
                IP Context:
                - 0.0.0.0 represents internal/proxy traffic (most traffic)
                - High failure rate from 0.0.0.0 = internal service issues
                - Need to analyze separately from external IPs
                """,
                "metadata": {
                    "type": "software_context",
                    "category": "architecture"
                }
            }
        ]
        
        # Index knowledge documents
        for doc in knowledge_docs:
            self._index_document(
                collection=self.COLLECTIONS["knowledge"],
                text=doc["text"],
                metadata=doc["metadata"]
            )
        
        logger.info(f"Loaded {len(knowledge_docs)} knowledge documents")
    
    def index_log_data(self, csv_file: Path, chunk_size: int = 100):
        """
        Index actual log data from CSV file
        
        Chunking Strategy: Fixed-size (100 rows)
        Justification:
        - 100 rows ≈ 500-1000 tokens (fits in LLM context window)
        - Balanced: enough context, manageable size
        - Sequential: preserves time-series nature of logs
        - Simple: predictable, easy to implement
        
        Text Format: Columns + Sample Rows + Statistics
        Justification:
        - Columns: Enables column-aware queries
        - Sample rows: Shows actual data patterns (limited to 10 to avoid token bloat)
        - Statistics: Summarizes numeric data, enables aggregation queries
        """
        logger.info(f"Indexing log data from {csv_file.name} (chunk_size={chunk_size})...")
        
        try:
            df = pd.read_csv(csv_file, low_memory=False)
            
            # Convert to chunks
            chunks = []
            for i in range(0, len(df), chunk_size):
                chunk = df.iloc[i:i+chunk_size]
                
                # Create text representation
                text = self._dataframe_to_text(chunk)
                
                # Extract key information for metadata
                endpoints = self._extract_endpoints(chunk)
                ips = self._extract_ips(chunk)
                security_keywords = self._extract_security_keywords(chunk)
                
                # Create metadata (enables filtering and context)
                metadata = {
                    "source_file": csv_file.name,
                    "chunk_index": i // chunk_size,
                    "row_count": len(chunk),
                    "table_type": self._infer_table_type(csv_file.name),
                    "time_range": self._get_time_range(chunk),
                    "endpoints": endpoints[:10],  # Limit to 10 for metadata size
                    "ip_count": len(ips),
                    "security_keywords": security_keywords[:5]  # Limit to 5
                }
                
                chunks.append({
                    "text": text,
                    "metadata": metadata
                })
            
            # Index chunks
            for chunk in chunks:
                self._index_document(
                    collection=self.COLLECTIONS["log_data"],
                    text=chunk["text"],
                    metadata=chunk["metadata"]
                )
            
            logger.info(f"Indexed {len(chunks)} chunks from {csv_file.name}")
            return len(chunks)
            
        except Exception as e:
            logger.error(f"Failed to index {csv_file.name}: {e}")
            return 0
    
    def _extract_endpoints(self, df: pd.DataFrame) -> List[str]:
        """Extract unique endpoints from chunk"""
        endpoints = []
        endpoint_cols = ['url', 'path', 'route', 'endpoint', 'requesturi', 'request_uri']
        
        for col in endpoint_cols:
            if col in df.columns:
                unique = df[col].dropna().unique().tolist()
                endpoints.extend([str(e) for e in unique if isinstance(e, str)])
                break
        
        return list(set(endpoints))[:20]  # Limit to 20
    
    def _extract_ips(self, df: pd.DataFrame) -> List[str]:
        """Extract unique IPs from chunk"""
        ips = []
        ip_cols = ['clientip', 'client_ip', 'ip', 'sourceip', 'source_ip']
        
        for col in ip_cols:
            if col in df.columns:
                unique = df[col].dropna().unique().tolist()
                ips.extend([str(ip) for ip in unique if isinstance(ip, str)])
                break
        
        return list(set(ips))[:50]  # Limit to 50
    
    def _extract_security_keywords(self, df: pd.DataFrame) -> List[str]:
        """Extract security-relevant keywords from chunk"""
        keywords = []
        security_terms = [
            'injection', 'unauthorized', 'forbidden', 'exploit', 'malicious',
            'suspicious', 'attack', 'brute force', 'sql', 'xss', 'ssrf'
        ]
        
        # Check all text columns
        for col in df.columns:
            if df[col].dtype == 'object':
                text = ' '.join(df[col].astype(str).str.lower())
                for term in security_terms:
                    if term in text:
                        keywords.append(term)
        
        return list(set(keywords))
    
    def _dataframe_to_text(self, df: pd.DataFrame) -> str:
        """Convert DataFrame chunk to searchable text"""
        # Create a text representation
        text_parts = []
        
        # Add column names
        text_parts.append(f"Columns: {', '.join(df.columns.tolist())}")
        
        # Add sample rows (limit to avoid too long)
        for idx, row in df.head(10).iterrows():
            row_text = " | ".join([f"{col}: {row[col]}" for col in df.columns if pd.notna(row[col])])
            text_parts.append(f"Row {idx}: {row_text}")
        
        # Add statistics
        numeric_cols = df.select_dtypes(include=['number']).columns
        if len(numeric_cols) > 0:
            stats = df[numeric_cols].describe()
            text_parts.append(f"Statistics: {stats.to_dict()}")
        
        return "\n".join(text_parts)
    
    def _infer_table_type(self, filename: str) -> str:
        """Infer table type from filename"""
        filename_lower = filename.lower()
        if 'request' in filename_lower:
            return 'requests'
        elif 'exception' in filename_lower:
            return 'exceptions'
        elif 'dependency' in filename_lower:
            return 'dependencies'
        elif 'trace' in filename_lower:
            return 'traces'
        elif 'diagnostic' in filename_lower:
            return 'diagnostics'
        else:
            return 'unknown'
    
    def _get_time_range(self, df: pd.DataFrame) -> str:
        """Get time range from DataFrame"""
        time_cols = [col for col in df.columns if 'Time' in col]
        if time_cols:
            time_col = time_cols[0]
            if df[time_col].notna().any():
                min_time = df[time_col].min()
                max_time = df[time_col].max()
                return f"{min_time} to {max_time}"
        return "unknown"
    
    def _index_document(self, collection: str, text: str, metadata: Dict[str, Any]):
        """Index a document in vector store"""
        try:
            embedding = self.embedding_client.embed_text(text)
            
            # Use insert_vectors method with proper format
            self.milvus_client.insert_vectors(
                collection_name=collection,
                texts=[text],
                vectors=np.array([embedding]),
                metadata=[metadata]
            )
        except Exception as e:
            logger.warning(f"Failed to index document: {e}")
    
    def retrieve_knowledge(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Retrieve log analysis knowledge"""
        return self._search_collection(
            collection=self.COLLECTIONS["knowledge"],
            query=query,
            top_k=top_k
        )
    
    def retrieve_log_data(self, query: str, top_k: int = 10) -> List[Dict[str, Any]]:
        """Retrieve actual log data"""
        return self._search_collection(
            collection=self.COLLECTIONS["log_data"],
            query=query,
            top_k=top_k
        )
    
    def _search_collection(self, collection: str, query: str, top_k: int) -> List[Dict[str, Any]]:
        """Search a collection"""
        try:
            query_embedding = self.embedding_client.embed_text(query)
            
            results = self.milvus_client.search_vectors(
                collection_name=collection,
                query_vectors=[query_embedding],
                top_k=top_k
            )
            
            return results[0] if results else []
        except Exception as e:
            logger.error(f"Search failed: {e}")
            return []
    
    def analyze_with_rag(self, question: str, use_log_data: bool = True) -> Dict[str, Any]:
        """Analyze using RAG (knowledge + log data)"""
        # Retrieve knowledge
        knowledge = self.retrieve_knowledge(question, top_k=5)
        
        # Retrieve log data if requested
        log_data = []
        if use_log_data:
            log_data = self.retrieve_log_data(question, top_k=10)
        
        # Build context
        context_parts = []
        
        context_parts.append("## Log Analysis Knowledge:")
        for doc in knowledge:
            context_parts.append(f"- {doc.get('text', '')[:200]}...")
        
        if log_data:
            context_parts.append("\n## Relevant Log Data:")
            for doc in log_data:
                context_parts.append(f"- {doc.get('text', '')[:200]}...")
        
        context = "\n".join(context_parts)
        
        # Generate answer using LLM
        prompt = f"""You are a log analysis expert. Answer the question using the provided context.

Context:
{context}

Question: {question}

Provide a detailed, actionable answer based on the context."""
        
        try:
            answer = self.llm_client.generate_text(prompt)
            return {
                "answer": answer,
                "knowledge_sources": len(knowledge),
                "log_data_sources": len(log_data),
                "context_used": context[:500] + "..."
            }
        except Exception as e:
            logger.error(f"LLM generation failed: {e}")
            return {
                "answer": "Analysis failed. Please check logs.",
                "error": str(e)
            }

