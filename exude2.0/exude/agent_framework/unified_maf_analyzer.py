"""
Unified MAF Analyzer - Integrates all Exude2.0 components with Microsoft Agent Framework

This is the unified version that combines:
- Microsoft Agent Framework orchestration
- All existing Exude2.0 components
- Guardrails and security
- Performance optimizations
- Anti-hallucination RAG
"""

import logging
import time
from typing import Dict, List, Any, Optional
from pathlib import Path

from shared.config import get_config
from shared.llm.llm_client import get_llm_client, LLMClient
from exude.agent_framework.agents import (
    CodeSecurityAgent,
    ExploitabilityGraderAgent,
    DependencyResolverAgent,
    FusionAgent
)
from exude.agent_framework.workflow import UnifiedMAFWorkflow
from exude.processor.optimized_codebase_processor import OptimizedCodebaseProcessor
from exude.rag.anti_hallucination_rag import AntiHallucinationRAG
from exude.rag.rag_system import RAGSystem
from exude.network.connection_extractor import NetworkConnectionExtractor, NetworkConnectionGraphStore
from shared.graph_db import get_neo4j_client

logger = logging.getLogger(__name__)


class UnifiedMAFAnalyzer:
    """
    Unified MAF Analyzer - Complete integration of all Exude2.0 features
    
    Features:
    - Microsoft Agent Framework orchestration
    - Optimized codebase processing (parallel, incremental)
    - Anti-hallucination RAG with citations
    - Guardrails and security
    - Performance metrics
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize unified analyzer"""
        self.config = config or get_config()
        
        # Initialize components
        self.llm_client = get_llm_client(self.config)
        self.processor = OptimizedCodebaseProcessor(max_workers=4)
        self.rag_system = RAGSystem(self.config)
        self.anti_hallucination_rag = AntiHallucinationRAG(self.rag_system)
        
        # Initialize workflow
        self.workflow = UnifiedMAFWorkflow(config=self.config)
        
        logger.info("Unified MAF Analyzer initialized")
    
    def analyze_codebase(
        self,
        codebase_path: str,
        codebase_id: Optional[str] = None,
        requirements_path: Optional[str] = None,
        include_optimized_processing: bool = True,
        include_anti_hallucination: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze codebase using unified MAF workflow
        
        Args:
            codebase_path: Path to codebase
            codebase_id: Optional codebase ID
            requirements_path: Optional requirements file
            include_optimized_processing: Use optimized parallel processing
            include_anti_hallucination: Use anti-hallucination RAG
            
        Returns:
            Complete analysis with all features
        """
        start_time = time.time()
        
        if codebase_id is None:
            codebase_id = Path(codebase_path).name
        
        logger.info(f"Starting unified analysis: {codebase_path} (ID: {codebase_id})")
        
        result = {
            "codebase_id": codebase_id,
            "codebase_path": codebase_path,
            "timing": {},
            "performance_metrics": {},
            "workflow_results": {},
            "status": "success"
        }
        
        # Step 1: MAF Workflow Analysis (with optimized processing integrated)
        # Optimized processing is PART OF the MAF workflow, not separate
        try:
            workflow_start = time.time()
            
            # Pre-process codebase with optimized processor (integrated into workflow)
            if include_optimized_processing:
                process_start = time.time()
                processing_result = self.processor.process_codebase(
                    Path(codebase_path),
                    codebase_id=codebase_id,
                    incremental=True
                )
                process_time = time.time() - process_start
                
                result["processing"] = processing_result
                result["timing"]["processing_seconds"] = process_time
                result["performance_metrics"] = processing_result.get("timing", {})
                result["ready_for_queries"] = processing_result.get("ready_for_queries", False)
                
                logger.info(f"Optimized processing completed in {process_time:.2f}s (integrated into MAF workflow)")
            
            # Run MAF workflow (uses optimized processing results)
            workflow_result = self.workflow.run(
                codebase_path=codebase_path,
                requirements_path=requirements_path,
                codebase_id=codebase_id
            )
            workflow_time = time.time() - workflow_start
            
            result["workflow_results"] = workflow_result
            result["timing"]["workflow_seconds"] = workflow_time
            
            logger.info(f"MAF workflow completed in {workflow_time:.2f}s")
        except Exception as e:
            logger.error(f"MAF workflow failed: {e}")
            result["workflow_results"] = {"error": str(e)}
        
        # Step 1.5: Extract and store network connections (URLs, DB connections, API endpoints)
        try:
            network_start = time.time()
            
            # Extract network connections from codebase
            codebase_path_obj = Path(codebase_path)
            all_connections = []
            
            # Walk through codebase and extract connections
            for file_path in codebase_path_obj.rglob('*.py'):
                try:
                    connections = self.connection_extractor.extract_from_file(file_path)
                    all_connections.extend(connections)
                except Exception as e:
                    logger.debug(f"Error extracting connections from {file_path}: {e}")
            
            # Store connections in Neo4j
            if all_connections:
                stored = self.connection_store.store_connections(
                    connections=all_connections,
                    codebase_id=codebase_id
                )
                
                result["network_connections"] = {
                    "total_connections": len(all_connections),
                    "urls": stored["urls"],
                    "databases": stored["databases"],
                    "api_endpoints": stored["api_endpoints"],
                    "internet_connections": stored["internet_connections"],
                    "intranet_connections": stored["intranet_connections"],
                    "connections": all_connections[:50]  # Include first 50 for preview
                }
                
                network_time = time.time() - network_start
                result["timing"]["network_extraction_seconds"] = network_time
                
                logger.info(
                    f"Extracted {len(all_connections)} network connections "
                    f"({stored['internet_connections']} internet, {stored['intranet_connections']} intranet) "
                    f"in {network_time:.2f}s"
                )
            else:
                result["network_connections"] = {
                    "total_connections": 0,
                    "message": "No network connections found"
                }
                
        except Exception as e:
            logger.warning(f"Network connection extraction failed: {e}")
            result["network_connections"] = {"error": str(e)}
        
        # Step 2: Multi-Layered RAG Analysis (if enabled)
        # RAG Architecture:
        # Layer 1: Multi-RAG System (base) - Multiple RAG systems with multiple knowledge bases:
        #   - Exude RAG System: CVE, dependency, lib_function, software_graph collections
        #   - Log RAG System: log_analysis_knowledge, log_data_entries collections
        #   - Multi-Source RAG System: OSV, NVD, GitHub, OWASP APIs
        #   - Neo4j Graph: AST, data flows
        # Layer 2: Anti-Hallucination RAG (on top) - Adds grounding, citations, verification
        if include_anti_hallucination and result.get("ready_for_queries"):
            try:
                rag_start = time.time()
                
                # Use anti-hallucination RAG (which uses multi-vector RAG underneath)
                # This is a LAYER on top of the multi-vector RAG system
                analysis_query = "Analyze this codebase for security vulnerabilities. Provide specific file paths and line numbers with citations."
                
                rag_result = self.anti_hallucination_rag.query_codebase(
                    query=analysis_query,
                    codebase_id=codebase_id,
                    top_k=10
                )
                
                rag_time = time.time() - rag_start
                
                result["rag_analysis"] = {
                    "analysis": rag_result.get("response", ""),
                    "citations": rag_result.get("citations", []),
                    "confidence": rag_result.get("confidence", 0),
                    "verified": rag_result.get("verification", {}).get("all_claims_grounded", False),
                    "source_chunks": rag_result.get("source_chunks", 0),
                    "rag_layers": {
                        "layer_1": "Multi-RAG System (Exude RAG: CVE/dependency/lib_function, Log RAG: log knowledge/data, Multi-Source RAG: OSV/NVD/GitHub/OWASP, Neo4j: AST/data flows)",
                        "layer_2": "Anti-Hallucination RAG (grounding, citations, verification)"
                    }
                }
                result["timing"]["rag_analysis_seconds"] = rag_time
                
                logger.info(f"Multi-layered RAG analysis completed in {rag_time:.2f}s (confidence: {rag_result.get('confidence', 0):.1%})")
            except Exception as e:
                logger.error(f"RAG analysis failed: {e}")
                result["rag_analysis"] = {"error": str(e)}
        
        # Calculate total time
        total_time = time.time() - start_time
        result["timing"]["total_seconds"] = total_time
        
        logger.info(f"Unified analysis complete in {total_time:.2f}s")
        
        return result
    
    def query_codebase(
        self,
        query: str,
        codebase_id: str,
        use_anti_hallucination: bool = True
    ) -> Dict[str, Any]:
        """
        Query codebase with anti-hallucination RAG
        
        Args:
            query: User query
            codebase_id: Codebase ID
            use_anti_hallucination: Use anti-hallucination RAG
            
        Returns:
            Response with citations and verification
        """
        if use_anti_hallucination:
            # Use anti-hallucination RAG (Layer 2) which uses multi-RAG system (Layer 1) underneath
            # Layer 1 includes: Exude RAG (CVE/dependency/lib_function), Log RAG, Multi-Source RAG, Neo4j
            return self.anti_hallucination_rag.query_codebase(
                query=query,
                codebase_id=codebase_id,
                top_k=5
            )
        else:
            # Use Exude RAG System directly (Layer 1, Exude RAG only)
            # This searches: CVE, dependency, lib_function, software_graph collections
            # Note: Log RAG and Multi-Source RAG are separate systems
            return self.rag_system.query(query)
