"""
Optimized Scan Endpoint

Fast codebase processing with:
- Parallel AST parsing
- Incremental indexing
- Anti-hallucination RAG
- Performance metrics
"""

import os
import time
import logging
from pathlib import Path
from typing import Dict, Any, Optional
from fastapi import HTTPException, status

logger = logging.getLogger(__name__)


class OptimizedScanHandler:
    """Optimized scan handler with performance optimizations."""
    
    def __init__(self):
        """Initialize optimized scan handler."""
        try:
            from exude.processor.optimized_codebase_processor import OptimizedCodebaseProcessor
            from exude.rag.anti_hallucination_rag import AntiHallucinationRAG
            from exude.rag.rag_system import RAGSystem
            
            self.processor = OptimizedCodebaseProcessor(max_workers=4)
            self.rag_system = RAGSystem()
            self.anti_hallucination_rag = AntiHallucinationRAG(self.rag_system)
            self.available = True
        except ImportError as e:
            logger.warning(f"Optimized components not available: {e}")
            self.available = False
    
    def scan_codebase_optimized(
        self,
        extract_path: str,
        include_ast: bool = True,
        include_static_checks: bool = True,
        include_llm_analysis: bool = True
    ) -> Dict[str, Any]:
        """Scan codebase with optimizations.
        
        Args:
            extract_path: Path to extracted codebase
            include_ast: Whether to include AST
            include_static_checks: Whether to include static checks
            include_llm_analysis: Whether to include LLM analysis
            
        Returns:
            Scan results with timing and metrics
        """
        if not self.available:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Optimized scan components not available"
            )
        
        start_time = time.time()
        codebase_path = Path(extract_path)
        
        response = {
            "status": "success",
            "ast_representation": None,
            "static_findings": None,
            "llm_analysis": None,
            "codebase_id": None,
            "timing": {},
            "performance_metrics": {},
            "message": "Scan completed successfully"
        }
        
        # Step 1: Fast parallel processing
        if include_ast:
            try:
                process_start = time.time()
                processing_result = self.processor.process_codebase(
                    codebase_path,
                    incremental=True
                )
                process_time = time.time() - process_start
                
                response["codebase_id"] = processing_result["codebase_id"]
                response["ast_representation"] = {
                    "nodes": processing_result.get("ast_nodes", 0),
                    "files_processed": processing_result["files_processed"]
                }
                response["timing"]["processing_seconds"] = process_time
                response["performance_metrics"] = processing_result["timing"]
                
                logger.info(f"Processing completed in {process_time:.2f}s")
            except Exception as e:
                logger.error(f"Error in optimized processing: {e}")
                response["message"] = f"Processing failed: {str(e)}"
        
        # Step 2: Static checks (can be parallelized)
        if include_static_checks:
            try:
                from exude.ast_parser import check_codebase
                
                static_start = time.time()
                static_result = check_codebase(extract_path)
                static_time = time.time() - static_start
                
                # Format static findings
                if isinstance(static_result, dict):
                    if "findings" in static_result:
                        findings = static_result["findings"]
                        if isinstance(findings, dict):
                            all_findings = []
                            for file_path, file_findings in findings.items():
                                if isinstance(file_findings, list):
                                    for finding in file_findings:
                                        finding["file_path"] = file_path
                                        all_findings.append(finding)
                            response["static_findings"] = all_findings
                        else:
                            response["static_findings"] = findings
                    else:
                        response["static_findings"] = []
                else:
                    response["static_findings"] = static_result if isinstance(static_result, list) else []
                
                response["timing"]["static_checks_seconds"] = static_time
                logger.info(f"Static checks completed in {static_time:.2f}s")
            except Exception as e:
                logger.error(f"Error in static checks: {e}")
                response["static_findings"] = []
        
        # Step 3: LLM analysis with anti-hallucination
        if include_llm_analysis and response.get("codebase_id"):
            try:
                llm_start = time.time()
                
                # Use anti-hallucination RAG for analysis
                codebase_id = response["codebase_id"]
                
                # Create analysis query
                analysis_query = "Analyze this codebase for security vulnerabilities. Provide specific file paths and line numbers."
                
                llm_result = self.anti_hallucination_rag.query_codebase(
                    query=analysis_query,
                    codebase_id=codebase_id,
                    top_k=10
                )
                
                llm_time = time.time() - llm_start
                
                response["llm_analysis"] = {
                    "analysis": llm_result.get("response", ""),
                    "citations": llm_result.get("citations", []),
                    "confidence": llm_result.get("confidence", 0),
                    "verified": llm_result.get("verification", {}).get("all_claims_grounded", False),
                    "source_chunks": llm_result.get("source_chunks", 0)
                }
                response["timing"]["llm_analysis_seconds"] = llm_time
                
                logger.info(f"LLM analysis completed in {llm_time:.2f}s (confidence: {llm_result.get('confidence', 0):.1%})")
            except Exception as e:
                logger.error(f"Error in LLM analysis: {e}")
                response["llm_analysis"] = {"error": str(e)}
        
        total_time = time.time() - start_time
        response["timing"]["total_seconds"] = total_time
        response["ready_for_queries"] = response.get("codebase_id") is not None
        
        return response
