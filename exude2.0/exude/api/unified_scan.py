"""
Unified Scan Endpoint - Integrates MAF with all features

Combines:
- Microsoft Agent Framework orchestration
- Optimized processing (INTEGRATED into MAF workflow, not separate)
- Multi-layered RAG (Layer 1: Multi-Vector, Layer 2: Anti-Hallucination)
- Guardrails
- Rate limiting
"""

import os
import time
import logging
from pathlib import Path
from typing import Dict, Any, Optional
from fastapi import HTTPException, status

logger = logging.getLogger(__name__)


class UnifiedScanHandler:
    """Unified scan handler with all features integrated"""
    
    def __init__(self):
        """Initialize unified scan handler"""
        try:
            from exude.agent_framework.unified_maf_analyzer import UnifiedMAFAnalyzer
            
            self.analyzer = UnifiedMAFAnalyzer()
            self.available = True
            logger.info("Unified MAF analyzer initialized")
        except ImportError as e:
            logger.warning(f"Unified MAF analyzer not available: {e}")
            self.available = False
            self.analyzer = None
    
    def scan_codebase_unified(
        self,
        extract_path: str,
        include_ast: bool = True,
        include_static_checks: bool = True,
        include_llm_analysis: bool = True,
        include_maf_workflow: bool = True,
        include_optimized_processing: bool = True,  # Integrated into MAF workflow
        include_anti_hallucination: bool = True  # Layer 2 of multi-layered RAG
    ) -> Dict[str, Any]:
        """
        Scan codebase with unified MAF workflow
        
        Args:
            extract_path: Path to extracted codebase
            include_ast: Include AST analysis
            include_static_checks: Include static checks
            include_llm_analysis: Include LLM analysis
            include_maf_workflow: Use MAF workflow
            include_optimized_processing: Use optimized processing
            include_anti_hallucination: Use anti-hallucination RAG
            
        Returns:
            Complete scan results
        """
        if not self.available:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unified MAF analyzer not available"
            )
        
        start_time = time.time()
        codebase_path = Path(extract_path)
        
        response = {
            "status": "success",
            "ast_representation": None,
            "static_findings": None,
            "llm_analysis": None,
            "maf_workflow": None,
            "codebase_id": None,
            "timing": {},
            "performance_metrics": {},
            "message": "Scan completed successfully"
        }
        
        # Generate codebase ID
        codebase_id = f"codebase_{int(time.time())}"
        
        # Unified Analysis
        try:
            analysis_start = time.time()
            
            # Find requirements file if exists
            requirements_path = None
            for req_file in ["requirements.txt", "requirements-dev.txt", "pyproject.toml"]:
                req_path = codebase_path / req_file
                if req_path.exists():
                    requirements_path = str(req_path)
                    break
            
            # Run unified analysis
            analysis_result = self.analyzer.analyze_codebase(
                codebase_path=str(codebase_path),
                codebase_id=codebase_id,
                requirements_path=requirements_path,
                include_optimized_processing=include_optimized_processing,
                include_anti_hallucination=include_anti_hallucination
            )
            
            analysis_time = time.time() - analysis_start
            
            # Extract results
            response["codebase_id"] = codebase_id
            response["timing"] = analysis_result.get("timing", {})
            response["performance_metrics"] = analysis_result.get("performance_metrics", {})
            
            # MAF Workflow Results
            if include_maf_workflow and "workflow_results" in analysis_result:
                workflow_results = analysis_result["workflow_results"]
                response["maf_workflow"] = workflow_results
                
                # Extract AST from workflow
                if include_ast and "code_security" in workflow_results:
                    code_security = workflow_results["code_security"]
                    if "parse_ast" in code_security.get("tool_results", {}):
                        ast_result = code_security["tool_results"]["parse_ast"]
                        if ast_result.get("status") == "success":
                            response["ast_representation"] = {
                                "functions": ast_result.get("functions", []),
                                "classes": ast_result.get("classes", []),
                                "imports": ast_result.get("imports", []),
                                "file_count": ast_result.get("file_count", 0)
                            }
                
                # Extract static findings
                if include_static_checks and "code_security" in workflow_results:
                    code_security = workflow_results["code_security"]
                    if "detect_vulnerabilities" in code_security.get("tool_results", {}):
                        vuln_result = code_security["tool_results"]["detect_vulnerabilities"]
                        if vuln_result.get("status") == "success":
                            response["static_findings"] = vuln_result.get("vulnerabilities", [])
            
            # LLM Analysis (Anti-Hallucination RAG)
            if include_llm_analysis and "rag_analysis" in analysis_result:
                rag_analysis = analysis_result["rag_analysis"]
                response["llm_analysis"] = {
                    "analysis": rag_analysis.get("analysis", ""),
                    "citations": rag_analysis.get("citations", []),
                    "confidence": rag_analysis.get("confidence", 0),
                    "verified": rag_analysis.get("verified", False),
                    "source_chunks": rag_analysis.get("source_chunks", 0)
                }
            
            response["ready_for_queries"] = analysis_result.get("ready_for_queries", False)
            
            logger.info(f"Unified analysis completed in {analysis_time:.2f}s")
            
        except Exception as e:
            logger.error(f"Unified analysis failed: {e}")
            response["message"] = f"Analysis failed: {str(e)}"
            response["error"] = str(e)
        
        total_time = time.time() - start_time
        response["timing"]["total_seconds"] = total_time
        
        return response
