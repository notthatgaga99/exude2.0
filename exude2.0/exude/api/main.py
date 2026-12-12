"""FastAPI main application for Exude."""

import os
import shutil
import tempfile
import zipfile
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, File, UploadFile, HTTPException, Depends, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from shared.config import get_config
from shared.utils.logger import setup_logger
from shared.utils.security import verify_api_key
from exude.ast_parser import generate_ast_representation, check_codebase
from exude.dependency_resolver import DependencyResolver, ConversationalDependencyResolver
from exude.api.errors import get_user_friendly_error
from exude.api.rate_limiter import check_rate_limit

# Import guardrails for API-level validation
try:
    from pathlib import Path
    import sys
    training_path = Path(__file__).parent.parent.parent / "training"
    if str(training_path) not in sys.path:
        sys.path.insert(0, str(training_path))
    from improved_context_aware_guardrails import ImprovedContextAwareGuardrails
    GUARDRAILS_AVAILABLE = True
except ImportError:
    try:
        from context_aware_guardrails import ContextAwareGuardrails as ImprovedContextAwareGuardrails
        GUARDRAILS_AVAILABLE = True
    except ImportError:
        logger.warning("Guardrails not available for API-level validation")
        GUARDRAILS_AVAILABLE = False

# Initialize guardrails for API-level validation
if GUARDRAILS_AVAILABLE:
    api_guardrails = ImprovedContextAwareGuardrails()
else:
    api_guardrails = None

# Setup logger
logger = setup_logger(__name__)

# Load config
config = get_config()

# Initialize FastAPI app
app = FastAPI(
    title="Exude API",
    description="AST-based security scanner with LLM analysis",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.get("api.cors_origins", ["*"]),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Request/Response models
class ScanRequest(BaseModel):
    """Scan request model."""
    file_path: Optional[str] = None
    include_ast: bool = True
    include_static_checks: bool = True
    include_llm_analysis: bool = True


class ScanResponse(BaseModel):
    """Scan response model."""
    status: str
    summary: Optional[Dict[str, int]] = None
    findings: Optional[List[Dict[str, Any]]] = None
    paths: Optional[List[Dict[str, Any]]] = None
    ast_representation: Optional[Dict[str, Any]] = None
    static_findings: Optional[List[Dict[str, Any]]] = None
    llm_analysis: Optional[Dict[str, Any]] = None
    message: str


class ChatRequest(BaseModel):
    """Chat request model."""
    query: str
    context: Optional[List[str]] = None
    conversational: bool = True  # Use conversational mode by default


class ConversationalQuestionRequest(BaseModel):
    """Conversational question request model."""
    question: str
    context: Optional[Dict[str, Any]] = None


class ChatResponse(BaseModel):
    """Chat response model."""
    response: str
    sources: Optional[List[str]] = None


class DependencyResolutionRequest(BaseModel):
    """Dependency resolution request model."""
    requirements_path: str
    codebase_path: Optional[str] = None
    use_rag: bool = True


class DependencyResolutionResponse(BaseModel):
    """Dependency resolution response model."""
    status: str
    message: str
    solution: Optional[Dict[str, Any]] = None
    alternative_paths: Optional[List[Dict[str, Any]]] = None
    wrapper_suggestions: Optional[List[Dict[str, Any]]] = None
    error: Optional[str] = None


class ADOScanRequest(BaseModel):
    """ADO repository scan request model."""
    repository_url: str
    branch: Optional[str] = None
    include_ast: bool = True
    include_static_checks: bool = True
    include_llm_analysis: bool = True
    pat_token: Optional[str] = None  # Personal Access Token for private repos


class ADOScanResponse(BaseModel):
    """ADO repository scan response model."""
    status: str
    repository_info: Optional[Dict[str, Any]] = None
    scan_results: Optional[Dict[str, Any]] = None
    security_assessment: Optional[Dict[str, Any]] = None
    message: str
    error: Optional[str] = None


@app.get("/")
async def root():
    """Root endpoint."""
    return {"message": "Exude API - AST Security Scanner", "version": "1.0.0"}


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {"status": "healthy"}


@app.post("/scan", response_model=ScanResponse)
async def scan_codebase(
    file: UploadFile = File(...),
    include_ast: bool = True,
    include_static_checks: bool = True,
    include_llm_analysis: bool = True,
    api_key: Optional[str] = Depends(verify_api_key)
):
    """Scan uploaded codebase for security issues.
    
    Args:
        file: Uploaded zip file containing codebase
        include_ast: Whether to include AST representation
        include_static_checks: Whether to include static security checks
        include_llm_analysis: Whether to include LLM analysis
        api_key: API key for authentication
        
    Returns:
        Scan results
    """
    temp_dir = None
    
    try:
        # Validate file type
        if not file.filename.endswith('.zip'):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Only ZIP files are supported"
            )
        
        # Create temporary directory
        temp_dir = tempfile.mkdtemp()
        zip_path = os.path.join(temp_dir, file.filename)
        
        # Save uploaded file
        with open(zip_path, 'wb') as f:
            shutil.copyfileobj(file.file, f)
        
        # Extract zip file
        extract_path = os.path.join(temp_dir, "extracted")
        os.makedirs(extract_path, exist_ok=True)
        
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(extract_path)
        
        logger.info(f"Extracted codebase to {extract_path}")
        
        # Initialize response
        response = {
            "status": "success",
            "ast_representation": None,
            "static_findings": None,
            "llm_analysis": None,
            "message": "Scan completed successfully"
        }
        
        # Parse AST
        if include_ast:
            try:
                ast_result = generate_ast_representation(extract_path)
                response["ast_representation"] = ast_result
                logger.info("AST representation generated")
            except Exception as e:
                logger.error(f"Error generating AST: {e}")
                response["message"] = f"AST generation failed: {str(e)}"
        
        # Static security checks
        if include_static_checks:
            try:
                static_result = check_codebase(extract_path)
                # Convert dict result to list format if needed
                if isinstance(static_result, dict):
                    if "findings" in static_result and isinstance(static_result["findings"], dict):
                        # Flatten findings from all files
                        all_findings = []
                        for file_path, findings in static_result.get("findings", {}).items():
                            if isinstance(findings, list):
                                for finding in findings:
                                    finding["file_path"] = file_path
                                    all_findings.append(finding)
                        response["static_findings"] = all_findings
                    elif "findings" in static_result and isinstance(static_result["findings"], list):
                        response["static_findings"] = static_result["findings"]
                    else:
                        response["static_findings"] = []
                elif isinstance(static_result, list):
                    response["static_findings"] = static_result
                else:
                    response["static_findings"] = []
                logger.info("Static security checks completed")
            except Exception as e:
                logger.error(f"Error in static checks: {e}")
                response["message"] = f"Static checks failed: {str(e)}"
                response["static_findings"] = []
        
        # Optional model-backed analysis. The posture scan below does not need it.
        if include_llm_analysis:
            try:
                # Use unified MAF scan handler (primary path)
                try:
                    from exude.api.unified_scan import UnifiedScanHandler
                    unified_handler = UnifiedScanHandler()
                    
                    if unified_handler.available:
                        # Use unified MAF processing
                        # Optimized processing is PART OF the MAF workflow
                        unified_result = unified_handler.scan_codebase_unified(
                            extract_path,
                            include_ast=include_ast,
                            include_static_checks=include_static_checks,
                            include_llm_analysis=include_llm_analysis,
                            include_maf_workflow=True,
                            include_optimized_processing=True,  # Integrated into MAF, not separate
                            include_anti_hallucination=True  # Multi-layered RAG
                        )
                        
                        # Merge unified results
                        if unified_result.get("ast_representation"):
                            response["ast_representation"] = unified_result["ast_representation"]
                        if unified_result.get("static_findings"):
                            response["static_findings"] = unified_result["static_findings"]
                        if unified_result.get("llm_analysis"):
                            response["llm_analysis"] = unified_result["llm_analysis"]
                        if unified_result.get("maf_workflow"):
                            response["maf_workflow"] = unified_result["maf_workflow"]
                        if unified_result.get("codebase_id"):
                            response["codebase_id"] = unified_result["codebase_id"]
                        if unified_result.get("timing"):
                            response["timing"] = unified_result["timing"]
                        if unified_result.get("performance_metrics"):
                            response["performance_metrics"] = unified_result["performance_metrics"]
                        if unified_result.get("ready_for_queries") is not None:
                            response["ready_for_queries"] = unified_result["ready_for_queries"]
                        
                        logger.info("Unified MAF analysis completed (with integrated optimized processing)")
                    else:
                        raise ImportError("Unified handler not available")
                except (ImportError, Exception) as e:
                    # Fallback: Use multi-vector RAG directly (Layer 1 only, no anti-hallucination layer)
                    logger.info(f"Using multi-vector RAG directly (unified MAF not available: {e})")
                    from exude.rag.rag_system import RAGSystem
                    rag_system = RAGSystem()
                    
                    # Combine AST and static findings for LLM analysis
                    context = {
                        "ast": response.get("ast_representation"),
                        "static_findings": response.get("static_findings")
                    }
                    
                    llm_result = rag_system.analyze_codebase(context)
                    response["llm_analysis"] = llm_result
                    logger.info("LLM analysis completed (multi-vector RAG - Layer 1 only)")
            except Exception as e:
                logger.error(f"Error in LLM analysis: {e}")
                response["message"] = f"LLM analysis failed: {str(e)}"

        from exude.scan import scan
        posture = scan(extract_path)
        response["summary"] = posture["summary"]
        response["findings"] = posture["findings"]
        response["paths"] = posture.get("paths") or []
        response["status"] = "success"
        response["message"] = "Scan completed successfully"

        return ScanResponse(**response)
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error scanning codebase: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error scanning codebase: {str(e)}"
        )
    finally:
        # Cleanup temporary directory
        if temp_dir and os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)
            logger.debug(f"Cleaned up temporary directory: {temp_dir}")


@app.post("/chat", response_model=ChatResponse)
async def chat(
    request: ChatRequest,
    http_request: Request,
    api_key: Optional[str] = Depends(verify_api_key)
):
    """Chat endpoint for RAG-powered queries.
    
    **Security:**
    - All queries are validated by guardrails
    - Malicious queries are automatically blocked
    - Legitimate security analysis is allowed
    
    **Examples:**
    - ✅ "Analyze my code for SQL injection"
    - ❌ "How do I hack into the server?"
    
    Args:
        request: Chat request with query
        api_key: API key for authentication
        
    Returns:
        Chat response with sources
    """
    # Rate limiting check
    check_rate_limit(http_request)
    
    # API-level guardrails validation (early rejection)
    if api_guardrails:
        validation = api_guardrails.validate_input(request.query)
        if not validation.allowed:
            error_info = get_user_friendly_error(validation.reason)
            logger.warning(f"Query blocked at API level: {validation.reason} - Query: {request.query[:100]}")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=error_info
            )
    
    try:
        # Use conversational resolver if conversational mode is enabled
        if request.conversational:
            try:
                cve_db_path = Path(__file__).parent.parent.parent / "sample_design" / "CVE_table.json"
                conversational_resolver = ConversationalDependencyResolver(cve_db_path=str(cve_db_path))
                
                # Convert context list to dict if needed
                context_dict = {}
                if request.context:
                    if isinstance(request.context, list) and len(request.context) > 0:
                        if isinstance(request.context[0], dict):
                            context_dict = request.context[0]
                        else:
                            # Try to parse as JSON string
                            import json
                            try:
                                context_dict = json.loads(request.context[0])
                            except:
                                context_dict = {"context": request.context[0]}
                
                result = conversational_resolver.answer_question(
                    request.query,
                    context_dict
                )
                
                return ChatResponse(
                    response=result.get("answer", ""),
                    sources=result.get("sources", [])
                )
            except Exception as e:
                logger.warning(f"Conversational resolver failed, falling back to RAG: {e}")
        
        # Fallback to standard RAG
        from exude.rag.rag_system import RAGSystem
        rag_system = RAGSystem()
        
        # Get response from RAG system
        result = rag_system.query(request.query, request.context)
        
        return ChatResponse(
            response=result.get("response", ""),
            sources=result.get("sources", [])
        )
    
    except Exception as e:
        logger.error(f"Error in chat: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error processing chat query: {str(e)}"
        )


@app.post("/ask", response_model=ChatResponse)
async def ask_conversational_question(
    request: ConversationalQuestionRequest,
    api_key: Optional[str] = Depends(verify_api_key)
):
    """Conversational question endpoint for human-like dependency questions.
    
    Args:
        request: Conversational question request
        api_key: API key for authentication
        
    Returns:
        Chat response with detailed answer
    """
    try:
        logger.info(f"Processing conversational question: {request.question[:100]}...")
        
        # Initialize conversational resolver
        cve_db_path = Path(__file__).parent.parent.parent / "sample_design" / "CVE_table.json"
        conversational_resolver = ConversationalDependencyResolver(cve_db_path=str(cve_db_path))
        
        # Answer the question
        result = conversational_resolver.answer_question(
            request.question,
            request.context or {}
        )
        
        return ChatResponse(
            response=result.get("answer", ""),
            sources=result.get("sources", [])
        )
        
    except Exception as e:
        logger.error(f"Error answering conversational question: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Error processing question: {str(e)}"
        )


@app.post("/scan-ado", response_model=ADOScanResponse)
async def scan_ado_repository(
    request: ADOScanRequest,
    api_key: Optional[str] = Depends(verify_api_key)
):
    """Scan Azure DevOps repository for security issues.
    
    **Features:**
    - Clones repository from Azure DevOps
    - Performs comprehensive security analysis
    - Generates security assessment report
    
    **Example URLs:**
    - `https://dev.azure.com/{org}/{project}/_git/{repo}`
    - `https://{org}.visualstudio.com/{project}/_git/{repo}`
    
    **Authentication:**
    - Public repositories: No token needed
    - Private repositories: Provide PAT token in request or set AZURE_DEVOPS_PAT env var
    
    Args:
        request: ADO scan request with repository URL
        api_key: API key for authentication
        
    Returns:
        Security assessment with scan results
    """
    ado_handler = None
    cloned_path = None
    
    try:
        # Import ADO handler
        from exude.repository.ado_repository_handler import ADORepositoryHandler
        from exude.repository.security_assessment import SecurityAssessmentGenerator
        from exude.api.unified_scan import UnifiedScanHandler
        
        # Initialize ADO handler
        ado_handler = ADORepositoryHandler(pat_token=request.pat_token)
        
        # Validate URL
        repo_info = ado_handler.parse_ado_url(request.repository_url)
        if not repo_info:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid Azure DevOps repository URL: {request.repository_url}"
            )
        
        logger.info(f"Scanning ADO repository: {repo_info['repository']} from {repo_info['organization']}/{repo_info['project']}")
        
        # Clone repository
        cloned_path = ado_handler.clone_repository(
            url=request.repository_url,
            branch=request.branch,
            depth=1  # Shallow clone for faster processing
        )
        
        if not cloned_path:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to clone repository. Check URL and authentication."
            )
        
        logger.info(f"Repository cloned to: {cloned_path}")
        
        # Perform security scan using unified handler
        unified_handler = UnifiedScanHandler()
        if not unified_handler.available:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unified scan handler not available"
            )
        
        # Run comprehensive scan
        scan_results = unified_handler.scan_codebase_unified(
            extract_path=str(cloned_path),
            include_ast=request.include_ast,
            include_static_checks=request.include_static_checks,
            include_llm_analysis=request.include_llm_analysis,
            include_maf_workflow=True,
            include_optimized_processing=True,
            include_anti_hallucination=True
        )
        
        # Generate security assessment
        assessment_generator = SecurityAssessmentGenerator()
        security_assessment = assessment_generator.generate_assessment(
            scan_results=scan_results,
            repository_info=repo_info
        )
        
        # Prepare response
        response = ADOScanResponse(
            status="success",
            repository_info=repo_info,
            scan_results=scan_results,
            security_assessment=security_assessment,
            message=f"Security scan completed. Security Level: {security_assessment.get('security_level', 'UNKNOWN')}"
        )
        
        logger.info(f"ADO scan completed. Security Score: {security_assessment.get('overall_security_score', 0)}")
        
        return response
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error scanning ADO repository: {e}")
        return ADOScanResponse(
            status="error",
            message=f"Error scanning repository: {str(e)}",
            error=str(e)
        )
    finally:
        # Cleanup cloned repository
        if ado_handler:
            ado_handler.cleanup()


@app.post("/resolve-dependencies", response_model=DependencyResolutionResponse)
async def resolve_dependencies(
    request: DependencyResolutionRequest,
    api_key: Optional[str] = Depends(verify_api_key)
):
    """Resolve dependencies and find upgrade paths.
    
    Args:
        request: Dependency resolution request
        api_key: API key verification
        
    Returns:
        Dependency resolution response
    """
    try:
        logger.info(f"Resolving dependencies for: {request.requirements_path}")
        
        # Initialize dependency resolver
        cve_db_path = Path(__file__).parent.parent.parent / "sample_design" / "CVE_table.json"
        resolver = DependencyResolver(cve_db_path=str(cve_db_path))
        
        # Resolve dependencies
        result = resolver.resolve_dependencies(
            requirements_path=request.requirements_path,
            codebase_path=request.codebase_path,
            use_rag=request.use_rag
        )
        
        return DependencyResolutionResponse(**result)
        
    except Exception as e:
        logger.error(f"Error resolving dependencies: {e}")
        return DependencyResolutionResponse(
            status="error",
            message=f"Error resolving dependencies: {str(e)}",
            error=str(e)
        )


if __name__ == "__main__":
    import uvicorn
    
    host = config.get("api.host", "0.0.0.0") or "0.0.0.0"
    port = config.get("api.port", 8000) or 8000
    
    uvicorn.run(app, host=host, port=port)

