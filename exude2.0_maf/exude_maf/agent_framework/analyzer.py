"""
Main Analyzer for Exude2.0 MAF

This is the main entry point for Exude2.0 MAF using Microsoft Agent Framework.
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path

from .workflow import ExudeMAFWorkflow

# Use shared config from exude2.0
import sys
from pathlib import Path
exude2_path = Path(__file__).parent.parent.parent.parent / "exude2.0"
sys.path.insert(0, str(exude2_path))
from shared.config import get_config

logger = logging.getLogger(__name__)


class ExudeMAFAnalyzer:
    """
    Main analyzer for Exude2.0 MAF using Microsoft Agent Framework
    
    This class provides the main interface for security analysis using
    graph-based workflows and multi-agent collaboration.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize Exude2.0 MAF analyzer"""
        self.config = config or get_config()
        self.workflow = ExudeMAFWorkflow()
        
        logger.info("Exude2.0 MAF Analyzer initialized")
    
    def analyze_codebase(
        self,
        codebase_path: str,
        codebase_id: Optional[str] = None,
        requirements_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Analyze codebase using Microsoft Agent Framework workflow
        
        Args:
            codebase_path: Path to codebase to analyze
            codebase_id: Optional unique identifier for codebase
            requirements_path: Optional path to requirements file
            
        Returns:
            Complete analysis results with agent collaboration
        """
        if codebase_id is None:
            codebase_id = Path(codebase_path).name
        
        logger.info(f"Analyzing codebase: {codebase_path} (ID: {codebase_id})")
        
        # Run workflow
        result = self.workflow.run(codebase_path, requirements_path)
        
        # Add codebase metadata
        result["codebase_id"] = codebase_id
        result["codebase_path"] = codebase_path
        
        logger.info(f"Analysis complete for {codebase_id}")
        
        return result
    
    def analyze_multiple_codebases(
        self,
        codebase_paths: List[str],
        requirements_paths: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Analyze multiple codebases in parallel
        
        Args:
            codebase_paths: List of codebase paths
            requirements_paths: Optional list of requirements paths
            
        Returns:
            Results for all codebases
        """
        results = {}
        
        for i, codebase_path in enumerate(codebase_paths):
            requirements_path = requirements_paths[i] if requirements_paths and i < len(requirements_paths) else None
            result = self.analyze_codebase(codebase_path, requirements_path=requirements_path)
            results[codebase_path] = result
        
        return {
            "status": "success",
            "codebases_analyzed": len(codebase_paths),
            "results": results
        }

