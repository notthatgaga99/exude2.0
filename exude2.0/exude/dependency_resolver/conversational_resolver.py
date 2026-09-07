"""Conversational dependency resolver for human-like questions."""

import logging
from typing import Dict, List, Any, Optional
from .dependency_resolver import DependencyResolver
from .pypi_client import PyPIClient
from .cve_parser import CVEParser
from exude.rag.rag_system import RAGSystem
from exude.rag.conversational_prompts import ConversationalPrompts

logger = logging.getLogger(__name__)


class ConversationalDependencyResolver:
    """Handles conversational, human-like dependency questions."""
    
    def __init__(self, cve_db_path: str = None):
        """Initialize conversational resolver.
        
        Args:
            cve_db_path: Path to CVE database JSON file
        """
        self.resolver = DependencyResolver(cve_db_path)
        self.pypi_client = PyPIClient()
        self.cve_parser = CVEParser(cve_db_path)
        self.rag_system = None
        self.prompts = ConversationalPrompts()
    
    def answer_question(self, question: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Answer a conversational dependency question.
        
        Args:
            question: User's question (human-like, conversational)
            context: Optional context dictionary
            
        Returns:
            Response dictionary with answer and analysis
        """
        try:
            # Initialize RAG if needed (lazy initialization)
            if not self.rag_system:
                try:
                    self.rag_system = RAGSystem()
                except Exception as e:
                    logger.warning(f"RAG system not available: {e}. Prompt generation will still work.")
                    self.rag_system = None
            
            # Detect question type and build appropriate prompt
            question_type = self._detect_question_type(question)
            
            # Build conversational prompt based on question type
            if question_type == "minimal_changes":
                prompt = self._build_minimal_changes_prompt(context)
            elif question_type == "core_component_risk":
                prompt = self._build_core_component_risk_prompt(question, context)
            elif question_type == "dependency_conflict":
                prompt = self._build_dependency_conflict_prompt(question, context)
            elif question_type == "upgrade_path":
                prompt = self._build_upgrade_path_prompt(question, context)
            else:
                # General question
                prompt = self.prompts.general_question_prompt(question, context or {})
            
            # Query RAG system (if available)
            if self.rag_system:
                result = self.rag_system.query(prompt, context=[])
            else:
                # Return prompt for manual testing
                result = {
                    "response": f"[RAG system not available. Generated prompt:\n\n{prompt}]",
                    "sources": []
                }
            
            return {
                "answer": result.get("response", ""),
                "sources": result.get("sources", []),
                "question_type": question_type,
                "prompt_used": prompt
            }
            
        except Exception as e:
            logger.error(f"Error answering question: {e}")
            return {
                "answer": f"I encountered an error while processing your question: {str(e)}. Please try rephrasing or providing more context.",
                "error": str(e)
            }
    
    def _detect_question_type(self, question: str) -> str:
        """Detect the type of question being asked.
        
        Args:
            question: User's question
            
        Returns:
            Question type string
        """
        question_lower = question.lower()
        
        # Check for minimal changes (highest priority)
        if any(phrase in question_lower for phrase in ["minimal", "minimum", "least changes", "smallest", "fewest"]):
            return "minimal_changes"
        
        # Check for dependency conflicts (check before core component)
        conflict_phrases = [
            "can't upgrade", "can't reduce", "can't downgrade", "can't update",
            "impossible", "stuck", "dependency hell", "conflict",
            "version.*needs.*but.*have.*can't", "can't.*because.*last compatible"
        ]
        if any(phrase in question_lower for phrase in conflict_phrases):
            return "dependency_conflict"
        
        # Check for core component risk
        if any(phrase in question_lower for phrase in ["core component", "critical component", "can i risk", "risky", "afraid", "worried"]):
            return "core_component_risk"
        
        # Check for upgrade path
        if any(phrase in question_lower for phrase in ["upgrade path", "how to upgrade", "how should i upgrade", "best path", "upgrade strategy"]):
            return "upgrade_path"
        
        # Default to general
        return "general"
    
    def _build_minimal_changes_prompt(self, context: Dict[str, Any]) -> str:
        """Build prompt for minimal changes question."""
        vulnerabilities = context.get("vulnerabilities", {})
        packages = context.get("packages", {})
        return self.prompts.minimal_changes_prompt(vulnerabilities, packages)
    
    def _build_core_component_risk_prompt(self, question: str, context: Dict[str, Any]) -> str:
        """Build prompt for core component risk question."""
        # Extract package info from question/context
        package_name = context.get("package_name", "the package")
        target_version = context.get("target_version", "the new version")
        vulnerabilities = context.get("vulnerabilities", [])
        dependencies = context.get("dependencies", {})
        
        return self.prompts.core_component_risk_prompt(
            package_name, target_version, vulnerabilities, dependencies
        )
    
    def _build_dependency_conflict_prompt(self, question: str, context: Dict[str, Any]) -> str:
        """Build prompt for dependency conflict question."""
        # Extract conflict details from question/context
        lib_a = context.get("lib_a", "library A")
        lib_a_current = context.get("lib_a_current", "current version")
        lib_a_target = context.get("lib_a_target", "target version")
        lib_b = context.get("lib_b", "library B")
        lib_b_version = context.get("lib_b_version", "current version")
        lib_b_min_compatible = context.get("lib_b_min_compatible", "minimum version")
        lib_a_needed = context.get("lib_a_needed", "required version")
        
        return self.prompts.complex_dependency_conflict_prompt(
            lib_a, lib_a_current, lib_a_target,
            lib_b, lib_b_version, lib_b_min_compatible, lib_a_needed
        )
    
    def _build_upgrade_path_prompt(self, question: str, context: Dict[str, Any]) -> str:
        """Build prompt for upgrade path question."""
        current_state = context.get("current_state", {})
        constraints = context.get("constraints", {})
        
        return self.prompts.upgrade_path_question_prompt(
            question, current_state, constraints
        )

