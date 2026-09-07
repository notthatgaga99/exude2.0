"""Integrated Security Analyzer with Continuous Learning.

DESIGN DECISION: Integrates continuous learning system with security analysis
to learn from every vulnerability assessment and improve over time.
"""

import logging
from typing import Dict, List, Any, Optional
from pathlib import Path

from exude.ast_parser.ast_parser import ASTParser
from holistic_security.data_flow_analyzer import DataFlowAnalyzer
from holistic_security.exploitability_grader import VulnerabilityGrader
from exude.rag.rag_system import RAGSystem
from continuous_learning.learning_system import ContinuousLearningSystem

logger = logging.getLogger(__name__)


class IntegratedLearningAnalyzer:
    """Security analyzer with continuous learning capabilities."""
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize integrated learning analyzer.
        
        Args:
            config: Optional configuration dictionary
        """
        # Core components
        self.ast_parser = ASTParser()
        self.data_flow_analyzer = DataFlowAnalyzer()
        self.vulnerability_grader = VulnerabilityGrader()
        self.rag_system = RAGSystem(config)
        
        # Learning system
        self.learning_system = ContinuousLearningSystem(config)
        
        logger.info("Integrated learning analyzer initialized")
    
    def analyze_codebase(
        self,
        codebase_path: str,
        codebase_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Analyze codebase for vulnerabilities with learning integration.
        
        Args:
            codebase_path: Path to codebase
            codebase_id: Optional unique identifier for codebase
            
        Returns:
            Analysis results with learning integration
        """
        if codebase_id is None:
            codebase_id = Path(codebase_path).name
        
        logger.info(f"Analyzing codebase: {codebase_path} (ID: {codebase_id})")
        
        # Step 1: AST parsing
        logger.info("Step 1: AST parsing...")
        ast_result = self.ast_parser.parse_directory(codebase_path)
        
        # Step 2: Data flow analysis
        logger.info("Step 2: Data flow analysis...")
        flow_result = self.data_flow_analyzer.analyze_codebase(codebase_path)
        
        # Step 3: Vulnerability detection
        logger.info("Step 3: Vulnerability detection...")
        vulnerabilities = flow_result.get("vulnerabilities", [])
        
        # Step 4: Exploitability grading (with learned patterns)
        logger.info("Step 4: Exploitability grading...")
        graded_vulnerabilities = []
        
        for vuln in vulnerabilities:
            # Check learned patterns for similar vulnerabilities
            similar_feedback = self.learning_system.get_similar_feedback(
                f"vulnerability type: {vuln.get('type', 'unknown')}"
            )
            
            # Adjust grading based on learned patterns
            grade_result = self.vulnerability_grader.grade_vulnerability(
                vuln,
                flow_result.get("data_flows", [])
            )
            
            # Enhance with learned patterns
            if similar_feedback:
                # Adjust confidence based on past feedback
                avg_rating = sum(
                    f.get("metadata", {}).get("rating", 3) 
                    for f in similar_feedback
                ) / len(similar_feedback) if similar_feedback else 3
                
                if avg_rating < 2:  # Low rating = likely false positive
                    grade_result["confidence"] *= 0.7
                    grade_result["notes"] = "Similar vulnerabilities had low ratings"
            
            graded_vulnerabilities.append({
                **vuln,
                **grade_result
            })
        
        # Step 5: Generate solutions (with learned effectiveness)
        logger.info("Step 5: Generating solutions...")
        solutions = []
        
        for graded_vuln in graded_vulnerabilities:
            # Get effective solutions for similar vulnerabilities
            effective_solutions = self.learning_system.get_effective_solutions(
                graded_vuln.get("id", "")
            )
            
            # Use RAG to generate solution
            solution_query = f"How to fix {graded_vuln.get('type', 'vulnerability')} in {graded_vuln.get('file_path', '')}"
            rag_context = self.rag_system.query(solution_query)
            
            # Enhance with learned solutions
            if effective_solutions:
                solution = {
                    "vulnerability_id": graded_vuln.get("id", ""),
                    "solution_type": effective_solutions[0].get("metadata", {}).get("solution_type", "standard"),
                    "solution_code": rag_context,
                    "learned_from_past": True,
                    "similar_solutions_effective": len(effective_solutions)
                }
            else:
                solution = {
                    "vulnerability_id": graded_vuln.get("id", ""),
                    "solution_type": "standard",
                    "solution_code": rag_context,
                    "learned_from_past": False
                }
            
            solutions.append(solution)
        
        # Step 6: Learn from codebase patterns
        logger.info("Step 6: Learning from codebase patterns...")
        patterns = self._extract_patterns(graded_vulnerabilities, flow_result)
        
        self.learning_system.learn_from_codebase_patterns(
            codebase_id=codebase_id,
            patterns=patterns,
            vulnerability_types=[v.get("type") for v in graded_vulnerabilities],
            solution_patterns=[s.get("solution_type") for s in solutions]
        )
        
        return {
            "codebase_id": codebase_id,
            "codebase_path": codebase_path,
            "ast_result": ast_result,
            "data_flows": flow_result.get("data_flows", []),
            "vulnerabilities": graded_vulnerabilities,
            "solutions": solutions,
            "summary": {
                "total_vulnerabilities": len(graded_vulnerabilities),
                "exploitable": sum(1 for v in graded_vulnerabilities if v.get("grade") == "EXPLOITABLE"),
                "likely_exploitable": sum(1 for v in graded_vulnerabilities if v.get("grade") == "LIKELY_EXPLOITABLE"),
                "potentially_exploitable": sum(1 for v in graded_vulnerabilities if v.get("grade") == "POTENTIALLY_EXPLOITABLE")
            },
            "learning_stats": self.learning_system.get_learning_statistics()
        }
    
    def record_feedback(
        self,
        vulnerability_id: str,
        user_rating: int,
        user_comment: str,
        was_false_positive: bool = False,
        solution_helpful: bool = False,
        solution_implemented: bool = False,
        solution_effective: bool = False
    ):
        """Record user feedback for learning.
        
        Args:
            vulnerability_id: Vulnerability identifier
            user_rating: User rating (1-5)
            user_comment: User comment
            was_false_positive: Whether it was a false positive
            solution_helpful: Whether solution was helpful
            solution_implemented: Whether solution was implemented
            solution_effective: Whether solution was effective
        """
        # Record feedback
        self.learning_system.record_user_feedback(
            vulnerability_id=vulnerability_id,
            user_rating=user_rating,
            user_comment=user_comment,
            was_false_positive=was_false_positive,
            solution_helpful=solution_helpful,
            codebase_context={}
        )
        
        # Record solution effectiveness if implemented
        if solution_implemented:
            # Get solution details (would need to be stored)
            self.learning_system.record_solution_effectiveness(
                vulnerability_id=vulnerability_id,
                solution_type="standard",  # Would get from stored solution
                solution_code="",  # Would get from stored solution
                was_implemented=solution_implemented,
                was_effective=solution_effective,
                user_feedback=user_comment
            )
        
        logger.info(f"Recorded feedback for {vulnerability_id}")
    
    def _extract_patterns(
        self,
        vulnerabilities: List[Dict],
        flow_result: Dict
    ) -> List[Dict[str, Any]]:
        """Extract patterns from vulnerabilities and data flows.
        
        Args:
            vulnerabilities: List of vulnerabilities
            flow_result: Data flow analysis result
            
        Returns:
            List of patterns
        """
        patterns = []
        
        # Vulnerability type patterns
        vuln_types = {}
        for vuln in vulnerabilities:
            vuln_type = vuln.get("type", "unknown")
            vuln_types[vuln_type] = vuln_types.get(vuln_type, 0) + 1
        
        for vuln_type, count in vuln_types.items():
            patterns.append({
                "type": "vulnerability_type",
                "vulnerability_type": vuln_type,
                "frequency": count,
                "pattern": f"Multiple {vuln_type} vulnerabilities found"
            })
        
        # Code pattern patterns
        for vuln in vulnerabilities:
            file_path = vuln.get("file_path", "")
            line_num = vuln.get("line_number", 0)
            
            patterns.append({
                "type": "code_pattern",
                "vulnerability_type": vuln.get("type", "unknown"),
                "file_path": file_path,
                "line_number": line_num,
                "pattern": f"{vuln.get('type')} at {file_path}:{line_num}"
            })
        
        return patterns
    
    def get_improved_rules(self) -> Dict[str, Any]:
        """Get improved detection rules based on learned patterns.
        
        Returns:
            Dictionary of improved rules
        """
        return self.learning_system.generate_improved_rules()

