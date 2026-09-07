"""Continuous Learning System - Learn from user interactions and improve over time.

DESIGN DECISION: Security requires continuous learning. This system:
1. Collects user feedback on vulnerability assessments
2. Learns from codebase patterns
3. Adapts vulnerability detection rules
4. Improves solution recommendations
5. Builds knowledge base from interactions
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
from collections import defaultdict
import hashlib

from shared.vector_db import get_milvus_client
from shared.embeddings import get_embedding_client
from shared.llm import get_llm_client
from shared.config import get_config

logger = logging.getLogger(__name__)


class ContinuousLearningSystem:
    """Learn from user interactions and improve security analysis."""
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize continuous learning system.
        
        Args:
            config: Optional configuration dictionary
        """
        if config is None:
            config = get_config()
        
        self.config = config
        self.milvus_client = get_milvus_client(config)
        self.embedding_client = get_embedding_client(config)
        self.llm_client = get_llm_client(config)
        
        # Learning data storage
        self.learning_dir = Path(__file__).parent / "learning_data"
        self.learning_dir.mkdir(exist_ok=True)
        
        # Collections for learning
        self.collections = {
            "user_feedback": "user_feedback_kb",
            "codebase_patterns": "codebase_patterns_kb",
            "solution_effectiveness": "solution_effectiveness_kb",
            "false_positives": "false_positives_kb",
            "dependency_solutions": "dependency_solutions_kb"
        }
        
        self._initialize_collections()
        logger.info("Continuous learning system initialized")
    
    def _initialize_collections(self):
        """Initialize Milvus collections for learning data."""
        dimension = self.embedding_client.get_embedding_dimension()
        
        for collection_name in self.collections.values():
            try:
                self.milvus_client.create_collection(
                    collection_name=collection_name,
                    dimension=dimension,
                    description=f"Learning collection: {collection_name}"
                )
                logger.info(f"Initialized learning collection: {collection_name}")
            except Exception as e:
                logger.warning(f"Collection {collection_name} may already exist: {e}")
    
    def record_user_feedback(
        self,
        vulnerability_id: str,
        user_rating: int,  # 1-5 scale
        user_comment: str,
        was_false_positive: bool = False,
        solution_helpful: bool = False,
        codebase_context: Optional[Dict] = None
    ):
        """Record user feedback on vulnerability assessment.
        
        Args:
            vulnerability_id: Unique identifier for the vulnerability
            user_rating: User rating (1-5)
            user_comment: User's comment/feedback
            was_false_positive: Whether user marked as false positive
            solution_helpful: Whether the solution was helpful
            codebase_context: Context about the codebase
        """
        feedback_data = {
            "vulnerability_id": vulnerability_id,
            "user_rating": user_rating,
            "user_comment": user_comment,
            "was_false_positive": was_false_positive,
            "solution_helpful": solution_helpful,
            "codebase_context": codebase_context or {},
            "timestamp": datetime.now().isoformat()
        }
        
        # Store in file for persistence
        feedback_file = self.learning_dir / "user_feedback.jsonl"
        with open(feedback_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(feedback_data) + "\n")
        
        # Store in vector DB for semantic search
        feedback_text = f"""
        Vulnerability: {vulnerability_id}
        Rating: {user_rating}/5
        Comment: {user_comment}
        False Positive: {was_false_positive}
        Solution Helpful: {solution_helpful}
        """
        
        embedding = self.embedding_client.get_embedding(feedback_text)
        
        self.milvus_client.insert(
            collection_name=self.collections["user_feedback"],
            vectors=[embedding],
            metadata=[{
                "vulnerability_id": vulnerability_id,
                "rating": user_rating,
                "comment": user_comment,
                "false_positive": was_false_positive,
                "solution_helpful": solution_helpful,
                "timestamp": feedback_data["timestamp"]
            }]
        )
        
        logger.info(f"Recorded user feedback for {vulnerability_id}")
    
    def learn_from_codebase_patterns(
        self,
        codebase_id: str,
        patterns: List[Dict[str, Any]],
        vulnerability_types: List[str],
        solution_patterns: List[Dict[str, Any]]
    ):
        """Learn patterns from codebase analysis.
        
        Args:
            codebase_id: Unique identifier for codebase
            patterns: Code patterns found
            vulnerability_types: Types of vulnerabilities found
            solution_patterns: Solution patterns that worked
        """
        pattern_data = {
            "codebase_id": codebase_id,
            "patterns": patterns,
            "vulnerability_types": vulnerability_types,
            "solution_patterns": solution_patterns,
            "timestamp": datetime.now().isoformat()
        }
        
        # Store patterns
        patterns_file = self.learning_dir / "codebase_patterns.jsonl"
        with open(patterns_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(pattern_data) + "\n")
        
        # Create embeddings for each pattern
        for pattern in patterns:
            pattern_text = json.dumps(pattern, indent=2)
            embedding = self.embedding_client.get_embedding(pattern_text)
            
            self.milvus_client.insert(
                collection_name=self.collections["codebase_patterns"],
                vectors=[embedding],
                metadata=[{
                    "codebase_id": codebase_id,
                    "pattern_type": pattern.get("type", "unknown"),
                    "vulnerability_type": pattern.get("vulnerability_type", "unknown"),
                    "timestamp": pattern_data["timestamp"]
                }]
            )
        
        logger.info(f"Learned {len(patterns)} patterns from {codebase_id}")
    
    def record_solution_effectiveness(
        self,
        vulnerability_id: str,
        solution_type: str,
        solution_code: str,
        was_implemented: bool,
        was_effective: bool,
        implementation_time: Optional[float] = None,
        user_feedback: Optional[str] = None
    ):
        """Record effectiveness of security solutions.
        
        Args:
            vulnerability_id: Vulnerability identifier
            solution_type: Type of solution (shortcut, full_fix, wrapper, etc.)
            solution_code: The solution code provided
            was_implemented: Whether user implemented the solution
            was_effective: Whether solution was effective
            implementation_time: Time taken to implement (hours)
            user_feedback: User feedback on solution
        """
        solution_data = {
            "vulnerability_id": vulnerability_id,
            "solution_type": solution_type,
            "solution_code": solution_code,
            "was_implemented": was_implemented,
            "was_effective": was_effective,
            "implementation_time": implementation_time,
            "user_feedback": user_feedback,
            "timestamp": datetime.now().isoformat()
        }
        
        # Store solution effectiveness
        solutions_file = self.learning_dir / "solution_effectiveness.jsonl"
        with open(solutions_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(solution_data) + "\n")
        
        # Store in vector DB
        solution_text = f"""
        Solution Type: {solution_type}
        Vulnerability: {vulnerability_id}
        Implemented: {was_implemented}
        Effective: {was_effective}
        Feedback: {user_feedback or "None"}
        """
        
        embedding = self.embedding_client.get_embedding(solution_text)
        
        self.milvus_client.insert(
            collection_name=self.collections["solution_effectiveness"],
            vectors=[embedding],
            metadata=[{
                "vulnerability_id": vulnerability_id,
                "solution_type": solution_type,
                "implemented": was_implemented,
                "effective": was_effective,
                "timestamp": solution_data["timestamp"]
            }]
        )
        
        logger.info(f"Recorded solution effectiveness for {vulnerability_id}")
    
    def learn_false_positive_pattern(
        self,
        vulnerability_id: str,
        code_snippet: str,
        reason_false_positive: str,
        codebase_context: Optional[Dict] = None
    ):
        """Learn patterns that lead to false positives.
        
        Args:
            vulnerability_id: Vulnerability identifier
            code_snippet: Code that was flagged incorrectly
            reason_false_positive: Why it was a false positive
            codebase_context: Context about the codebase
        """
        fp_data = {
            "vulnerability_id": vulnerability_id,
            "code_snippet": code_snippet,
            "reason_false_positive": reason_false_positive,
            "codebase_context": codebase_context or {},
            "timestamp": datetime.now().isoformat()
        }
        
        # Store false positive
        fp_file = self.learning_dir / "false_positives.jsonl"
        with open(fp_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(fp_data) + "\n")
        
        # Store in vector DB
        fp_text = f"""
        False Positive Pattern:
        Code: {code_snippet}
        Reason: {reason_false_positive}
        """
        
        embedding = self.embedding_client.get_embedding(fp_text)
        
        self.milvus_client.insert(
            collection_name=self.collections["false_positives"],
            vectors=[embedding],
            metadata=[{
                "vulnerability_id": vulnerability_id,
                "reason": reason_false_positive,
                "timestamp": fp_data["timestamp"]
            }]
        )
        
        logger.info(f"Learned false positive pattern for {vulnerability_id}")
    
    def record_dependency_solution(
        self,
        dependency_conflict: str,
        solution_type: str,
        solution_code: str,
        was_successful: bool,
        user_feedback: Optional[str] = None
    ):
        """Record dependency resolution solutions.
        
        Args:
            dependency_conflict: Description of the conflict
            solution_type: Type of solution (wrapper, monkey-patch, etc.)
            solution_code: The solution code
            was_successful: Whether solution worked
            user_feedback: User feedback
        """
        solution_data = {
            "dependency_conflict": dependency_conflict,
            "solution_type": solution_type,
            "solution_code": solution_code,
            "was_successful": was_successful,
            "user_feedback": user_feedback,
            "timestamp": datetime.now().isoformat()
        }
        
        # Store dependency solution
        dep_file = self.learning_dir / "dependency_solutions.jsonl"
        with open(dep_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(solution_data) + "\n")
        
        # Store in vector DB
        solution_text = f"""
        Dependency Conflict: {dependency_conflict}
        Solution Type: {solution_type}
        Successful: {was_successful}
        Feedback: {user_feedback or "None"}
        """
        
        embedding = self.embedding_client.get_embedding(solution_text)
        
        self.milvus_client.insert(
            collection_name=self.collections["dependency_solutions"],
            vectors=[embedding],
            metadata=[{
                "solution_type": solution_type,
                "successful": was_successful,
                "timestamp": solution_data["timestamp"]
            }]
        )
        
        logger.info(f"Recorded dependency solution for {dependency_conflict}")
    
    def get_similar_feedback(self, query: str, top_k: int = 5) -> List[Dict]:
        """Get similar feedback from past interactions.
        
        Args:
            query: Query text
            top_k: Number of results to return
            
        Returns:
            List of similar feedback entries
        """
        embedding = self.embedding_client.get_embedding(query)
        
        results = self.milvus_client.search(
            collection_name=self.collections["user_feedback"],
            query_vectors=[embedding],
            top_k=top_k
        )
        
        return results
    
    def get_learned_patterns(self, vulnerability_type: str) -> List[Dict]:
        """Get learned patterns for a vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability
            
        Returns:
            List of learned patterns
        """
        query = f"vulnerability type: {vulnerability_type}"
        embedding = self.embedding_client.get_embedding(query)
        
        results = self.milvus_client.search(
            collection_name=self.collections["codebase_patterns"],
            query_vectors=[embedding],
            top_k=10
        )
        
        return results
    
    def get_effective_solutions(self, vulnerability_id: str) -> List[Dict]:
        """Get effective solutions for similar vulnerabilities.
        
        Args:
            vulnerability_id: Vulnerability identifier
            
        Returns:
            List of effective solutions
        """
        query = f"vulnerability: {vulnerability_id} effective solution"
        embedding = self.embedding_client.get_embedding(query)
        
        results = self.milvus_client.search(
            collection_name=self.collections["solution_effectiveness"],
            query_vectors=[embedding],
            top_k=5
        )
        
        # Filter for effective solutions
        effective = [r for r in results if r.get("metadata", {}).get("effective", False)]
        return effective
    
    def generate_improved_rules(self) -> Dict[str, Any]:
        """Generate improved detection rules based on learned patterns.
        
        Returns:
            Dictionary of improved rules
        """
        # Load all feedback
        feedback_file = self.learning_dir / "user_feedback.jsonl"
        false_positives = []
        effective_solutions = []
        
        if feedback_file.exists():
            with open(feedback_file, "r", encoding="utf-8") as f:
                for line in f:
                    feedback = json.loads(line)
                    if feedback.get("was_false_positive"):
                        false_positives.append(feedback)
                    if feedback.get("solution_helpful"):
                        effective_solutions.append(feedback)
        
        # Analyze patterns
        fp_patterns = defaultdict(int)
        solution_patterns = defaultdict(int)
        
        for fp in false_positives:
            vuln_type = fp.get("codebase_context", {}).get("vulnerability_type", "unknown")
            fp_patterns[vuln_type] += 1
        
        for sol in effective_solutions:
            sol_type = sol.get("codebase_context", {}).get("solution_type", "unknown")
            solution_patterns[sol_type] += 1
        
        # Generate improved rules
        improved_rules = {
            "false_positive_filters": dict(fp_patterns),
            "preferred_solution_types": dict(solution_patterns),
            "confidence_adjustments": {}
        }
        
        # Use LLM to generate rule improvements
        prompt = f"""
        Based on the following learning data, suggest improvements to vulnerability detection rules:
        
        False Positive Patterns:
        {json.dumps(fp_patterns, indent=2)}
        
        Effective Solution Patterns:
        {json.dumps(solution_patterns, indent=2)}
        
        Generate improved detection rules that:
        1. Reduce false positives for patterns we've seen before
        2. Prefer solution types that have been effective
        3. Adjust confidence scores based on learned patterns
        """
        
        llm_response = self.llm_client.generate_text(
            prompt=prompt,
            system_prompt="You are a security expert who improves detection rules based on learned patterns.",
            temperature=0.1,
            max_tokens=2000
        )
        
        improved_rules["llm_suggestions"] = llm_response
        
        return improved_rules
    
    def get_learning_statistics(self) -> Dict[str, Any]:
        """Get statistics about what the system has learned.
        
        Returns:
            Dictionary of learning statistics
        """
        stats = {
            "total_feedback": 0,
            "false_positives_learned": 0,
            "effective_solutions": 0,
            "codebase_patterns": 0,
            "dependency_solutions": 0
        }
        
        # Count feedback
        feedback_file = self.learning_dir / "user_feedback.jsonl"
        if feedback_file.exists():
            with open(feedback_file, "r", encoding="utf-8") as f:
                for line in f:
                    feedback = json.loads(line)
                    stats["total_feedback"] += 1
                    if feedback.get("was_false_positive"):
                        stats["false_positives_learned"] += 1
                    if feedback.get("solution_helpful"):
                        stats["effective_solutions"] += 1
        
        # Count patterns
        patterns_file = self.learning_dir / "codebase_patterns.jsonl"
        if patterns_file.exists():
            with open(patterns_file, "r", encoding="utf-8") as f:
                stats["codebase_patterns"] = sum(1 for _ in f)
        
        # Count dependency solutions
        dep_file = self.learning_dir / "dependency_solutions.jsonl"
        if dep_file.exists():
            with open(dep_file, "r", encoding="utf-8") as f:
                stats["dependency_solutions"] = sum(1 for _ in f)
        
        return stats

