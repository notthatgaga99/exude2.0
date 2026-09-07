"""
Log Analysis Agent
Orchestrates log analysis using RAG system
"""

import logging
from typing import Dict, Any, List, Optional
from pathlib import Path
import pandas as pd
import json

from holistic_security.log_rag_system import LogRAGSystem
from shared.llm import get_llm_client

logger = logging.getLogger(__name__)


class LogAnalysisAgent:
    """
    Agent that facilitates log analysis using RAG:
    1. Queries RAG for knowledge
    2. Retrieves relevant log data
    3. Analyzes with context
    4. Provides actionable insights
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        """Initialize agent"""
        self.rag = LogRAGSystem(config)
        self.llm_client = get_llm_client(config)
        self.prompt_templates = self._load_prompt_templates()
    
    def _load_prompt_templates(self) -> Dict[str, str]:
        """Load prompt templates for different analysis types"""
        return {
            "security_analysis": """
You are a security analyst analyzing log data. Use the provided context to answer the question.

Context from RAG:
{rag_context}

Relevant Log Data:
{log_data}

Question: {question}

Provide:
1. Analysis of the security issue
2. Severity assessment (considering software context)
3. Specific evidence from logs
4. Recommended actions
5. False positive risk assessment
""",
            
            "pattern_detection": """
You are a log analyst detecting patterns and anomalies. Use the provided context.

Context from RAG:
{rag_context}

Relevant Log Data:
{log_data}

Question: {question}

Provide:
1. Pattern identified
2. Statistical significance
3. Anomaly indicators
4. Potential causes
5. Recommendations
""",
            
            "ip_analysis": """
You are analyzing IP address behavior in logs. Consider that 0.0.0.0 represents internal/proxy traffic.

Context from RAG:
{rag_context}

Relevant Log Data:
{log_data}

Question: {question}

Provide:
1. IP behavior analysis
2. Failure rate assessment
3. Internal vs external traffic patterns
4. Security implications
5. Action items
""",
            
            "general_analysis": """
You are a log analysis expert. Answer the question using the provided context.

Context from RAG:
{rag_context}

Relevant Log Data:
{log_data}

Question: {question}

Provide a comprehensive, actionable answer.
"""
        }
    
    def analyze(self, question: str, analysis_type: str = "general_analysis", 
                use_log_data: bool = True) -> Dict[str, Any]:
        """Analyze logs using RAG"""
        logger.info(f"Analyzing: {question}")
        
        # Step 1: Retrieve knowledge from RAG
        knowledge = self.rag.retrieve_knowledge(question, top_k=5)
        rag_context = "\n\n".join([doc.get('text', '') for doc in knowledge])
        
        # Step 2: Retrieve relevant log data
        log_data_text = ""
        if use_log_data:
            log_data = self.rag.retrieve_log_data(question, top_k=10)
            log_data_text = "\n\n".join([doc.get('text', '')[:500] for doc in log_data])
        
        # Step 3: Build prompt using template
        template = self.prompt_templates.get(analysis_type, self.prompt_templates["general_analysis"])
        prompt = template.format(
            rag_context=rag_context,
            log_data=log_data_text,
            question=question
        )
        
        # Step 4: Generate analysis
        try:
            analysis = self.llm_client.generate_text(prompt)
            
            return {
                "question": question,
                "analysis": analysis,
                "analysis_type": analysis_type,
                "knowledge_sources": len(knowledge),
                "log_data_sources": len(log_data) if use_log_data else 0,
                "rag_context_used": rag_context[:300] + "..." if len(rag_context) > 300 else rag_context
            }
        except Exception as e:
            logger.error(f"Analysis failed: {e}")
            return {
                "question": question,
                "error": str(e),
                "analysis": "Analysis failed. Please check system logs."
            }
    
    def analyze_security_issue(self, issue_description: str) -> Dict[str, Any]:
        """Analyze a specific security issue"""
        return self.analyze(
            question=issue_description,
            analysis_type="security_analysis",
            use_log_data=True
        )
    
    def detect_patterns(self, pattern_query: str) -> Dict[str, Any]:
        """Detect patterns in logs"""
        return self.analyze(
            question=pattern_query,
            analysis_type="pattern_detection",
            use_log_data=True
        )
    
    def analyze_ip_behavior(self, ip_address: str = None) -> Dict[str, Any]:
        """Analyze IP address behavior"""
        if ip_address:
            question = f"What is the behavior of IP address {ip_address}? Analyze failures, patterns, and security implications."
        else:
            question = "Analyze IP address behavior patterns, especially focusing on 0.0.0.0 and internal traffic."
        
        return self.analyze(
            question=question,
            analysis_type="ip_analysis",
            use_log_data=True
        )
    
    def index_log_files(self, csv_files: List[Path]) -> Dict[str, Any]:
        """Index log CSV files into RAG"""
        results = {}
        
        for csv_file in csv_files:
            if csv_file.exists():
                chunks_indexed = self.rag.index_log_data(csv_file)
                results[csv_file.name] = {
                    "status": "success",
                    "chunks_indexed": chunks_indexed
                }
            else:
                results[csv_file.name] = {
                    "status": "error",
                    "error": "File not found"
                }
        
        return results
    
    def answer_question(self, question: str) -> str:
        """Simple Q&A interface"""
        result = self.analyze(question)
        return result.get("analysis", "Unable to analyze.")


def main():
    """Example usage"""
    agent = LogAnalysisAgent()
    
    # Index log files
    csv_files = list(Path('.').glob('*_actual.csv'))
    if csv_files:
        print(f"Indexing {len(csv_files)} log files...")
        index_results = agent.index_log_files(csv_files)
        print(f"Indexed: {index_results}")
    
    # Example questions
    questions = [
        "What security threats are present in the logs?",
        "Analyze the behavior of IP address 0.0.0.0",
        "Are there any IDOR vulnerabilities?",
        "What patterns indicate brute force attacks?",
        "Why is the failure rate high for internal traffic?"
    ]
    
    for question in questions:
        print(f"\n{'='*80}")
        print(f"Question: {question}")
        print(f"{'='*80}")
        result = agent.analyze(question)
        print(f"\nAnswer:\n{result.get('analysis', 'No answer')}")
        print(f"\n[Used {result.get('knowledge_sources', 0)} knowledge sources and {result.get('log_data_sources', 0)} log data sources]")

if __name__ == '__main__':
    main()


