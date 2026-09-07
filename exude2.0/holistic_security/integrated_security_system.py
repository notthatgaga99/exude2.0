"""Integrated Security System - Combines data flow analysis, graph storage, and conversational interface."""

import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
import json

from data_flow_analyzer import DataFlowAnalyzer
from conversational_security_advisor import ConversationalSecurityAdvisor
from exploitability_grader import GradedSecuritySystem, VulnerabilityGrader

logger = logging.getLogger(__name__)


class IntegratedSecuritySystem:
    """Complete security analysis system with data flow, graph storage, and conversational interface."""
    
    def __init__(self, neo4j_client=None, llm_client=None, grade_vulnerabilities=True):
        """Initialize integrated system.
        
        Args:
            neo4j_client: Neo4j client for graph storage
            llm_client: LLM client for conversational responses
            grade_vulnerabilities: If True, only report actually exploitable vulnerabilities
        """
        self.data_flow_analyzer = DataFlowAnalyzer(neo4j_client)
        self.grader = VulnerabilityGrader() if grade_vulnerabilities else None
        self.graded_system = GradedSecuritySystem(self.data_flow_analyzer, self.grader) if grade_vulnerabilities else None
        self.security_advisor = ConversationalSecurityAdvisor(
            self.data_flow_analyzer,
            llm_client
        )
        self.neo4j_client = neo4j_client
        self.llm_client = llm_client
        self.grade_vulnerabilities = grade_vulnerabilities
    
    def analyze_codebase(self, codebase_path: str) -> Dict[str, Any]:
        """Analyze entire codebase.
        
        Args:
            codebase_path: Path to codebase root
        
        Returns:
            Analysis results with vulnerabilities
        """
        codebase = Path(codebase_path)
        all_vulnerabilities = []
        
        # Find all Python files
        python_files = list(codebase.rglob("*.py"))
        excluded = {"__pycache__", "node_modules", ".git", "venv", "env", ".venv"}
        python_files = [f for f in python_files 
                       if not any(excluded_dir in str(f) for excluded_dir in excluded)]
        
        logger.info(f"Analyzing {len(python_files)} Python files...")
        
        # Analyze each file
        for file_path in python_files:
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                
                if self.grade_vulnerabilities and self.graded_system:
                    # Use graded system - only reports actually exploitable vulnerabilities
                    vulnerabilities = self.graded_system.analyze_and_grade(str(file_path), content)
                else:
                    # Use basic analyzer
                    vulnerabilities = self.data_flow_analyzer.analyze_file(file_path, content)
                
                all_vulnerabilities.extend(vulnerabilities)
                
            except Exception as e:
                logger.warning(f"Error analyzing {file_path}: {e}")
        
        # Add vulnerabilities to advisor (only graded/exploitable ones)
        self.security_advisor.add_vulnerabilities(all_vulnerabilities)
        
        # Generate report
        if self.grade_vulnerabilities and self.graded_system:
            graded_report = self.graded_system.get_graded_report()
            report = {
                "codebase_path": str(codebase_path),
                "total_files_analyzed": len(python_files),
                "total_vulnerabilities": len(all_vulnerabilities),
                "graded_vulnerabilities": graded_report,
                "vulnerabilities": all_vulnerabilities,
                "summary": self._generate_summary(all_vulnerabilities),
                "grading_enabled": True,
                "message": f"Found {len(all_vulnerabilities)} actually exploitable vulnerabilities (graded and filtered)"
            }
        else:
            report = {
                "codebase_path": str(codebase_path),
                "total_files_analyzed": len(python_files),
                "total_vulnerabilities": len(all_vulnerabilities),
                "vulnerabilities": all_vulnerabilities,
                "summary": self._generate_summary(all_vulnerabilities),
                "grading_enabled": False,
                "message": f"Found {len(all_vulnerabilities)} potential vulnerabilities (not graded)"
            }
        
        return report
    
    def answer_query(self, query: str) -> Dict[str, Any]:
        """Answer user query about security findings.
        
        Args:
            query: User's question in natural language
        
        Returns:
            Response with answer
        """
        return self.security_advisor.answer_query(query)
    
    def get_vulnerability_by_id(self, vuln_id: str) -> Optional[Dict[str, Any]]:
        """Get specific vulnerability by ID."""
        for vuln in self.security_advisor.vulnerabilities:
            if vuln_id in str(vuln.get('file_path', '')) or vuln_id in str(vuln.get('line_range', '')):
                return vuln
        return None
    
    def query_graph(self, cypher_query: str) -> List[Dict[str, Any]]:
        """Query Neo4j graph database.
        
        Args:
            cypher_query: Cypher query string
        
        Returns:
            Query results
        """
        if not self.neo4j_client:
            return []
        
        try:
            result = self.neo4j_client.run(cypher_query)
            return [record.data() for record in result]
        except Exception as e:
            logger.error(f"Graph query error: {e}")
            return []
    
    def get_data_flow_graph(self, file_path: str = None) -> Dict[str, Any]:
        """Get data flow graph from Neo4j.
        
        Args:
            file_path: Optional file path filter
        
        Returns:
            Graph structure
        """
        if not self.neo4j_client:
            return {"nodes": [], "edges": []}
        
        query = """
        MATCH (n:DataFlowNode)
        """
        if file_path:
            query += f" WHERE n.file_path = '{file_path}'"
        query += """
        OPTIONAL MATCH (n)-[r]->(m)
        RETURN n, r, m
        """
        
        results = self.query_graph(query)
        
        nodes = {}
        edges = []
        
        for record in results:
            if record.get('n'):
                node = record['n']
                nodes[node.get('node_id')] = node
            
            if record.get('r') and record.get('m'):
                edges.append({
                    "from": record['n'].get('node_id'),
                    "to": record['m'].get('node_id'),
                    "type": record['r'].type
                })
        
        return {
            "nodes": list(nodes.values()),
            "edges": edges
        }
    
    def _generate_summary(self, vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate summary of vulnerabilities."""
        if not vulnerabilities:
            return {}
        
        by_type = {}
        by_severity = {}
        by_file = {}
        
        for vuln in vulnerabilities:
            vtype = vuln.get('vulnerability_type', 'Unknown')
            severity = vuln.get('severity', 'UNKNOWN')
            file_path = vuln.get('file_path', 'unknown')
            
            by_type[vtype] = by_type.get(vtype, 0) + 1
            by_severity[severity] = by_severity.get(severity, 0) + 1
            by_file[file_path] = by_file.get(file_path, 0) + 1
        
        return {
            "by_type": by_type,
            "by_severity": by_severity,
            "by_file": by_file,
            "total": len(vulnerabilities)
        }


def main():
    """Example usage."""
    import sys
    
    # Initialize system (without Neo4j/LLM for demo)
    system = IntegratedSecuritySystem()
    
    # Analyze codebase
    codebase_path = sys.argv[1] if len(sys.argv) > 1 else "."
    print(f"\nAnalyzing codebase: {codebase_path}")
    
    report = system.analyze_codebase(codebase_path)
    
    print(f"\n✅ Analysis complete!")
    print(f"   Files analyzed: {report['total_files_analyzed']}")
    print(f"   Vulnerabilities found: {report['total_vulnerabilities']}")
    
    # Print summary
    summary = report['summary']
    print(f"\nBy Severity:")
    for severity, count in summary.get('by_severity', {}).items():
        print(f"   {severity}: {count}")
    
    print(f"\nBy Type:")
    for vtype, count in summary.get('by_type', {}).items():
        print(f"   {vtype}: {count}")
    
    # Example queries
    print("\n" + "="*80)
    print("Example Queries:")
    print("="*80)
    
    queries = [
        "List all critical vulnerabilities",
        "What SQL injection vulnerabilities do we have?",
        "How do I fix the code injection in main.py?",
        "Explain the data flow for the vulnerability in utils.py",
        "Why is this vulnerability critical?"
    ]
    
    for query in queries:
        print(f"\nQ: {query}")
        response = system.answer_query(query)
        print(f"A: {response.get('answer', 'No answer')[:200]}...")
    
    # Save report
    output_file = "integrated_security_report.json"
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2, default=str)
    
    print(f"\n✅ Report saved to {output_file}")


if __name__ == "__main__":
    main()

