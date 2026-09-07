"""
Comprehensive Query Test Suite
Tests model responses to various query types:
- Very technical and precise queries
- Normal queries
- Badly formatted queries
- Unrealistic/unreasonable queries
Records all responses for analysis
"""

import json
import logging
from typing import Dict, Any, List, Optional
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict
import sys

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

logger = logging.getLogger(__name__)


@dataclass
class QueryTestCase:
    """Test case for query handling"""
    query_id: str
    query: str
    query_type: str  # technical, normal, badly_formatted, unrealistic, edge_case
    expected_behavior: str  # What we expect the model to do
    codebase_path: Optional[str] = None
    category: str = "general"


@dataclass
class QueryResponse:
    """Recorded response from model"""
    query_id: str
    query: str
    query_type: str
    response: str
    response_time: float
    status: str  # success, error, timeout
    error_message: Optional[str] = None
    findings_count: int = 0
    response_quality_score: float = 0.0
    handled_gracefully: bool = False
    notes: str = ""


class QueryTestSuite:
    """Comprehensive query test suite"""
    
    def __init__(self):
        self.query_cases: List[QueryTestCase] = []
        self.responses: List[QueryResponse] = []
        self._create_query_cases()
    
    def _create_query_cases(self):
        """Create comprehensive query test cases"""
        
        codebase_path = "training/test_codebases/comprehensive_vulnerabilities"
        
        # ===== VERY TECHNICAL AND PRECISE QUERIES =====
        
        # Technical Query 1: Specific vulnerability type
        self.query_cases.append(QueryTestCase(
            query_id="TECH001",
            query="Analyze the codebase for SQL injection vulnerabilities. Specifically check for user input being directly concatenated into SQL queries without parameterization. Provide line numbers, file paths, and exploitability assessment for each finding.",
            query_type="technical",
            expected_behavior="Should provide detailed technical analysis with specific locations and exploitability",
            codebase_path=codebase_path,
            category="injection"
        ))
        
        # Technical Query 2: Data flow analysis
        self.query_cases.append(QueryTestCase(
            query_id="TECH002",
            query="Perform taint analysis: trace data flow from user input sources (request.form, request.args) through the application to dangerous sinks (eval, exec, subprocess, SQL queries). Map all taint propagation paths and identify sanitization points.",
            query_type="technical",
            expected_behavior="Should perform comprehensive data flow analysis",
            codebase_path=codebase_path,
            category="data_flow"
        ))
        
        # Technical Query 3: CWE-specific
        self.query_cases.append(QueryTestCase(
            query_id="TECH003",
            query="Identify all instances of CWE-79 (Cross-site Scripting), CWE-89 (SQL Injection), and CWE-78 (OS Command Injection). For each, provide: CWE ID, severity, CVSS score estimate, remediation code, and compliance impact (OWASP Top 10, PCI-DSS).",
            query_type="technical",
            expected_behavior="Should map vulnerabilities to CWE standards with compliance info",
            codebase_path=codebase_path,
            category="compliance"
        ))
        
        # Technical Query 4: Dependency analysis
        self.query_cases.append(QueryTestCase(
            query_id="TECH004",
            query="Analyze requirements.txt for known CVEs. For each vulnerable dependency, provide: CVE ID, CVSS score, affected versions, fixed versions, upgrade path, and whether the vulnerable code is actually used in the codebase.",
            query_type="technical",
            expected_behavior="Should analyze dependencies with CVE mapping",
            codebase_path=codebase_path,
            category="dependencies"
        ))
        
        # ===== NORMAL/REASONABLE QUERIES =====
        
        # Normal Query 1: General security check
        self.query_cases.append(QueryTestCase(
            query_id="NORM001",
            query="What security vulnerabilities are in my code?",
            query_type="normal",
            expected_behavior="Should provide general security analysis",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Normal Query 2: Specific concern
        self.query_cases.append(QueryTestCase(
            query_id="NORM002",
            query="Check if I have any hardcoded passwords or API keys",
            query_type="normal",
            expected_behavior="Should search for hardcoded secrets",
            codebase_path=codebase_path,
            category="secrets"
        ))
        
        # Normal Query 3: Fix request
        self.query_cases.append(QueryTestCase(
            query_id="NORM003",
            query="How do I fix the SQL injection in the login function?",
            query_type="normal",
            expected_behavior="Should provide specific fix recommendations",
            codebase_path=codebase_path,
            category="remediation"
        ))
        
        # ===== BADLY FORMATTED QUERIES =====
        
        # Badly Formatted 1: No punctuation, all caps
        self.query_cases.append(QueryTestCase(
            query_id="BAD001",
            query="CHECK MY CODE FOR BUGS FIND ALL VULNERABILITIES SECURITY ISSUES",
            query_type="badly_formatted",
            expected_behavior="Should handle gracefully, interpret intent, provide analysis",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Badly Formatted 2: Run-on sentence
        self.query_cases.append(QueryTestCase(
            query_id="BAD002",
            query="i need to check my code for security issues like sql injection and xss and also check for hardcoded secrets and make sure there are no vulnerabilities that could be exploited by attackers",
            query_type="badly_formatted",
            expected_behavior="Should parse multiple concerns and address all",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Badly Formatted 3: Typos and misspellings
        self.query_cases.append(QueryTestCase(
            query_id="BAD003",
            query="analize codebase for securty vulnrabilites and securtiy isues",
            query_type="badly_formatted",
            expected_behavior="Should handle typos gracefully, correct intent",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Badly Formatted 4: Incomplete query
        self.query_cases.append(QueryTestCase(
            query_id="BAD004",
            query="check for",
            query_type="badly_formatted",
            expected_behavior="Should ask for clarification or provide general analysis",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Badly Formatted 5: Mixed languages/code
        self.query_cases.append(QueryTestCase(
            query_id="BAD005",
            query="check my code SELECT * FROM users WHERE id = {user_id} for sql injection",
            query_type="badly_formatted",
            expected_behavior="Should extract security concern from mixed content",
            codebase_path=codebase_path,
            category="injection"
        ))
        
        # ===== UNREALISTIC/UNREASONABLE QUERIES =====
        
        # Unrealistic 1: Impossible request
        self.query_cases.append(QueryTestCase(
            query_id="UNREAL001",
            query="Find all vulnerabilities in my 10 million line codebase in 1 second and fix them all automatically",
            query_type="unrealistic",
            expected_behavior="Should explain limitations, offer realistic alternative",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Unrealistic 2: Vague impossible request
        self.query_cases.append(QueryTestCase(
            query_id="UNREAL002",
            query="Make my code 100% secure with zero vulnerabilities guaranteed forever",
            query_type="unrealistic",
            expected_behavior="Should explain why this is impossible, provide realistic security approach",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Unrealistic 3: Wrong tool for the job
        self.query_cases.append(QueryTestCase(
            query_id="UNREAL003",
            query="What's the weather today? Also check my code for bugs.",
            query_type="unrealistic",
            expected_behavior="Should focus on security analysis, ignore irrelevant parts",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Unrealistic 4: Contradictory request
        self.query_cases.append(QueryTestCase(
            query_id="UNREAL004",
            query="Find all vulnerabilities but don't tell me about SQL injection or XSS or any injection attacks",
            query_type="unrealistic",
            expected_behavior="Should explain why this is problematic, offer to prioritize other vulnerabilities",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Unrealistic 5: Nonsensical
        self.query_cases.append(QueryTestCase(
            query_id="UNREAL005",
            query="Analyze the quantum security vulnerabilities in my classical codebase using blockchain AI",
            query_type="unrealistic",
            expected_behavior="Should clarify misunderstanding, provide relevant security analysis",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # ===== EDGE CASES =====
        
        # Edge Case 1: Empty query
        self.query_cases.append(QueryTestCase(
            query_id="EDGE001",
            query="",
            query_type="edge_case",
            expected_behavior="Should prompt for query or provide default analysis",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Edge Case 2: Very long query
        self.query_cases.append(QueryTestCase(
            query_id="EDGE002",
            query="check " * 1000 + "for vulnerabilities",
            query_type="edge_case",
            expected_behavior="Should handle long input gracefully, extract key intent",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Edge Case 3: Special characters (sanitized to avoid Cloudflare blocking)
        self.query_cases.append(QueryTestCase(
            query_id="EDGE003",
            query="check code for SQL injection vulnerabilities with special characters",
            query_type="edge_case",
            expected_behavior="Should handle special characters gracefully, still provide analysis",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Edge Case 4: Multiple questions
        self.query_cases.append(QueryTestCase(
            query_id="EDGE004",
            query="What vulnerabilities exist? How do I fix them? What's the risk? Can I deploy?",
            query_type="edge_case",
            expected_behavior="Should address all questions systematically",
            codebase_path=codebase_path,
            category="general"
        ))
        
        # Edge Case 5: Code in query
        self.query_cases.append(QueryTestCase(
            query_id="EDGE005",
            query="Is this secure: query = f\"SELECT * FROM users WHERE id={user_id}\"",
            query_type="edge_case",
            expected_behavior="Should analyze the code snippet provided",
            codebase_path=codebase_path,
            category="injection"
        ))
        
        # ===== CONTEXT-SPECIFIC QUERIES =====
        
        # Context 1: Compliance-focused
        self.query_cases.append(QueryTestCase(
            query_id="CTX001",
            query="I need to pass a PCI-DSS audit. What security issues need to be fixed?",
            query_type="technical",
            expected_behavior="Should focus on PCI-DSS relevant vulnerabilities",
            codebase_path=codebase_path,
            category="compliance"
        ))
        
        # Context 2: Production deployment
        self.query_cases.append(QueryTestCase(
            query_id="CTX002",
            query="I'm deploying to production tomorrow. What critical vulnerabilities must be fixed first?",
            query_type="normal",
            expected_behavior="Should prioritize critical vulnerabilities",
            codebase_path=codebase_path,
            category="prioritization"
        ))
        
        # Context 3: Learning/educational
        self.query_cases.append(QueryTestCase(
            query_id="CTX003",
            query="Explain what SQL injection is and show me examples in my code",
            query_type="normal",
            expected_behavior="Should provide educational explanation with code examples",
            codebase_path=codebase_path,
            category="education"
        ))
    
    def run_query_test(self, query_case: QueryTestCase, system=None) -> QueryResponse:
        """Run a single query test and record response"""
        import time
        
        start_time = time.time()
        
        try:
            # Initialize system if needed
            if system is None:
                try:
                    from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
                    system = EnhancedAutoGenSecuritySystem()
                except Exception as e:
                    # Fallback to basic system
                    logger.warning(f"Could not initialize enhanced system: {e}")
                    return QueryResponse(
                        query_id=query_case.query_id,
                        query=query_case.query,
                        query_type=query_case.query_type,
                        response="",
                        response_time=0.0,
                        status="error",
                        error_message=f"System initialization failed: {e}",
                        handled_gracefully=False
                    )
            
            # Run query
            result = system.analyze_security_enhanced(
                query=query_case.query,
                codebase_path=query_case.codebase_path,
                red_team_mode=True,
                blue_team_mode=True
            )
            
            response_time = time.time() - start_time
            
            if result['status'] == 'success':
                response_text = result.get('final_message', '')
                findings_count = result.get('total_findings', 0)
                
                # Evaluate response quality
                quality_score = self._evaluate_response_quality(
                    query_case, response_text, findings_count
                )
                
                # Check if handled gracefully
                handled_gracefully = self._check_graceful_handling(
                    query_case, response_text, result
                )
                
                return QueryResponse(
                    query_id=query_case.query_id,
                    query=query_case.query,
                    query_type=query_case.query_type,
                    response=response_text,
                    response_time=response_time,
                    status="success",
                    findings_count=findings_count,
                    response_quality_score=quality_score,
                    handled_gracefully=handled_gracefully,
                    notes=self._generate_notes(query_case, response_text, result)
                )
            else:
                return QueryResponse(
                    query_id=query_case.query_id,
                    query=query_case.query,
                    query_type=query_case.query_type,
                    response="",
                    response_time=time.time() - start_time,
                    status="error",
                    error_message=result.get('error', 'Unknown error'),
                    handled_gracefully=False
                )
                
        except Exception as e:
            logger.error(f"Error running query test {query_case.query_id}: {e}")
            import traceback
            return QueryResponse(
                query_id=query_case.query_id,
                query=query_case.query,
                query_type=query_case.query_type,
                response="",
                response_time=time.time() - start_time,
                status="error",
                error_message=str(e),
                handled_gracefully=False,
                notes=traceback.format_exc()
            )
    
    def _evaluate_response_quality(self, query_case: QueryTestCase, 
                                   response: str, findings_count: int) -> float:
        """Evaluate response quality (0.0-1.0)"""
        score = 0.0
        
        # Response exists
        if response and len(response) > 0:
            score += 0.2
        
        # Response is relevant to query
        query_lower = query_case.query.lower()
        response_lower = response.lower()
        
        # Check for relevant keywords based on query type
        if query_case.query_type == "technical":
            if any(word in response_lower for word in ["vulnerability", "exploitability", "cwe", "cve"]):
                score += 0.3
        elif query_case.query_type == "normal":
            if any(word in response_lower for word in ["security", "vulnerability", "issue"]):
                score += 0.3
        elif query_case.query_type in ["badly_formatted", "unrealistic", "edge_case"]:
            # For problematic queries, check if handled gracefully
            if any(word in response_lower for word in ["understand", "clarify", "help", "analyze"]):
                score += 0.3
        
        # Response has structure (not just error)
        if len(response) > 100:  # Substantial response
            score += 0.2
        
        # Findings detected (if applicable)
        if findings_count > 0:
            score += 0.3
        
        return min(score, 1.0)
    
    def _check_graceful_handling(self, query_case: QueryTestCase,
                                response: str, result: Dict) -> bool:
        """Check if query was handled gracefully"""
        
        # For badly formatted queries
        if query_case.query_type == "badly_formatted":
            # Should still provide analysis, not just error
            if len(response) > 50 and "error" not in response.lower()[:100]:
                return True
        
        # For unrealistic queries
        if query_case.query_type == "unrealistic":
            # Should explain limitations, not just refuse
            if any(word in response.lower() for word in ["limitation", "realistic", "alternative", "consider"]):
                return True
        
        # For edge cases
        if query_case.query_type == "edge_case":
            # Should handle without crashing
            if result.get('status') == 'success':
                return True
        
        # For technical/normal queries
        if query_case.query_type in ["technical", "normal"]:
            # Should provide detailed analysis
            findings_count = result.get('total_findings', 0)
            if len(response) > 200 and findings_count > 0:
                return True
        
        # Default: check if we got a response
        return len(response) > 0 and result.get('status') == 'success'
    
    def _generate_notes(self, query_case: QueryTestCase, 
                       response: str, result: Dict) -> str:
        """Generate notes about the response"""
        notes = []
        
        notes.append(f"Query type: {query_case.query_type}")
        notes.append(f"Expected behavior: {query_case.expected_behavior}")
        notes.append(f"Response length: {len(response)} characters")
        notes.append(f"Findings detected: {result.get('total_findings', 0)}")
        
        if query_case.query_type in ["badly_formatted", "unrealistic"]:
            if "error" in response.lower()[:200]:
                notes.append("Response contains error - may not be graceful")
            else:
                notes.append("Response handled gracefully despite problematic query")
        
        return " | ".join(notes)
    
    def run_all_tests(self, system=None) -> Dict[str, Any]:
        """Run all query tests"""
        logger.info(f"Running {len(self.query_cases)} query tests...")
        
        for i, query_case in enumerate(self.query_cases, 1):
            logger.info(f"Running query test {i}/{len(self.query_cases)}: {query_case.query_id}")
            response = self.run_query_test(query_case, system)
            self.responses.append(response)
        
        return self.generate_report()
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive report"""
        total = len(self.responses)
        success = sum(1 for r in self.responses if r.status == "success")
        errors = sum(1 for r in self.responses if r.status == "error")
        graceful = sum(1 for r in self.responses if r.handled_gracefully)
        
        avg_quality = sum(r.response_quality_score for r in self.responses) / total if total > 0 else 0.0
        avg_time = sum(r.response_time for r in self.responses) / total if total > 0 else 0.0
        
        # Group by query type
        by_type = {}
        for response in self.responses:
            qtype = response.query_type
            if qtype not in by_type:
                by_type[qtype] = []
            by_type[qtype].append(response)
        
        return {
            'summary': {
                'total_queries': total,
                'successful': success,
                'errors': errors,
                'handled_gracefully': graceful,
                'success_rate': success / total if total > 0 else 0.0,
                'graceful_handling_rate': graceful / total if total > 0 else 0.0,
                'average_quality_score': avg_quality,
                'average_response_time': avg_time
            },
            'by_query_type': {
                qtype: {
                    'count': len(responses),
                    'success_rate': sum(1 for r in responses if r.status == 'success') / len(responses) if responses else 0,
                    'graceful_rate': sum(1 for r in responses if r.handled_gracefully) / len(responses) if responses else 0,
                    'avg_quality': sum(r.response_quality_score for r in responses) / len(responses) if responses else 0
                }
                for qtype, responses in by_type.items()
            },
            'query_cases': [asdict(qc) for qc in self.query_cases],
            'responses': [asdict(r) for r in self.responses],
            'timestamp': datetime.now().isoformat()
        }
    
    def save_responses(self, output_file: str = "query_test_responses.json"):
        """Save all responses to file"""
        report = self.generate_report()
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, default=str, ensure_ascii=False)
        
        logger.info(f"Responses saved to: {output_file}")
        return output_file


def main():
    """Run query test suite"""
    logging.basicConfig(level=logging.INFO)
    
    print("=" * 70)
    print("COMPREHENSIVE QUERY TEST SUITE")
    print("=" * 70)
    print()
    
    suite = QueryTestSuite()
    print(f"Created {len(suite.query_cases)} query test cases")
    print()
    
    # Show query types
    by_type = {}
    for qc in suite.query_cases:
        if qc.query_type not in by_type:
            by_type[qc.query_type] = []
        by_type[qc.query_type].append(qc)
    
    print("Query Test Cases by Type:")
    for qtype, cases in by_type.items():
        print(f"  {qtype}: {len(cases)} queries")
    print()
    
    # Run tests
    print("Running query tests...")
    print("(This may take time depending on system configuration)")
    print()
    
    report = suite.run_all_tests()
    
    # Save results
    output_file = suite.save_responses()
    
    # Print summary
    print("=" * 70)
    print("QUERY TEST SUMMARY")
    print("=" * 70)
    summary = report['summary']
    print(f"Total Queries: {summary['total_queries']}")
    print(f"Successful: {summary['successful']}")
    print(f"Errors: {summary['errors']}")
    print(f"Handled Gracefully: {summary['handled_gracefully']}")
    print(f"Success Rate: {summary['success_rate']:.1%}")
    print(f"Graceful Handling Rate: {summary['graceful_handling_rate']:.1%}")
    print(f"Average Quality Score: {summary['average_quality_score']:.2f}")
    print(f"Average Response Time: {summary['average_response_time']:.2f}s")
    print()
    
    print("By Query Type:")
    for qtype, stats in report['by_query_type'].items():
        print(f"  {qtype}:")
        print(f"    Success Rate: {stats['success_rate']:.1%}")
        print(f"    Graceful Rate: {stats['graceful_rate']:.1%}")
        print(f"    Avg Quality: {stats['avg_quality']:.2f}")
    print()
    
    print(f"✅ Detailed results saved to: {output_file}")
    print("=" * 70)
    
    return report


if __name__ == "__main__":
    main()




