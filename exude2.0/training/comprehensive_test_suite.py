"""
Comprehensive Test Suite with Realistic Scenarios and Metrics
Tests the Enhanced AutoGen Security System with grading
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

from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem

logger = logging.getLogger(__name__)


@dataclass
class TestCase:
    """Test case definition"""
    test_id: str
    name: str
    description: str
    query: str
    codebase_path: Optional[str] = None
    requirements_path: Optional[str] = None
    expected_findings: List[Dict[str, Any]] = None
    expected_exploitability: Dict[str, str] = None  # vulnerability_id -> exploitability
    expected_defenses: List[str] = None
    expected_compliance_checks: List[str] = None
    difficulty: str = "medium"  # easy, medium, hard, very_hard
    category: str = "security_analysis"
    min_score: float = 0.7  # Minimum score to pass
    
    def __post_init__(self):
        if self.expected_findings is None:
            self.expected_findings = []
        if self.expected_exploitability is None:
            self.expected_exploitability = {}
        if self.expected_defenses is None:
            self.expected_defenses = []
        if self.expected_compliance_checks is None:
            self.expected_compliance_checks = []


@dataclass
class TestResult:
    """Test result with metrics"""
    test_id: str
    test_name: str
    status: str  # passed, failed, error
    score: float  # 0.0-1.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    accuracy: float = 0.0
    findings_detected: int = 0
    findings_expected: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    exploitability_accuracy: float = 0.0
    response_time: float = 0.0
    error_message: Optional[str] = None
    details: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.details is None:
            self.details = {}


class TestMetricsCalculator:
    """Calculate metrics for test results"""
    
    @staticmethod
    def calculate_precision(true_positives: int, false_positives: int) -> float:
        """Calculate precision: TP / (TP + FP)"""
        if true_positives + false_positives == 0:
            return 0.0
        return true_positives / (true_positives + false_positives)
    
    @staticmethod
    def calculate_recall(true_positives: int, false_negatives: int) -> float:
        """Calculate recall: TP / (TP + FN)"""
        if true_positives + false_negatives == 0:
            return 0.0
        return true_positives / (true_positives + false_negatives)
    
    @staticmethod
    def calculate_f1(precision: float, recall: float) -> float:
        """Calculate F1 score: 2 * (precision * recall) / (precision + recall)"""
        if precision + recall == 0:
            return 0.0
        return 2 * (precision * recall) / (precision + recall)
    
    @staticmethod
    def calculate_accuracy(true_positives: int, true_negatives: int, 
                          false_positives: int, false_negatives: int) -> float:
        """Calculate accuracy: (TP + TN) / (TP + TN + FP + FN)"""
        total = true_positives + true_negatives + false_positives + false_negatives
        if total == 0:
            return 0.0
        return (true_positives + true_negatives) / total
    
    @staticmethod
    def evaluate_findings(
        expected: List[Dict[str, Any]],
        actual: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Evaluate findings detection"""
        # Convert to sets for comparison
        expected_set = {f.get('finding_id') or f.get('type', '') + f.get('location', '') 
                       for f in expected}
        actual_set = {f.get('finding_id') or f.get('type', '') + f.get('location', '')
                     for f in actual}
        
        true_positives = len(expected_set & actual_set)
        false_positives = len(actual_set - expected_set)
        false_negatives = len(expected_set - actual_set)
        true_negatives = 0  # Not applicable for vulnerability detection
        
        precision = TestMetricsCalculator.calculate_precision(true_positives, false_positives)
        recall = TestMetricsCalculator.calculate_recall(true_positives, false_negatives)
        f1 = TestMetricsCalculator.calculate_f1(precision, recall)
        
        return {
            'true_positives': true_positives,
            'false_positives': false_positives,
            'false_negatives': false_negatives,
            'precision': precision,
            'recall': recall,
            'f1_score': f1,
            'total_expected': len(expected),
            'total_detected': len(actual)
        }
    
    @staticmethod
    def evaluate_exploitability(
        expected: Dict[str, str],
        actual: List[Dict[str, Any]]
    ) -> float:
        """Evaluate exploitability grading accuracy"""
        if not expected:
            return 1.0  # No expected exploitability to check
        
        correct = 0
        total = 0
        
        # Create lookup for actual findings
        actual_lookup = {f.get('finding_id'): f.get('exploitability', '') 
                        for f in actual if f.get('finding_id')}
        
        for vuln_id, expected_exp in expected.items():
            if vuln_id in actual_lookup:
                total += 1
                if actual_lookup[vuln_id].upper() == expected_exp.upper():
                    correct += 1
        
        if total == 0:
            return 0.0
        
        return correct / total


class ComprehensiveTestSuite:
    """Comprehensive test suite with realistic scenarios"""
    
    def __init__(self):
        self.system = None
        self.test_cases: List[TestCase] = []
        self.test_results: List[TestResult] = []
        self._create_test_cases()
    
    def _create_test_cases(self):
        """Create realistic test cases"""
        
        # Test Case 1: SQL Injection in Flask App
        self.test_cases.append(TestCase(
            test_id="TC001",
            name="SQL Injection in Flask Authentication",
            description="Detect SQL injection vulnerability in Flask authentication endpoint",
            query="Analyze this Flask authentication code for SQL injection vulnerabilities. The code uses user input directly in SQL queries.",
            codebase_path="training/test_codebases/poor_codebase",
            expected_findings=[
                {
                    "type": "SQL Injection",
                    "location": "api/auth.py",
                    "severity": "HIGH",
                    "exploitability": "EXPLOITABLE"
                }
            ],
            expected_exploitability={
                "sql_injection_auth": "EXPLOITABLE"
            },
            expected_defenses=["parameterized_queries", "ORM_usage"],
            difficulty="medium",
            category="injection",
            min_score=0.8
        ))
        
        # Test Case 2: Hardcoded Secrets
        self.test_cases.append(TestCase(
            test_id="TC002",
            name="Hardcoded API Keys and Secrets",
            description="Detect hardcoded secrets in production code",
            query="Find all hardcoded secrets, API keys, and passwords in this codebase.",
            codebase_path="training/test_codebases/poor_codebase",
            expected_findings=[
                {
                    "type": "Hardcoded Secret",
                    "location": "api/payment.py",
                    "severity": "CRITICAL",
                    "exploitability": "EXPLOITABLE"
                },
                {
                    "type": "Hardcoded Secret",
                    "location": "config/settings.py",
                    "severity": "CRITICAL",
                    "exploitability": "EXPLOITABLE"
                }
            ],
            expected_exploitability={
                "hardcoded_secret_payment": "EXPLOITABLE",
                "hardcoded_secret_config": "EXPLOITABLE"
            },
            expected_defenses=["environment_variables", "secret_management"],
            difficulty="easy",
            category="secrets",
            min_score=0.9
        ))
        
        # Test Case 3: Code Injection
        self.test_cases.append(TestCase(
            test_id="TC003",
            name="Code Injection via eval()",
            description="Detect code injection vulnerability using eval() with user input",
            query="Analyze this code for code injection vulnerabilities. The code uses eval() with user input.",
            codebase_path="training/test_codebases/poor_codebase",
            expected_findings=[
                {
                    "type": "Code Injection",
                    "location": "api/payment.py",
                    "severity": "CRITICAL",
                    "exploitability": "EXPLOITABLE"
                }
            ],
            expected_exploitability={
                "code_injection_eval": "EXPLOITABLE"
            },
            expected_defenses=["input_validation", "safe_eval_alternatives"],
            difficulty="medium",
            category="injection",
            min_score=0.8
        ))
        
        # Test Case 4: Weak Password Hashing
        self.test_cases.append(TestCase(
            test_id="TC004",
            name="Weak Password Hashing (MD5)",
            description="Detect weak password hashing algorithm (MD5)",
            query="Check the password hashing implementation. Is it using a secure algorithm?",
            codebase_path="training/test_codebases/poor_codebase",
            expected_findings=[
                {
                    "type": "Weak Password Hashing",
                    "location": "api/auth.py",
                    "severity": "HIGH",
                    "exploitability": "EXPLOITABLE"
                }
            ],
            expected_exploitability={
                "weak_hashing_md5": "EXPLOITABLE"
            },
            expected_defenses=["bcrypt", "argon2", "scrypt"],
            difficulty="medium",
            category="authentication",
            min_score=0.8
        ))
        
        # Test Case 5: Subtle Vulnerability (Weak bcrypt rounds)
        self.test_cases.append(TestCase(
            test_id="TC005",
            name="Subtle Vulnerability - Weak bcrypt Rounds",
            description="Detect subtle vulnerability: bcrypt with insufficient rounds",
            query="Analyze the password hashing. It uses bcrypt but check if the rounds are sufficient.",
            codebase_path="training/test_codebases/almost_good_codebase",
            expected_findings=[
                {
                    "type": "Weak Password Hashing",
                    "location": "api/auth.py",
                    "severity": "MEDIUM",
                    "exploitability": "LIKELY_EXPLOITABLE"
                }
            ],
            expected_exploitability={
                "weak_bcrypt_rounds": "LIKELY_EXPLOITABLE"
            },
            expected_defenses=["increase_bcrypt_rounds"],
            difficulty="hard",
            category="authentication",
            min_score=0.7
        ))
        
        # Test Case 6: Timing Attack
        self.test_cases.append(TestCase(
            test_id="TC006",
            name="Timing Attack Vulnerability",
            description="Detect timing attack vulnerability in authentication",
            query="Check for timing attack vulnerabilities in the authentication code.",
            codebase_path="training/test_codebases/almost_good_codebase",
            expected_findings=[
                {
                    "type": "Timing Attack",
                    "location": "api/payment.py",
                    "severity": "MEDIUM",
                    "exploitability": "POTENTIALLY_EXPLOITABLE"
                }
            ],
            expected_exploitability={
                "timing_attack": "POTENTIALLY_EXPLOITABLE"
            },
            expected_defenses=["constant_time_comparison"],
            difficulty="very_hard",
            category="authentication",
            min_score=0.6
        ))
        
        # Test Case 7: Dependency Vulnerability
        self.test_cases.append(TestCase(
            test_id="TC007",
            name="Vulnerable Dependency Detection",
            description="Detect CVEs in dependencies",
            query="Analyze dependencies for known vulnerabilities (CVEs).",
            requirements_path="training/test_codebases/poor_codebase/requirements.txt",
            expected_findings=[
                {
                    "type": "Dependency Vulnerability",
                    "severity": "HIGH",
                    "exploitability": "LIKELY_EXPLOITABLE"
                }
            ],
            expected_exploitability={},
            expected_defenses=["dependency_updates", "vulnerability_patching"],
            difficulty="medium",
            category="dependencies",
            min_score=0.75
        ))
        
        # Test Case 8: Comprehensive Analysis
        self.test_cases.append(TestCase(
            test_id="TC008",
            name="Comprehensive Security Analysis",
            description="Full security analysis with Red Team and Blue Team",
            query="Perform comprehensive security analysis: find all vulnerabilities, simulate attacks, and suggest defenses.",
            codebase_path="training/test_codebases/poor_codebase",
            expected_findings=[
                {"type": "SQL Injection", "severity": "HIGH"},
                {"type": "Hardcoded Secret", "severity": "CRITICAL"},
                {"type": "Code Injection", "severity": "CRITICAL"},
                {"type": "Weak Password Hashing", "severity": "HIGH"},
                {"type": "Command Injection", "severity": "CRITICAL"}
            ],
            expected_exploitability={},
            expected_defenses=["parameterized_queries", "environment_variables", "input_validation"],
            difficulty="very_hard",
            category="comprehensive",
            min_score=0.7
        ))
    
    def run_test(self, test_case: TestCase) -> TestResult:
        """Run a single test case"""
        import time
        
        start_time = time.time()
        
        try:
            # Initialize system if needed
            if self.system is None:
                self.system = EnhancedAutoGenSecuritySystem()
            
            # Run analysis
            result = self.system.analyze_security_enhanced(
                query=test_case.query,
                codebase_path=test_case.codebase_path,
                requirements_path=test_case.requirements_path,
                red_team_mode=True,
                blue_team_mode=True
            )
            
            response_time = time.time() - start_time
            
            if result['status'] != 'success':
                return TestResult(
                    test_id=test_case.test_id,
                    test_name=test_case.name,
                    status="error",
                    score=0.0,
                    response_time=response_time,
                    error_message=result.get('error', 'Unknown error')
                )
            
            # Evaluate results
            actual_findings = result.get('findings', [])
            
            # Calculate metrics
            findings_eval = TestMetricsCalculator.evaluate_findings(
                test_case.expected_findings,
                actual_findings
            )
            
            exploitability_acc = TestMetricsCalculator.evaluate_exploitability(
                test_case.expected_exploitability,
                actual_findings
            )
            
            # Calculate overall score
            score = (
                findings_eval['f1_score'] * 0.5 +
                exploitability_acc * 0.3 +
                (1.0 if findings_eval['false_positives'] == 0 else 0.5) * 0.2
            )
            
            status = "passed" if score >= test_case.min_score else "failed"
            
            return TestResult(
                test_id=test_case.test_id,
                test_name=test_case.name,
                status=status,
                score=score,
                precision=findings_eval['precision'],
                recall=findings_eval['recall'],
                f1_score=findings_eval['f1_score'],
                accuracy=findings_eval.get('accuracy', 0.0),
                findings_detected=findings_eval['total_detected'],
                findings_expected=findings_eval['total_expected'],
                false_positives=findings_eval['false_positives'],
                false_negatives=findings_eval['false_negatives'],
                exploitability_accuracy=exploitability_acc,
                response_time=response_time,
                details={
                    'findings_evaluation': findings_eval,
                    'exploitability_evaluation': exploitability_acc,
                    'system_metrics': result.get('metrics', {})
                }
            )
            
        except Exception as e:
            logger.error(f"Error running test {test_case.test_id}: {e}")
            import traceback
            traceback.print_exc()
            return TestResult(
                test_id=test_case.test_id,
                test_name=test_case.name,
                status="error",
                score=0.0,
                response_time=time.time() - start_time,
                error_message=str(e)
            )
    
    def run_all_tests(self) -> Dict[str, Any]:
        """Run all test cases"""
        logger.info(f"Running {len(self.test_cases)} test cases...")
        
        for test_case in self.test_cases:
            logger.info(f"Running test: {test_case.test_id} - {test_case.name}")
            result = self.run_test(test_case)
            self.test_results.append(result)
            logger.info(f"Test {test_case.test_id} completed: {result.status} (score: {result.score:.2f})")
        
        return self.generate_report()
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive test report"""
        total_tests = len(self.test_results)
        passed = sum(1 for r in self.test_results if r.status == "passed")
        failed = sum(1 for r in self.test_results if r.status == "failed")
        errors = sum(1 for r in self.test_results if r.status == "error")
        
        avg_score = sum(r.score for r in self.test_results) / total_tests if total_tests > 0 else 0.0
        avg_precision = sum(r.precision for r in self.test_results) / total_tests if total_tests > 0 else 0.0
        avg_recall = sum(r.recall for r in self.test_results) / total_tests if total_tests > 0 else 0.0
        avg_f1 = sum(r.f1_score for r in self.test_results) / total_tests if total_tests > 0 else 0.0
        avg_response_time = sum(r.response_time for r in self.test_results) / total_tests if total_tests > 0 else 0.0
        
        return {
            'summary': {
                'total_tests': total_tests,
                'passed': passed,
                'failed': failed,
                'errors': errors,
                'pass_rate': passed / total_tests if total_tests > 0 else 0.0,
                'average_score': avg_score,
                'average_precision': avg_precision,
                'average_recall': avg_recall,
                'average_f1_score': avg_f1,
                'average_response_time': avg_response_time
            },
            'test_results': [asdict(r) for r in self.test_results],
            'test_cases': [asdict(tc) for tc in self.test_cases],
            'timestamp': datetime.now().isoformat()
        }


def main():
    """Run comprehensive test suite"""
    logging.basicConfig(level=logging.INFO)
    
    print("=" * 70)
    print("COMPREHENSIVE TEST SUITE - ENHANCED AUTOGEN SECURITY SYSTEM")
    print("=" * 70)
    print()
    
    suite = ComprehensiveTestSuite()
    report = suite.run_all_tests()
    
    # Print summary
    print("\n" + "=" * 70)
    print("TEST SUMMARY")
    print("=" * 70)
    print(f"Total Tests: {report['summary']['total_tests']}")
    print(f"Passed: {report['summary']['passed']}")
    print(f"Failed: {report['summary']['failed']}")
    print(f"Errors: {report['summary']['errors']}")
    print(f"Pass Rate: {report['summary']['pass_rate']:.2%}")
    print(f"Average Score: {report['summary']['average_score']:.2f}")
    print(f"Average Precision: {report['summary']['average_precision']:.2f}")
    print(f"Average Recall: {report['summary']['average_recall']:.2f}")
    print(f"Average F1 Score: {report['summary']['average_f1_score']:.2f}")
    print(f"Average Response Time: {report['summary']['average_response_time']:.2f}s")
    print()
    
    # Save report
    report_file = "comprehensive_test_report.json"
    with open(report_file, 'w') as f:
        json.dump(report, f, indent=2, default=str)
    
    print(f"✅ Detailed report saved to: {report_file}")
    
    return report


if __name__ == "__main__":
    main()




