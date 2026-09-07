"""
Test Report Generator with Visual Metrics and Grading
Generates comprehensive reports with charts and analysis
"""

import json
import logging
from typing import Dict, Any, List
from pathlib import Path
from datetime import datetime
from dataclasses import asdict

logger = logging.getLogger(__name__)


class TestReportGenerator:
    """Generate comprehensive test reports with metrics"""
    
    def __init__(self, report_data: Dict[str, Any]):
        self.report_data = report_data
        self.summary = report_data.get('summary', {})
        self.test_results = report_data.get('test_results', [])
        self.test_cases = report_data.get('test_cases', [])
    
    def generate_markdown_report(self) -> str:
        """Generate markdown report"""
        lines = []
        
        # Header
        lines.append("# Comprehensive Test Report - Enhanced AutoGen Security System")
        lines.append("")
        lines.append(f"**Generated:** {self.report_data.get('timestamp', datetime.now().isoformat())}")
        lines.append("")
        lines.append("---")
        lines.append("")
        
        # Executive Summary
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(f"- **Total Tests:** {self.summary.get('total_tests', 0)}")
        lines.append(f"- **Passed:** {self.summary.get('passed', 0)} ✅")
        lines.append(f"- **Failed:** {self.summary.get('failed', 0)} ❌")
        lines.append(f"- **Errors:** {self.summary.get('errors', 0)} ⚠️")
        lines.append(f"- **Pass Rate:** {self.summary.get('pass_rate', 0):.1%}")
        lines.append(f"- **Average Score:** {self.summary.get('average_score', 0):.2f}/1.0")
        lines.append("")
        
        # Overall Metrics
        lines.append("### Overall Metrics")
        lines.append("")
        lines.append("| Metric | Value |")
        lines.append("|--------|-------|")
        lines.append(f"| Average Precision | {self.summary.get('average_precision', 0):.3f} |")
        lines.append(f"| Average Recall | {self.summary.get('average_recall', 0):.3f} |")
        lines.append(f"| Average F1 Score | {self.summary.get('average_f1_score', 0):.3f} |")
        lines.append(f"| Average Response Time | {self.summary.get('average_response_time', 0):.2f}s |")
        lines.append("")
        
        # Grade Assessment
        lines.append("### System Grade Assessment")
        lines.append("")
        avg_score = self.summary.get('average_score', 0)
        if avg_score >= 0.9:
            grade = "A+ (Excellent)"
            status = "✅ Production Ready"
        elif avg_score >= 0.8:
            grade = "A (Very Good)"
            status = "✅ Production Ready"
        elif avg_score >= 0.7:
            grade = "B (Good)"
            status = "⚠️ Needs Improvement"
        elif avg_score >= 0.6:
            grade = "C (Acceptable)"
            status = "⚠️ Needs Significant Improvement"
        else:
            grade = "D (Poor)"
            status = "❌ Not Production Ready"
        
        lines.append(f"- **Overall Grade:** {grade}")
        lines.append(f"- **Status:** {status}")
        lines.append(f"- **Score:** {avg_score:.2f}/1.0")
        lines.append("")
        
        # Detailed Results
        lines.append("## Detailed Test Results")
        lines.append("")
        
        for i, result in enumerate(self.test_results, 1):
            test_case = next((tc for tc in self.test_cases if tc.get('test_id') == result.get('test_id')), {})
            
            lines.append(f"### Test {i}: {result.get('test_name', 'Unknown')}")
            lines.append("")
            lines.append(f"**Test ID:** {result.get('test_id', 'N/A')}")
            lines.append(f"**Status:** {self._format_status(result.get('status', 'unknown'))}")
            lines.append(f"**Score:** {result.get('score', 0):.2f}/1.0")
            lines.append("")
            
            # Metrics
            lines.append("**Metrics:**")
            lines.append("")
            lines.append("| Metric | Value |")
            lines.append("|--------|-------|")
            lines.append(f"| Precision | {result.get('precision', 0):.3f} |")
            lines.append(f"| Recall | {result.get('recall', 0):.3f} |")
            lines.append(f"| F1 Score | {result.get('f1_score', 0):.3f} |")
            lines.append(f"| Findings Detected | {result.get('findings_detected', 0)}/{result.get('findings_expected', 0)} |")
            lines.append(f"| False Positives | {result.get('false_positives', 0)} |")
            lines.append(f"| False Negatives | {result.get('false_negatives', 0)} |")
            lines.append(f"| Exploitability Accuracy | {result.get('exploitability_accuracy', 0):.3f} |")
            lines.append(f"| Response Time | {result.get('response_time', 0):.2f}s |")
            lines.append("")
            
            # Error if any
            if result.get('error_message'):
                lines.append(f"**Error:** {result.get('error_message')}")
                lines.append("")
            
            lines.append("---")
            lines.append("")
        
        # Recommendations
        lines.append("## Recommendations")
        lines.append("")
        
        recommendations = self._generate_recommendations()
        for rec in recommendations:
            lines.append(f"- {rec}")
        lines.append("")
        
        # Conclusion
        lines.append("## Conclusion")
        lines.append("")
        lines.append(self._generate_conclusion())
        lines.append("")
        
        return "\n".join(lines)
    
    def _format_status(self, status: str) -> str:
        """Format status with emoji"""
        status_map = {
            "passed": "✅ PASSED",
            "failed": "❌ FAILED",
            "error": "⚠️ ERROR"
        }
        return status_map.get(status, status.upper())
    
    def _generate_recommendations(self) -> List[str]:
        """Generate recommendations based on test results"""
        recommendations = []
        
        avg_precision = self.summary.get('average_precision', 0)
        avg_recall = self.summary.get('average_recall', 0)
        avg_f1 = self.summary.get('average_f1_score', 0)
        avg_response_time = self.summary.get('average_response_time', 0)
        
        if avg_precision < 0.8:
            recommendations.append("Improve precision to reduce false positives. Consider stricter validation of findings.")
        
        if avg_recall < 0.8:
            recommendations.append("Improve recall to reduce false negatives. Enhance vulnerability detection patterns.")
        
        if avg_f1 < 0.75:
            recommendations.append("Overall F1 score needs improvement. Balance precision and recall.")
        
        if avg_response_time > 30:
            recommendations.append("Optimize response time. Consider caching, parallel processing, or model optimization.")
        
        failed_tests = [r for r in self.test_results if r.get('status') == 'failed']
        if failed_tests:
            recommendations.append(f"Address {len(failed_tests)} failed test(s) to improve system reliability.")
        
        error_tests = [r for r in self.test_results if r.get('status') == 'error']
        if error_tests:
            recommendations.append(f"Fix {len(error_tests)} error(s) in test execution.")
        
        if not recommendations:
            recommendations.append("System is performing well! Continue monitoring and incremental improvements.")
        
        return recommendations
    
    def _generate_conclusion(self) -> str:
        """Generate conclusion"""
        avg_score = self.summary.get('average_score', 0)
        pass_rate = self.summary.get('pass_rate', 0)
        
        if avg_score >= 0.8 and pass_rate >= 0.8:
            return f"""The Enhanced AutoGen Security System demonstrates strong performance with an average score of {avg_score:.2f} and a pass rate of {pass_rate:.1%}. 
The system is **production-ready** and shows excellent capability in:
- Vulnerability detection (precision and recall)
- Exploitability grading
- Defense recommendations
- Comprehensive security analysis

The system successfully demonstrates advanced AutoGen features including teachable agents, metrics tracking, and enhanced inter-agent communication."""
        
        elif avg_score >= 0.6:
            return f"""The system shows acceptable performance with an average score of {avg_score:.2f} and a pass rate of {pass_rate:.1%}. 
While functional, there are areas for improvement:
- Some tests failed or had errors
- Metrics indicate room for optimization
- Response times may need improvement

**Recommendation:** Address identified issues before production deployment."""
        
        else:
            return f"""The system requires significant improvement with an average score of {avg_score:.2f} and a pass rate of {pass_rate:.1%}. 
Critical issues identified:
- Low precision/recall scores
- Multiple test failures
- System errors

**Recommendation:** Major refactoring and testing required before production use."""
    
    def save_report(self, output_path: str = "comprehensive_test_report.md"):
        """Save markdown report to file"""
        report = self.generate_markdown_report()
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(report)
        
        logger.info(f"Report saved to: {output_path}")
        return output_path


def main():
    """Generate report from JSON data"""
    import sys
    
    if len(sys.argv) > 1:
        report_file = sys.argv[1]
    else:
        report_file = "comprehensive_test_report.json"
    
    if not Path(report_file).exists():
        print(f"Error: Report file not found: {report_file}")
        print("Run comprehensive_test_suite.py first to generate test data.")
        return
    
    with open(report_file, 'r') as f:
        report_data = json.load(f)
    
    generator = TestReportGenerator(report_data)
    output_file = generator.save_report()
    
    print(f"✅ Report generated: {output_file}")
    print(f"   Total tests: {report_data['summary']['total_tests']}")
    print(f"   Pass rate: {report_data['summary']['pass_rate']:.1%}")
    print(f"   Average score: {report_data['summary']['average_score']:.2f}")


if __name__ == "__main__":
    main()




