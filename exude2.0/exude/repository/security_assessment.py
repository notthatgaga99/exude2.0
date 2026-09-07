"""
Security Assessment Generator

Generates comprehensive security assessment reports from scan results.
"""

import logging
from typing import Dict, List, Any, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


class SecurityAssessmentGenerator:
    """Generate security assessment reports"""
    
    SEVERITY_LEVELS = {
        'CRITICAL': 4,
        'HIGH': 3,
        'MEDIUM': 2,
        'LOW': 1,
        'INFO': 0
    }
    
    def __init__(self):
        """Initialize security assessment generator"""
        pass
    
    def generate_assessment(
        self,
        scan_results: Dict[str, Any],
        repository_info: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Generate comprehensive security assessment
        
        Args:
            scan_results: Results from codebase scan
            repository_info: Optional repository information
            
        Returns:
            Security assessment dictionary
        """
        assessment = {
            'timestamp': datetime.utcnow().isoformat(),
            'repository': repository_info or {},
            'overall_security_score': 0,
            'security_level': 'UNKNOWN',
            'summary': {},
            'vulnerabilities': [],
            'recommendations': [],
            'metrics': {}
        }
        
        # Extract vulnerabilities
        vulnerabilities = self._extract_vulnerabilities(scan_results)
        assessment['vulnerabilities'] = vulnerabilities
        
        # Calculate security score
        security_score = self._calculate_security_score(vulnerabilities, scan_results)
        assessment['overall_security_score'] = security_score
        assessment['security_level'] = self._determine_security_level(security_score)
        
        # Generate summary
        assessment['summary'] = self._generate_summary(vulnerabilities, scan_results)
        
        # Generate recommendations
        assessment['recommendations'] = self._generate_recommendations(vulnerabilities, scan_results)
        
        # Calculate metrics
        assessment['metrics'] = self._calculate_metrics(vulnerabilities, scan_results)
        
        return assessment
    
    def _extract_vulnerabilities(self, scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract vulnerabilities from scan results"""
        vulnerabilities = []
        
        # From static findings
        static_findings = scan_results.get('static_findings', [])
        if isinstance(static_findings, list):
            for finding in static_findings:
                vuln = {
                    'type': finding.get('type', 'UNKNOWN'),
                    'severity': finding.get('severity', 'MEDIUM'),
                    'file_path': finding.get('file_path', 'UNKNOWN'),
                    'line_number': finding.get('line_number'),
                    'description': finding.get('description', finding.get('message', '')),
                    'source': 'static_analysis'
                }
                vulnerabilities.append(vuln)
        
        # From MAF workflow results
        maf_workflow = scan_results.get('maf_workflow', {})
        if isinstance(maf_workflow, dict):
            # Extract from code security agent
            code_security = maf_workflow.get('code_security', {})
            tool_results = code_security.get('tool_results', {})
            
            vuln_detection = tool_results.get('detect_vulnerabilities', {})
            if vuln_detection.get('status') == 'success':
                maf_vulns = vuln_detection.get('vulnerabilities', [])
                for vuln in maf_vulns:
                    vuln['source'] = 'maf_workflow'
                    vulnerabilities.append(vuln)
        
        # From LLM analysis
        llm_analysis = scan_results.get('llm_analysis', {})
        if isinstance(llm_analysis, dict):
            analysis_text = llm_analysis.get('analysis', '')
            if analysis_text:
                # Try to extract vulnerabilities from LLM analysis text
                # This is a simple extraction - could be enhanced with NLP
                if any(keyword in analysis_text.lower() for keyword in ['vulnerability', 'security issue', 'risk', 'exploit']):
                    vuln = {
                        'type': 'LLM_IDENTIFIED',
                        'severity': 'MEDIUM',
                        'description': analysis_text[:500],  # First 500 chars
                        'source': 'llm_analysis',
                        'citations': llm_analysis.get('citations', [])
                    }
                    vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _calculate_security_score(
        self,
        vulnerabilities: List[Dict[str, Any]],
        scan_results: Dict[str, Any]
    ) -> float:
        """
        Calculate overall security score (0-100, higher is better)
        
        Args:
            vulnerabilities: List of vulnerabilities
            scan_results: Full scan results
            
        Returns:
            Security score (0-100)
        """
        if not vulnerabilities:
            return 100.0  # No vulnerabilities = perfect score
        
        # Start with 100 and deduct points for each vulnerability
        score = 100.0
        
        # Deduct based on severity
        severity_weights = {
            'CRITICAL': 20.0,
            'HIGH': 10.0,
            'MEDIUM': 5.0,
            'LOW': 2.0,
            'INFO': 0.5
        }
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'MEDIUM').upper()
            weight = severity_weights.get(severity, 5.0)
            score -= weight
        
        # Ensure score is between 0 and 100
        score = max(0.0, min(100.0, score))
        
        # Bonus points for having security measures
        if scan_results.get('ast_representation'):
            score += 5.0  # Has AST analysis
        if scan_results.get('maf_workflow'):
            score += 5.0  # Has comprehensive analysis
        
        score = min(100.0, score)  # Cap at 100
        
        return round(score, 2)
    
    def _determine_security_level(self, score: float) -> str:
        """Determine security level from score"""
        if score >= 90:
            return 'EXCELLENT'
        elif score >= 75:
            return 'GOOD'
        elif score >= 60:
            return 'FAIR'
        elif score >= 40:
            return 'POOR'
        else:
            return 'CRITICAL'
    
    def _generate_summary(
        self,
        vulnerabilities: List[Dict[str, Any]],
        scan_results: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Generate summary statistics"""
        severity_counts = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0,
            'INFO': 0
        }
        
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'MEDIUM').upper()
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        total_vulns = len(vulnerabilities)
        
        # Get file count
        ast_rep = scan_results.get('ast_representation', {})
        file_count = ast_rep.get('file_count', 0) if isinstance(ast_rep, dict) else 0
        
        return {
            'total_vulnerabilities': total_vulns,
            'severity_breakdown': severity_counts,
            'files_analyzed': file_count,
            'has_ast_analysis': bool(scan_results.get('ast_representation')),
            'has_maf_analysis': bool(scan_results.get('maf_workflow')),
            'has_llm_analysis': bool(scan_results.get('llm_analysis'))
        }
    
    def _generate_recommendations(
        self,
        vulnerabilities: List[Dict[str, Any]],
        scan_results: Dict[str, Any]
    ) -> List[str]:
        """Generate security recommendations"""
        recommendations = []
        
        # Count vulnerabilities by type
        vuln_types = {}
        for vuln in vulnerabilities:
            vuln_type = vuln.get('type', 'UNKNOWN')
            vuln_types[vuln_type] = vuln_types.get(vuln_type, 0) + 1
        
        # Generate type-specific recommendations
        if vuln_types.get('SQL_INJECTION', 0) > 0:
            recommendations.append(
                "Use parameterized queries or prepared statements to prevent SQL injection attacks"
            )
        
        if vuln_types.get('XSS', 0) > 0 or vuln_types.get('CROSS_SITE_SCRIPTING', 0) > 0:
            recommendations.append(
                "Implement proper input sanitization and output encoding to prevent XSS attacks"
            )
        
        if vuln_types.get('AUTHENTICATION', 0) > 0 or vuln_types.get('AUTH', 0) > 0:
            recommendations.append(
                "Review authentication mechanisms and implement strong password policies"
            )
        
        if vuln_types.get('DEPENDENCY', 0) > 0 or vuln_types.get('VULNERABLE_DEPENDENCY', 0) > 0:
            recommendations.append(
                "Update vulnerable dependencies to their latest secure versions"
            )
        
        # General recommendations
        critical_count = sum(1 for v in vulnerabilities if v.get('severity', '').upper() == 'CRITICAL')
        if critical_count > 0:
            recommendations.append(
                f"Address {critical_count} critical vulnerability/vulnerabilities immediately"
            )
        
        high_count = sum(1 for v in vulnerabilities if v.get('severity', '').upper() == 'HIGH')
        if high_count > 0:
            recommendations.append(
                f"Review and fix {high_count} high-severity vulnerability/vulnerabilities"
            )
        
        if not recommendations:
            recommendations.append(
                "Continue regular security scanning and maintain security best practices"
            )
        
        return recommendations
    
    def _calculate_metrics(
        self,
        vulnerabilities: List[Dict[str, Any]],
        scan_results: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Calculate detailed metrics"""
        metrics = {
            'vulnerability_density': 0.0,
            'critical_issues': 0,
            'high_issues': 0,
            'medium_issues': 0,
            'low_issues': 0,
            'analysis_coverage': {}
        }
        
        # Count by severity
        for vuln in vulnerabilities:
            severity = vuln.get('severity', 'MEDIUM').upper()
            if severity == 'CRITICAL':
                metrics['critical_issues'] += 1
            elif severity == 'HIGH':
                metrics['high_issues'] += 1
            elif severity == 'MEDIUM':
                metrics['medium_issues'] += 1
            elif severity == 'LOW':
                metrics['low_issues'] += 1
        
        # Calculate vulnerability density (vulns per file)
        ast_rep = scan_results.get('ast_representation', {})
        file_count = ast_rep.get('file_count', 1) if isinstance(ast_rep, dict) else 1
        if file_count > 0:
            metrics['vulnerability_density'] = round(len(vulnerabilities) / file_count, 2)
        
        # Analysis coverage
        metrics['analysis_coverage'] = {
            'ast_analysis': bool(scan_results.get('ast_representation')),
            'static_analysis': bool(scan_results.get('static_findings')),
            'maf_workflow': bool(scan_results.get('maf_workflow')),
            'llm_analysis': bool(scan_results.get('llm_analysis'))
        }
        
        return metrics
