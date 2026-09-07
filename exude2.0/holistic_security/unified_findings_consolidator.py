"""
Unified Findings Consolidator
Consolidates findings from source code, libraries, and logs together
Prioritizes based on COMBINED context (not separately)
"""

import json
from typing import Dict, List, Tuple, Any
from datetime import datetime
from collections import defaultdict

class UnifiedFindingsConsolidator:
    """
    Consolidates and prioritizes findings from:
    1. Source code vulnerabilities
    2. Library/dependency vulnerabilities
    3. Log alerts/patterns
    
    Key Principle: Context from codebase AND alerts together (not separately)
    """
    
    def __init__(self, software_context: Dict = None):
        """
        Initialize with software context
        
        Args:
            software_context: Software characteristics that inform prioritization
        """
        self.software_context = software_context or {}
        
        # Vulnerability type mappings (code -> log patterns)
        self.vuln_type_mappings = {
            'sql_injection': {
                'code_patterns': ['execute(', 'query(', 'cursor.execute('],
                'log_patterns': ["' OR '1'='1", 'UNION SELECT', ';--', 'DROP TABLE'],
                'severity_base': 25.0
            },
            'idor': {
                'code_patterns': ['/users/', '/orders/', 'user_id', 'order_id'],
                'log_patterns': ['/api/users/', '/api/orders/', 'sequential_id'],
                'severity_base': 20.0
            },
            'command_injection': {
                'code_patterns': ['subprocess.run(', 'os.system(', 'shell=True'],
                'log_patterns': ['rm -rf', 'cat /etc', 'whoami', '; ls'],
                'severity_base': 30.0
            },
            'ssrf': {
                'code_patterns': ['urlopen(', 'requests.get(', 'urllib'],
                'log_patterns': ['internal:', 'localhost:', 'file://', '127.0.0.1'],
                'severity_base': 22.0
            },
            'xss': {
                'code_patterns': ['innerHTML', 'document.write', 'eval('],
                'log_patterns': ['<script>', 'javascript:', 'onerror='],
                'severity_base': 18.0
            },
            'auth_bypass': {
                'code_patterns': ['is_authenticated', 'check_permission', 'authorize'],
                'log_patterns': ['401', '403', 'Unauthorized', 'Forbidden'],
                'severity_base': 28.0
            }
        }
    
    def consolidate_findings(
        self,
        code_findings: List[Dict],
        library_findings: List[Dict],
        log_findings: List[Dict]
    ) -> Dict[str, Any]:
        """
        Consolidate findings from all sources with unified prioritization
        
        Args:
            code_findings: Vulnerabilities found in source code
            library_findings: Vulnerabilities in dependencies/libraries
            log_findings: Security patterns/alerts from logs
        
        Returns:
            Consolidated findings with unified priority scores
        """
        print("[CONSOLIDATION] Consolidating findings from all sources...")
        
        # Step 1: Map findings by vulnerability type
        code_by_type = self._map_findings_by_type(code_findings, 'code')
        library_by_type = self._map_findings_by_type(library_findings, 'library')
        log_by_type = self._map_findings_by_type(log_findings, 'log')
        
        # Step 2: Cross-reference and correlate
        correlated = self._correlate_findings(code_by_type, library_by_type, log_by_type)
        
        # Step 3: Calculate unified priority scores
        prioritized = self._calculate_unified_priority(correlated)
        
        # Step 4: Generate consolidated report
        consolidated = {
            'timestamp': datetime.utcnow().isoformat(),
            'total_findings': {
                'code': len(code_findings),
                'library': len(library_findings),
                'log': len(log_findings),
                'consolidated': len(prioritized)
            },
            'correlated_findings': prioritized,
            'insights': self._generate_insights(prioritized),
            'recommendations': self._generate_recommendations(prioritized)
        }
        
        print(f"[CONSOLIDATION] Consolidated {len(prioritized)} findings")
        print(f"  Code: {len(code_findings)}, Library: {len(library_findings)}, Log: {len(log_findings)}")
        
        return consolidated
    
    def _map_findings_by_type(self, findings: List[Dict], source: str) -> Dict[str, List[Dict]]:
        """Map findings by vulnerability type"""
        mapped = defaultdict(list)
        
        for finding in findings:
            # Determine vulnerability type
            vuln_type = self._classify_vulnerability(finding, source)
            if vuln_type:
                finding['_source'] = source
                finding['_vuln_type'] = vuln_type
                mapped[vuln_type].append(finding)
        
        return dict(mapped)
    
    def _classify_vulnerability(self, finding: Dict, source: str) -> str:
        """Classify vulnerability type from finding"""
        text = json.dumps(finding).lower()
        
        # Check each vulnerability type
        for vuln_type, patterns in self.vuln_type_mappings.items():
            if source == 'code':
                check_patterns = patterns['code_patterns']
            elif source == 'log':
                check_patterns = patterns['log_patterns']
            else:  # library
                # Libraries usually have CVE descriptions
                check_patterns = patterns['code_patterns'] + patterns['log_patterns']
            
            if any(pattern.lower() in text for pattern in check_patterns):
                return vuln_type
        
        # Fallback classification
        if 'sql' in text or 'database' in text:
            return 'sql_injection'
        elif 'command' in text or 'exec' in text:
            return 'command_injection'
        elif 'auth' in text or 'permission' in text:
            return 'auth_bypass'
        elif 'url' in text or 'http' in text:
            return 'ssrf'
        
        return 'unknown'
    
    def _correlate_findings(
        self,
        code_by_type: Dict[str, List[Dict]],
        library_by_type: Dict[str, List[Dict]],
        log_by_type: Dict[str, List[Dict]]
    ) -> List[Dict]:
        """
        Correlate findings across sources
        
        Key: If code has vulnerability AND logs show attempts, priority increases
        """
        correlated = []
        
        # Get all vulnerability types
        all_types = set(code_by_type.keys()) | set(library_by_type.keys()) | set(log_by_type.keys())
        
        for vuln_type in all_types:
            code_findings = code_by_type.get(vuln_type, [])
            library_findings = library_by_type.get(vuln_type, [])
            log_findings = log_by_type.get(vuln_type, [])
            
            # Create correlated finding
            correlated_finding = {
                'vulnerability_type': vuln_type,
                'code_evidence': code_findings,
                'library_evidence': library_findings,
                'log_evidence': log_findings,
                'correlation_strength': self._calculate_correlation_strength(
                    code_findings, library_findings, log_findings
                ),
                'context': self._build_context(vuln_type, code_findings, log_findings)
            }
            
            correlated.append(correlated_finding)
        
        return correlated
    
    def _calculate_correlation_strength(
        self,
        code_findings: List[Dict],
        library_findings: List[Dict],
        log_findings: List[Dict]
    ) -> str:
        """
        Calculate how strongly findings correlate
        
        Returns: 'strong', 'moderate', 'weak', 'none'
        """
        has_code = len(code_findings) > 0
        has_library = len(library_findings) > 0
        has_log = len(log_findings) > 0
        
        # Strong: Code + Log (vulnerability exists AND being exploited)
        if has_code and has_log:
            return 'strong'
        
        # Moderate: Code + Library (vulnerability exists in code, library has CVE)
        if has_code and has_library:
            return 'moderate'
        
        # Moderate: Library + Log (library vulnerable, logs show attempts)
        if has_library and has_log:
            return 'moderate'
        
        # Weak: Only one source
        if has_code or has_library or has_log:
            return 'weak'
        
        return 'none'
    
    def _build_context(
        self,
        vuln_type: str,
        code_findings: List[Dict],
        log_findings: List[Dict]
    ) -> Dict:
        """Build unified context from code and logs"""
        context = {
            'vulnerability_type': vuln_type,
            'code_location': None,
            'log_evidence': None,
            'exploit_attempts': 0,
            'severity_adjustment': 0.0
        }
        
        # Extract code location
        if code_findings:
            first_code = code_findings[0]
            context['code_location'] = {
                'file': first_code.get('file', 'unknown'),
                'line': first_code.get('line', 'unknown'),
                'function': first_code.get('function', 'unknown')
            }
        
        # Extract log evidence
        if log_findings:
            context['log_evidence'] = {
                'count': len(log_findings),
                'recent_attempts': log_findings[:5],  # Most recent 5
                'services_affected': list(set(f.get('Service', 'unknown') for f in log_findings))
            }
            context['exploit_attempts'] = len(log_findings)
        
        # Severity adjustment: If code has vuln AND logs show attempts, increase severity
        if code_findings and log_findings:
            # Strong correlation = higher severity
            base_severity = self.vuln_type_mappings.get(vuln_type, {}).get('severity_base', 20.0)
            context['severity_adjustment'] = base_severity * 0.5  # 50% increase
        
        return context
    
    def _calculate_unified_priority(self, correlated: List[Dict]) -> List[Dict]:
        """
        Calculate unified priority score considering ALL sources together
        
        Priority increases when:
        - Code has vulnerability AND logs show attempts (strongest)
        - Code has vulnerability AND library has CVE (moderate)
        - Logs show attempts but no code vulnerability (investigate)
        """
        prioritized = []
        
        for finding in correlated:
            vuln_type = finding['vulnerability_type']
            correlation = finding['correlation_strength']
            context = finding['context']
            
            # Base score from vulnerability type
            base_score = self.vuln_type_mappings.get(vuln_type, {}).get('severity_base', 20.0)
            
            # Correlation multiplier
            correlation_multipliers = {
                'strong': 1.5,    # Code + Log = highest priority
                'moderate': 1.2,  # Code + Library or Library + Log
                'weak': 1.0,     # Single source
                'none': 0.5      # No correlation
            }
            multiplier = correlation_multipliers.get(correlation, 1.0)
            
            # Context adjustments
            context_bonus = 0.0
            
            # If code exists AND logs show attempts, significant bonus
            if finding['code_evidence'] and finding['log_evidence']:
                context_bonus += 20.0
                finding['priority_reason'] = 'Code vulnerability with active exploit attempts in logs'
            
            # If library has CVE AND code uses it, bonus
            elif finding['library_evidence'] and finding['code_evidence']:
                context_bonus += 15.0
                finding['priority_reason'] = 'Vulnerable library used in code'
            
            # If logs show attempts but no code vulnerability, still important
            elif finding['log_evidence'] and not finding['code_evidence']:
                context_bonus += 10.0
                finding['priority_reason'] = 'Exploit attempts detected, code review needed'
            
            # Software context adjustment
            software_bonus = self._apply_software_context(vuln_type, finding)
            context_bonus += software_bonus
            
            # Calculate final score
            final_score = (base_score * multiplier) + context_bonus
            final_score = min(100.0, max(0.0, final_score))
            
            finding['unified_priority_score'] = final_score
            finding['priority_breakdown'] = {
                'base_score': base_score,
                'correlation_multiplier': multiplier,
                'context_bonus': context_bonus,
                'final_score': final_score
            }
            
            prioritized.append(finding)
        
        # Sort by unified priority (descending)
        prioritized.sort(key=lambda x: x['unified_priority_score'], reverse=True)
        
        return prioritized
    
    def _apply_software_context(self, vuln_type: str, finding: Dict) -> float:
        """Apply software context to adjust priority"""
        bonus = 0.0
        
        # Check if vulnerability affects critical components
        code_evidence = finding.get('code_evidence', [])
        log_evidence = finding.get('log_evidence', [])
        
        critical_components = [c.lower() for c in self.software_context.get('critical_components', [])]
        business_critical = [b.lower() for b in self.software_context.get('business_critical', [])]
        
        # Check code locations
        for code_finding in code_evidence:
            file_path = code_finding.get('file', '').lower()
            if any(component in file_path for component in critical_components):
                bonus += 10.0
            if any(business in file_path for business in business_critical):
                bonus += 8.0
        
        # Check log services
        for log_finding in log_evidence:
            service = log_finding.get('Service', '').lower()
            if service in critical_components:
                bonus += 10.0
        
        # Authentication is critical
        if vuln_type == 'auth_bypass' and self.software_context.get('authentication') == 'critical':
            bonus += 15.0
        
        return bonus
    
    def _generate_insights(self, prioritized: List[Dict]) -> List[str]:
        """Generate insights from consolidated findings"""
        insights = []
        
        # Count strong correlations
        strong_correlations = [f for f in prioritized if f['correlation_strength'] == 'strong']
        if strong_correlations:
            insights.append(
                f"Found {len(strong_correlations)} vulnerabilities with active exploit attempts "
                f"(code vulnerability + log evidence) - IMMEDIATE ACTION REQUIRED"
            )
        
        # Count code-only findings
        code_only = [f for f in prioritized if f['code_evidence'] and not f['log_evidence']]
        if code_only:
            insights.append(
                f"Found {len(code_only)} code vulnerabilities with no log evidence yet - "
                f"Preventive fixes recommended"
            )
        
        # Count log-only findings
        log_only = [f for f in prioritized if f['log_evidence'] and not f['code_evidence']]
        if log_only:
            insights.append(
                f"Found {len(log_only)} exploit attempts in logs with no matching code vulnerability - "
                f"Code review recommended to verify protection"
            )
        
        # Top vulnerability types
        vuln_counts = defaultdict(int)
        for finding in prioritized[:10]:  # Top 10
            vuln_counts[finding['vulnerability_type']] += 1
        
        if vuln_counts:
            top_vuln = max(vuln_counts.items(), key=lambda x: x[1])
            insights.append(
                f"Most common vulnerability type: {top_vuln[0]} ({top_vuln[1]} occurrences) - "
                f"Focus remediation efforts here"
            )
        
        return insights
    
    def _generate_recommendations(self, prioritized: List[Dict]) -> List[str]:
        """Generate prioritized recommendations"""
        recommendations = []
        
        # Top 5 findings
        top_findings = prioritized[:5]
        
        for i, finding in enumerate(top_findings, 1):
            vuln_type = finding['vulnerability_type']
            correlation = finding['correlation_strength']
            
            if correlation == 'strong':
                rec = (
                    f"[PRIORITY {i}] {vuln_type.upper()}: Code vulnerability with active exploit attempts. "
                    f"Fix immediately - attackers are targeting this."
                )
            elif correlation == 'moderate':
                rec = (
                    f"[PRIORITY {i}] {vuln_type.upper()}: Code/library vulnerability detected. "
                    f"Fix before exploitation."
                )
            else:
                rec = (
                    f"[PRIORITY {i}] {vuln_type.upper()}: Potential vulnerability. "
                    f"Review and fix."
                )
            
            recommendations.append(rec)
        
        return recommendations


