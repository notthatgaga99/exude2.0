"""
Log Prioritization Engine
Prioritizes logs based on software context, security relevance, and exploitability
"""

import pandas as pd
from pathlib import Path
from typing import Dict, List, Tuple
import json
from datetime import datetime

class LogPrioritizationEngine:
    """
    Prioritizes logs based on:
    1. Security relevance (injection, IDOR, auth failures)
    2. Software context (what the software does)
    3. Severity (critical, high, medium, low)
    4. Exploitability (can it be exploited?)
    5. Frequency (rare patterns = higher priority)
    """
    
    def __init__(self, software_context: Dict = None):
        """
        Initialize with software context
        
        Args:
            software_context: Dict with software characteristics
                - architecture: microservices, monolith, etc.
                - critical_components: list of critical services
                - data_types: types of data handled
                - authentication: auth mechanism
                - business_critical: list of critical business functions
        """
        self.software_context = software_context or {}
        
        # Security patterns that increase priority
        self.security_patterns = {
            'sql_injection': ['SELECT', 'UNION', 'DROP TABLE', ';--', "' OR '1'='1"],
            'command_injection': ['rm -rf', 'cat /etc/passwd', 'whoami', '; ls'],
            'ssrf': ['internal:', 'localhost:', '127.0.0.1', 'file://', 'gopher://'],
            'idor': ['/users/', '/orders/', '/admin/', '/api/users/', '/api/orders/'],
            'xss': ['<script>', 'javascript:', 'onerror=', 'onclick='],
            'auth_failure': ['401', '403', 'Invalid credentials', 'Unauthorized'],
            'brute_force': ['Failed login', 'Invalid password', '401'],
            'suspicious_url': ['/admin', '/config', '/.env', '/backup', '/test']
        }
        
        # Patterns that decrease priority (noise)
        self.noise_patterns = [
            'health check',
            '/favicon.ico',
            '/robots.txt',
            'OPTIONS',
            'HEAD'
        ]
    
    def analyze_log_priority(self, log_entry: Dict) -> Tuple[float, Dict]:
        """
        Analyze a single log entry and return priority score and reasons
        
        Returns:
            (priority_score, reasons_dict)
            priority_score: 0-100 (higher = more important)
        """
        score = 0.0
        reasons = {
            'base_score': 0,
            'security_relevance': 0,
            'context_relevance': 0,
            'severity': 0,
            'exploitability': 0,
            'frequency_bonus': 0,
            'noise_penalty': 0
        }
        
        # Base score
        base_score = 10.0
        reasons['base_score'] = base_score
        score += base_score
        
        # Check security patterns
        security_score = self._check_security_patterns(log_entry)
        reasons['security_relevance'] = security_score
        score += security_score
        
        # Check software context relevance
        context_score = self._check_context_relevance(log_entry)
        reasons['context_relevance'] = context_score
        score += context_score
        
        # Check severity indicators
        severity_score = self._check_severity(log_entry)
        reasons['severity'] = severity_score
        score += severity_score
        
        # Check exploitability
        exploitability_score = self._check_exploitability(log_entry)
        reasons['exploitability'] = exploitability_score
        score += exploitability_score
        
        # Noise penalty
        noise_penalty = self._check_noise(log_entry)
        reasons['noise_penalty'] = noise_penalty
        score -= noise_penalty
        
        # Cap at 100
        score = min(100.0, max(0.0, score))
        
        return score, reasons
    
    def _check_security_patterns(self, log_entry: Dict) -> float:
        """Check for security-relevant patterns"""
        score = 0.0
        text = json.dumps(log_entry).lower()
        
        for pattern_type, patterns in self.security_patterns.items():
            for pattern in patterns:
                if pattern.lower() in text:
                    # Different weights for different pattern types
                    weights = {
                        'sql_injection': 25.0,
                        'command_injection': 30.0,
                        'ssrf': 20.0,
                        'idor': 15.0,
                        'xss': 15.0,
                        'auth_failure': 10.0,
                        'brute_force': 12.0,
                        'suspicious_url': 8.0
                    }
                    score += weights.get(pattern_type, 5.0)
                    break  # Count each pattern type only once
        
        return min(score, 50.0)  # Cap security relevance
    
    def _check_context_relevance(self, log_entry: Dict) -> float:
        """Check relevance to software context"""
        score = 0.0
        
        # Check if log is from critical component
        service = log_entry.get('Service', '').lower()
        critical_components = [c.lower() for c in self.software_context.get('critical_components', [])]
        
        if service in critical_components:
            score += 15.0
        
        # Check if log relates to business-critical functions
        url = log_entry.get('Url', '').lower()
        request_name = log_entry.get('RequestName', '').lower()
        business_critical = [f.lower() for f in self.software_context.get('business_critical', [])]
        
        for critical in business_critical:
            if critical in url or critical in request_name:
                score += 10.0
        
        # Check if log relates to authentication (if auth is critical)
        if self.software_context.get('authentication') == 'critical':
            if 'auth' in service or 'login' in url or 'token' in url:
                score += 12.0
        
        return min(score, 30.0)
    
    def _check_severity(self, log_entry: Dict) -> float:
        """Check severity indicators"""
        score = 0.0
        
        # HTTP status codes
        status_code = log_entry.get('StatusCode', 200)
        if status_code >= 500:
            score += 15.0  # Server errors
        elif status_code == 403:
            score += 10.0  # Forbidden
        elif status_code == 401:
            score += 8.0   # Unauthorized
        elif status_code >= 400:
            score += 5.0   # Client errors
        
        # Exception level
        exception_level = log_entry.get('ExceptionLevel', '').lower()
        if exception_level == 'critical':
            score += 20.0
        elif exception_level == 'error':
            score += 15.0
        elif exception_level == 'warning':
            score += 5.0
        
        # Success flag
        if log_entry.get('Success') == False:
            score += 8.0
        
        return min(score, 30.0)
    
    def _check_exploitability(self, log_entry: Dict) -> float:
        """Check if log indicates exploitable vulnerability"""
        score = 0.0
        
        # Check for actual exploit attempts
        url = log_entry.get('Url', '') + log_entry.get('RequestName', '')
        text = json.dumps(log_entry).lower()
        
        # SQL injection attempts
        if any(pattern in url.lower() for pattern in ["' or '1'='1", 'union select', '; drop']):
            score += 20.0
        
        # Command injection attempts
        if any(pattern in text for pattern in ['rm -rf', 'cat /etc', 'whoami']):
            score += 25.0
        
        # SSRF attempts
        if any(pattern in url.lower() for pattern in ['internal:', 'localhost:', 'file://']):
            score += 18.0
        
        # IDOR attempts (sequential IDs)
        import re
        idor_patterns = re.findall(r'/(users|orders|admin)/(\d+)', url.lower())
        if idor_patterns:
            score += 12.0
        
        return min(score, 25.0)
    
    def _check_noise(self, log_entry: Dict) -> float:
        """Check if log is noise (should be deprioritized)"""
        penalty = 0.0
        
        url = log_entry.get('Url', '').lower()
        request_name = log_entry.get('RequestName', '').lower()
        text = json.dumps(log_entry).lower()
        
        for noise_pattern in self.noise_patterns:
            if noise_pattern.lower() in url or noise_pattern.lower() in request_name:
                penalty += 5.0
        
        # Health checks
        if 'health' in url or 'ping' in url:
            penalty += 8.0
        
        # Successful requests to non-critical endpoints
        if log_entry.get('Success') == True and log_entry.get('StatusCode') == 200:
            if not any(pattern in text for pattern in ['auth', 'order', 'payment', 'user']):
                penalty += 3.0
        
        return min(penalty, 20.0)
    
    def prioritize_logs(self, logs: List[Dict], top_n: int = None) -> List[Tuple[Dict, float, Dict]]:
        """
        Prioritize a list of logs
        
        Returns:
            List of (log_entry, priority_score, reasons) tuples, sorted by priority
        """
        prioritized = []
        
        for log_entry in logs:
            score, reasons = self.analyze_log_priority(log_entry)
            prioritized.append((log_entry, score, reasons))
        
        # Sort by priority (descending)
        prioritized.sort(key=lambda x: x[1], reverse=True)
        
        if top_n:
            prioritized = prioritized[:top_n]
        
        return prioritized
    
    def prioritize_log_file(self, log_file: Path, output_file: Path = None, top_n: int = 100) -> pd.DataFrame:
        """
        Prioritize logs from a CSV file
        
        Returns:
            DataFrame with prioritized logs
        """
        df = pd.read_csv(log_file)
        logs = df.to_dict('records')
        
        prioritized = self.prioritize_logs(logs, top_n=top_n)
        
        # Create result DataFrame
        results = []
        for log_entry, score, reasons in prioritized:
            result = log_entry.copy()
            result['PriorityScore'] = score
            result['PriorityReasons'] = json.dumps(reasons)
            results.append(result)
        
        result_df = pd.DataFrame(results)
        
        if output_file:
            result_df.to_csv(output_file, index=False)
        
        return result_df
    
    def generate_prioritization_report(self, prioritized_logs: List[Tuple[Dict, float, Dict]]) -> Dict:
        """Generate a report on log prioritization"""
        report = {
            'total_logs': len(prioritized_logs),
            'high_priority': sum(1 for _, score, _ in prioritized_logs if score >= 70),
            'medium_priority': sum(1 for _, score, _ in prioritized_logs if 40 <= score < 70),
            'low_priority': sum(1 for _, score, _ in prioritized_logs if score < 40),
            'top_threats': [],
            'security_patterns_found': {},
            'recommendations': []
        }
        
        # Analyze top threats
        for log_entry, score, reasons in prioritized_logs[:10]:
            if score >= 50:
                threat_info = {
                    'priority_score': score,
                    'service': log_entry.get('Service', 'unknown'),
                    'url': log_entry.get('Url', log_entry.get('RequestName', 'unknown')),
                    'reasons': reasons
                }
                report['top_threats'].append(threat_info)
        
        # Count security patterns
        for log_entry, score, reasons in prioritized_logs:
            if reasons.get('security_relevance', 0) > 0:
                # Determine which pattern
                text = json.dumps(log_entry).lower()
                for pattern_type in self.security_patterns.keys():
                    if any(p.lower() in text for p in self.security_patterns[pattern_type]):
                        report['security_patterns_found'][pattern_type] = \
                            report['security_patterns_found'].get(pattern_type, 0) + 1
                        break
        
        # Generate recommendations
        if report['security_patterns_found'].get('sql_injection', 0) > 0:
            report['recommendations'].append('Implement parameterized queries to prevent SQL injection')
        
        if report['security_patterns_found'].get('command_injection', 0) > 0:
            report['recommendations'].append('Validate and sanitize command inputs')
        
        if report['security_patterns_found'].get('idor', 0) > 0:
            report['recommendations'].append('Implement authorization checks for resource access')
        
        return report


