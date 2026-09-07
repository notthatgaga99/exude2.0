"""
Code-Log Correlation Engine
Correlates code AST with logs to adjust alert severity based on system architecture
"""

import logging
from typing import Dict, List, Any, Optional, Tuple
from enum import Enum

logger = logging.getLogger(__name__)


class Severity(Enum):
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0


class CodeLogCorrelationEngine:
    """
    Correlates code AST with logs to adjust alert severity
    
    Key Insight: Alert severity is context-dependent
    - Standard alert: "SQL Injection" = MEDIUM
    - But in YOUR system:
      * Code AST: vulnerable function in authentication module
      * Logs: 1000+ failed login attempts
      * Architecture: Authentication is critical
    - Adjusted: HIGH (not MEDIUM)
    """
    
    # Critical components that escalate severity
    CRITICAL_COMPONENTS = [
        'authentication', 'auth', 'login', 'session',
        'payment', 'billing', 'transaction',
        'user_data', 'personal_data', 'pii',
        'admin', 'administrator', 'privilege',
        'api_key', 'secret', 'credential'
    ]
    
    # Exploitation patterns in logs
    EXPLOITATION_PATTERNS = {
        'sql_injection': ['union select', 'or 1=1', 'drop table', 'exec('],
        'xss': ['<script>', 'javascript:', 'onerror=', 'alert('],
        'command_injection': ['; rm', '| cat', '$(whoami)', '`ls`'],
        'idor': ['unauthorized', 'forbidden', '403', 'access denied'],
        'brute_force': ['failed login', 'authentication failed', 'invalid credentials'],
        'ssrf': ['localhost', '127.0.0.1', 'internal', 'private ip']
    }
    
    def __init__(self):
        self.correlation_rules = self._load_correlation_rules()
    
    def correlate_and_adjust(
        self, 
        alert: Dict[str, Any], 
        code_ast: Optional[Dict[str, Any]] = None,
        logs: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """
        Correlate alert with code and logs to adjust severity
        
        Args:
            alert: Security alert with type, severity, location
            code_ast: AST representation of codebase
            logs: Log entries from system
        
        Returns:
            Adjusted alert with new severity and reasoning
        """
        original_severity = self._parse_severity(alert.get('severity', 'MEDIUM'))
        adjusted_severity = original_severity
        reasoning = []
        correlations = {}
        
        # 1. Assess code architecture impact
        if code_ast:
            code_impact = self._assess_code_impact(alert, code_ast)
            correlations['code_impact'] = code_impact
            
            if code_impact['is_critical']:
                adjusted_severity = self._escalate_severity(adjusted_severity)
                reasoning.append(
                    f"Code in critical component: {code_impact['component']} "
                    f"(escalated from {original_severity.name} to {adjusted_severity.name})"
                )
            
            if code_impact['is_publicly_accessible']:
                adjusted_severity = self._escalate_severity(adjusted_severity)
                reasoning.append(
                    f"Code is publicly accessible API endpoint "
                    f"(escalated to {adjusted_severity.name})"
                )
        
        # 2. Assess log patterns (active exploitation)
        if logs:
            log_impact = self._assess_log_impact(alert, logs)
            correlations['log_impact'] = log_impact
            
            if log_impact['active_exploitation']:
                adjusted_severity = self._escalate_severity(adjusted_severity, steps=2)
                reasoning.append(
                    f"Active exploitation detected: {log_impact['evidence']} "
                    f"({log_impact['frequency']} occurrences) "
                    f"(escalated to {adjusted_severity.name})"
                )
            
            if log_impact['high_frequency']:
                adjusted_severity = self._escalate_severity(adjusted_severity)
                reasoning.append(
                    f"High frequency of related events: {log_impact['frequency']} "
                    f"(escalated to {adjusted_severity.name})"
                )
        
        # 3. Assess system architecture impact
        if code_ast:
            arch_impact = self._assess_architecture_impact(alert, code_ast)
            correlations['arch_impact'] = arch_impact
            
            if arch_impact['high_risk_pattern']:
                adjusted_severity = self._escalate_severity(adjusted_severity)
                reasoning.append(
                    f"High-risk architecture pattern: {arch_impact['pattern']} "
                    f"(escalated to {adjusted_severity.name})"
                )
        
        # 4. Apply correlation rules
        rule_adjustments = self._apply_correlation_rules(alert, code_ast, logs)
        if rule_adjustments:
            for rule_name, adjustment in rule_adjustments.items():
                if adjustment['escalate']:
                    adjusted_severity = self._escalate_severity(adjusted_severity)
                    reasoning.append(f"Rule '{rule_name}': {adjustment['reason']}")
        
        return {
            'original_severity': original_severity.name,
            'adjusted_severity': adjusted_severity.name,
            'severity_change': self._calculate_severity_change(original_severity, adjusted_severity),
            'reasoning': reasoning,
            'correlations': correlations,
            'alert': alert
        }
    
    def _assess_code_impact(self, alert: Dict, code_ast: Dict) -> Dict:
        """Assess how code structure affects alert severity"""
        # Find vulnerable code in AST
        vulnerable_functions = self._find_vulnerable_functions(alert, code_ast)
        
        # Check if in critical component
        is_critical = False
        component = None
        
        for func in vulnerable_functions:
            module_path = func.get('module', '').lower()
            file_path = func.get('file_path', '').lower()
            
            for critical in self.CRITICAL_COMPONENTS:
                if critical in module_path or critical in file_path:
                    is_critical = True
                    component = func.get('module', func.get('file_path', 'unknown'))
                    break
            
            if is_critical:
                break
        
        # Check if publicly accessible (API endpoint)
        is_publicly_accessible = any(
            'api' in func.get('module', '').lower() or 
            'endpoint' in func.get('name', '').lower() or
            'route' in func.get('name', '').lower()
            for func in vulnerable_functions
        )
        
        return {
            'is_critical': is_critical,
            'component': component,
            'functions': vulnerable_functions,
            'is_publicly_accessible': is_publicly_accessible,
            'function_count': len(vulnerable_functions)
        }
    
    def _assess_log_impact(self, alert: Dict, logs: List[Dict]) -> Dict:
        """Assess how logs show active exploitation"""
        alert_type = alert.get('type', '').lower()
        
        # Get relevant patterns for this alert type
        patterns = self.EXPLOITATION_PATTERNS.get(alert_type, [])
        
        # Search logs for exploitation patterns
        exploitation_events = []
        for log in logs:
            log_text = str(log).lower()
            
            for pattern in patterns:
                if pattern in log_text:
                    exploitation_events.append({
                        'pattern': pattern,
                        'log': log,
                        'timestamp': log.get('TimeGenerated', log.get('timestamp', 'unknown'))
                    })
        
        # Check frequency
        frequency = len(exploitation_events)
        high_frequency = frequency > 10  # Threshold
        
        return {
            'active_exploitation': len(exploitation_events) > 0,
            'evidence': [e['pattern'] for e in exploitation_events[:5]],  # Top 5
            'frequency': frequency,
            'high_frequency': high_frequency,
            'events': exploitation_events[:10]  # Top 10 events
        }
    
    def _assess_architecture_impact(self, alert: Dict, code_ast: Dict) -> Dict:
        """Assess system architecture impact"""
        # Check for high-risk architecture patterns
        high_risk_patterns = []
        
        # Pattern 1: No authentication on sensitive endpoint
        vulnerable_functions = self._find_vulnerable_functions(alert, code_ast)
        for func in vulnerable_functions:
            if 'api' in func.get('module', '').lower():
                # Check if authentication is present (simplified)
                if 'auth' not in func.get('module', '').lower():
                    high_risk_patterns.append('no_auth_on_api')
        
        # Pattern 2: Direct database access without ORM
        if 'sql' in alert.get('type', '').lower():
            for func in vulnerable_functions:
                if 'cursor' in func.get('code', '').lower() or 'execute' in func.get('code', '').lower():
                    high_risk_patterns.append('direct_db_access')
        
        return {
            'high_risk_pattern': len(high_risk_patterns) > 0,
            'patterns': high_risk_patterns,
            'risk_level': 'high' if high_risk_patterns else 'medium'
        }
    
    def _find_vulnerable_functions(self, alert: Dict, code_ast: Dict) -> List[Dict]:
        """Find functions in AST that match the alert"""
        vulnerable_functions = []
        
        # Get alert location
        alert_file = alert.get('file_path', '')
        alert_line = alert.get('line_number', 0)
        
        # Search AST for matching functions
        if 'files' in code_ast:
            for file_data in code_ast['files']:
                file_path = file_data.get('file_path', '')
                
                if alert_file in file_path or file_path in alert_file:
                    # Get functions from this file
                    ast_rep = file_data.get('ast_representation', [])
                    for node in ast_rep:
                        if node.get('node_type') == 'Function':
                            func_line = node.get('line_number', 0)
                            
                            # Check if function is near alert location
                            if abs(func_line - alert_line) < 50:  # Within 50 lines
                                vulnerable_functions.append({
                                    'name': node.get('node_description', ''),
                                    'module': file_path,
                                    'file_path': file_path,
                                    'line_number': func_line,
                                    'code': node.get('code_snippet', '')
                                })
        
        return vulnerable_functions
    
    def _apply_correlation_rules(self, alert: Dict, code_ast: Optional[Dict], logs: Optional[List]) -> Dict:
        """Apply specific correlation rules"""
        adjustments = {}
        
        alert_type = alert.get('type', '').lower()
        
        # Rule 1: Authentication + Failed Logins = HIGH
        if 'auth' in alert_type or 'login' in alert_type:
            if logs:
                failed_logins = sum(
                    1 for log in logs 
                    if 'failed' in str(log).lower() and 'login' in str(log).lower()
                )
                if failed_logins > 5:
                    adjustments['auth_failed_logins'] = {
                        'escalate': True,
                        'reason': f'{failed_logins} failed login attempts detected'
                    }
        
        # Rule 2: Payment + Errors = HIGH
        if 'payment' in alert_type or 'transaction' in alert_type:
            if code_ast:
                # Check if in payment module
                if any('payment' in str(f.get('module', '')).lower() 
                       for f in self._find_vulnerable_functions(alert, code_ast)):
                    adjustments['payment_critical'] = {
                        'escalate': True,
                        'reason': 'Vulnerability in payment processing module'
                    }
        
        return adjustments
    
    def _escalate_severity(self, severity: Severity, steps: int = 1) -> Severity:
        """Escalate severity by N steps"""
        try:
            current_value = severity.value
            new_value = min(4, current_value + steps)  # Cap at CRITICAL
            return Severity(new_value)
        except:
            return Severity.HIGH  # Default to HIGH if error
    
    def _parse_severity(self, severity: str) -> Severity:
        """Parse severity string to enum"""
        severity_upper = severity.upper()
        try:
            return Severity[severity_upper]
        except KeyError:
            # Try to map common variations
            if 'critical' in severity_upper:
                return Severity.CRITICAL
            elif 'high' in severity_upper:
                return Severity.HIGH
            elif 'medium' in severity_upper:
                return Severity.MEDIUM
            elif 'low' in severity_upper:
                return Severity.LOW
            else:
                return Severity.MEDIUM  # Default
    
    def _calculate_severity_change(self, original: Severity, adjusted: Severity) -> str:
        """Calculate how severity changed"""
        change = adjusted.value - original.value
        if change > 0:
            return f"Escalated by {change} level(s)"
        elif change < 0:
            return f"De-escalated by {abs(change)} level(s)"
        else:
            return "No change"
    
    def _load_correlation_rules(self) -> Dict:
        """Load correlation rules (can be extended)"""
        return {
            'auth_failed_logins': {
                'condition': lambda a, c, l: 'auth' in a.get('type', '').lower() and l,
                'action': 'escalate'
            },
            'payment_critical': {
                'condition': lambda a, c, l: 'payment' in a.get('type', '').lower() and c,
                'action': 'escalate'
            }
        }


def main():
    """Test correlation engine"""
    engine = CodeLogCorrelationEngine()
    
    # Example alert
    alert = {
        'type': 'SQL Injection',
        'severity': 'MEDIUM',
        'file_path': 'api/auth.py',
        'line_number': 45,
        'description': 'SQL injection vulnerability in login function'
    }
    
    # Example code AST (simplified)
    code_ast = {
        'files': [{
            'file_path': 'api/auth.py',
            'ast_representation': [{
                'node_type': 'Function',
                'node_description': 'login_user',
                'line_number': 40,
                'code_snippet': 'def login_user(username, password): ...'
            }]
        }]
    }
    
    # Example logs
    logs = [
        {'TimeGenerated': '2025-11-25T10:00:00Z', 'Message': 'Failed login attempt'},
        {'TimeGenerated': '2025-11-25T10:01:00Z', 'Message': 'Failed login attempt'},
        {'TimeGenerated': '2025-11-25T10:02:00Z', 'Message': 'SQL error: union select'},
    ]
    
    # Correlate
    result = engine.correlate_and_adjust(alert, code_ast, logs)
    
    print("Original Severity:", result['original_severity'])
    print("Adjusted Severity:", result['adjusted_severity'])
    print("Change:", result['severity_change'])
    print("\nReasoning:")
    for reason in result['reasoning']:
        print(f"  - {reason}")


if __name__ == "__main__":
    main()


