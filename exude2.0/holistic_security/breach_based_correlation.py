"""
Breach-Based Correlation Engine
Uses real-world breach patterns to dynamically weight and adjust severity
Based on: Equifax, SolarWinds, Log4j, Capital One, Marriott breaches
"""

import logging
from typing import Dict, List, Any, Optional
from enum import Enum
import re

# Import security news analyzer for dynamic adjustments
try:
    from holistic_security.security_news_analyzer import SecurityNewsAnalyzer
    SECURITY_NEWS_AVAILABLE = True
except ImportError:
    SECURITY_NEWS_AVAILABLE = False
    logger.warning("SecurityNewsAnalyzer not available")

logger = logging.getLogger(__name__)


class Severity(Enum):
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    INFO = 0


# Real-World Breach Pattern Weights

# Pattern 1: Equifax - PII + No Validation + Direct DB Access
COMPONENT_WEIGHTS = {
    'authentication': 3.0,      # Equifax, Log4j pattern
    'payment': 3.0,            # Financial data
    'pii_storage': 3.0,        # Equifax, Marriott pattern
    'customer_data': 3.0,      # Marriott pattern
    'infrastructure': 2.5,     # SolarWinds pattern
    'cloud_metadata': 2.5,     # Capital One pattern
    'database': 2.0,          # Marriott pattern
    'api_endpoint': 1.5,      # Public access
    'update_mechanism': 2.0,  # SolarWinds pattern
    'logging': 1.5,           # Log4j pattern
    'internal': 1.0           # Default
}

# Pattern 2: Code Design Issues from Breaches
DESIGN_ISSUE_WEIGHTS = {
    'no_input_validation': 2.0,        # Equifax pattern
    'no_code_signing': 2.5,            # SolarWinds pattern
    'no_sanitization': 2.0,             # Log4j pattern
    'no_network_segmentation': 2.5,    # Capital One pattern
    'shared_credentials': 2.5,         # Marriott pattern
    'direct_db_access': 1.5,           # Equifax pattern
    'no_access_controls': 2.0,         # Marriott pattern
    'no_orm': 1.5,                     # Direct SQL
    'user_input_logged': 2.0,          # Log4j pattern
    'default': 1.0
}

# Pattern 3: Log Patterns from Breaches
LOG_PATTERN_WEIGHTS = {
    'data_exfiltration': 3.0,          # Equifax, Marriott
    'metadata_access': 2.5,            # Capital One
    'jndi_ldap_attempts': 2.5,         # Log4j
    'bulk_data_access': 2.5,           # Marriott
    'unauthorized_queries': 2.0,       # Marriott
    'unusual_traffic': 1.5,            # SolarWinds
    'failed_auth_high_freq': 2.0,      # Brute force
    'sql_injection_attempts': 2.5,     # SQL injection
    'default': 1.0
}

# Pattern 4: Architecture Patterns from Breaches
ARCHITECTURE_WEIGHTS = {
    'critical_infrastructure': 3.0,    # SolarWinds
    'cloud_metadata_access': 2.5,      # Capital One
    'customer_data': 3.0,              # Equifax, Marriott
    'authentication_flow': 2.5,        # Log4j
    'update_mechanism': 2.0,          # SolarWinds
    'reservation_system': 2.5,        # Marriott
    'network_monitoring': 2.5,        # SolarWinds
    'default': 1.0
}

SEVERITY_SCORES = {
    'CRITICAL': 4.0,
    'HIGH': 3.0,
    'MEDIUM': 2.0,
    'LOW': 1.0,
    'INFO': 0.0
}


class BreachBasedCorrelationEngine:
    """
    Correlation engine based on real-world breach patterns
    
    Learns from:
    - Equifax: PII + No validation + Direct DB = CRITICAL
    - SolarWinds: Critical infrastructure + No signing = CRITICAL
    - Log4j: Auth flow + User input logging + RCE = CRITICAL
    - Capital One: Cloud metadata + SSRF = CRITICAL
    - Marriott: Customer data + No access controls = CRITICAL
    """
    
    def __init__(self, enable_dynamic_learning: bool = True):
        """
        Initialize breach-based correlation engine
        
        Args:
            enable_dynamic_learning: Enable dynamic weight adjustments from security news
        """
        self.component_weights = COMPONENT_WEIGHTS.copy()
        self.design_weights = DESIGN_ISSUE_WEIGHTS.copy()
        self.log_weights = LOG_PATTERN_WEIGHTS.copy()
        self.arch_weights = ARCHITECTURE_WEIGHTS.copy()
        
        # Security news analyzer for dynamic learning
        self.enable_dynamic_learning = enable_dynamic_learning
        self.news_analyzer = None
        
        if enable_dynamic_learning and SECURITY_NEWS_AVAILABLE:
            try:
                self.news_analyzer = SecurityNewsAnalyzer()
                logger.info("Dynamic learning enabled - security news analyzer initialized")
            except Exception as e:
                logger.warning(f"Failed to initialize security news analyzer: {e}")
                self.news_analyzer = None
    
    def correlate_and_adjust(
        self,
        alert: Dict[str, Any],
        code_ast: Optional[Dict] = None,
        logs: Optional[List[Dict]] = None,
        dynamic_adjustments: Optional[Dict[str, float]] = None
    ) -> Dict[str, Any]:
        """
        Correlate alert with code and logs using breach-based weighting
        
        BIDIRECTIONAL ADJUSTMENT:
        - Code can INCREASE severity (bad code + low alert = high)
        - Code can DECREASE severity (good code + high alert = lower)
        - Clean code can contain alerts easily
        
        Args:
            alert: Alert information
            code_ast: Code AST structure
            logs: Log data
            dynamic_adjustments: Optional dynamic weight adjustments from security news
        
        Returns adjusted severity with breach pattern reasoning
        """
        original_severity = self._parse_severity(alert.get('severity', 'MEDIUM'))
        base_score = SEVERITY_SCORES.get(original_severity.name, 2.0)
        
        # Detect patterns
        component = self._detect_component(code_ast, alert) if code_ast else None
        design_issues = self._detect_design_issues(code_ast, alert) if code_ast else []
        log_patterns = self._detect_log_patterns(logs, alert) if logs else []
        arch_patterns = self._detect_architecture_patterns(code_ast, alert) if code_ast else []
        
        # Detect GOOD code practices (can REDUCE severity)
        good_practices = self._detect_good_practices(code_ast, alert) if code_ast else []
        
        # Calculate weights (with dynamic adjustments)
        component_weight = self.component_weights.get(component, 1.0) if component else 1.0
        design_weight = sum(self.design_weights.get(issue, 1.0) for issue in design_issues) / max(len(design_issues), 1)
        log_weight = sum(self.log_weights.get(pattern, 1.0) for pattern in log_patterns) / max(len(log_patterns), 1)
        arch_weight = sum(self.arch_weights.get(pattern, 1.0) for pattern in arch_patterns) / max(len(arch_patterns), 1)
        
        # Apply dynamic adjustments (from security news) - SMALL increments to avoid destabilization
        if dynamic_adjustments:
            for issue, adjustment in dynamic_adjustments.items():
                if issue in design_issues:
                    # Very small adjustment to avoid destabilization (5% of learned value)
                    design_weight += adjustment * 0.05
        
        # Get dynamic adjustments from security news (if enabled)
        if self.news_analyzer and not dynamic_adjustments:
            try:
                news_adjustments = self.news_analyzer.get_weight_adjustments()
                for issue, adjustment in news_adjustments.items():
                    if issue in design_issues:
                        # Very small adjustment (5% of learned value)
                        design_weight += adjustment * 0.05
            except Exception as e:
                logger.debug(f"Could not get dynamic adjustments: {e}")
        
        # Calculate GOOD practices weight (REDUCES severity)
        good_practices_weight = sum(self._get_good_practice_reduction(practice) for practice in good_practices)
        
        # Calculate adjusted score (BIDIRECTIONAL)
        # Base formula (can increase)
        increase_factor = (
            (component_weight * 0.3) +
            (design_weight * 0.3) +
            (log_weight * 0.2) +
            (arch_weight * 0.2)
        )
        
        # Good practices factor (can decrease)
        decrease_factor = good_practices_weight * 0.2  # Good code reduces severity
        
        # Final adjustment
        adjustment_factor = increase_factor - decrease_factor
        
        # BIDIRECTIONAL: Can increase OR decrease
        adjusted_score = base_score * (1.0 + adjustment_factor)
        
        # Clamp to valid range (0.5 to 4.0)
        adjusted_score = max(0.5, min(4.0, adjusted_score))
        adjusted_severity = self._score_to_severity(adjusted_score)
        
        # Generate breach-based reasoning
        reasoning = self._generate_breach_reasoning(
            original_severity, adjusted_severity,
            component, design_issues, log_patterns, arch_patterns, good_practices
        )
        
        return {
            'original_severity': original_severity.name,
            'adjusted_severity': adjusted_severity.name,
            'severity_change': self._calculate_change(original_severity, adjusted_severity),
            'base_score': base_score,
            'adjusted_score': adjusted_score,
            'adjustment_direction': 'increase' if adjusted_score > base_score else 'decrease' if adjusted_score < base_score else 'unchanged',
            'weights': {
                'component': component_weight,
                'design': design_weight,
                'log': log_weight,
                'architecture': arch_weight,
                'good_practices': good_practices_weight
            },
            'patterns_detected': {
                'component': component,
                'design_issues': design_issues,
                'good_practices': good_practices,
                'log_patterns': log_patterns,
                'architecture_patterns': arch_patterns
            },
            'reasoning': reasoning,
            'breach_patterns_applied': self._identify_breach_patterns(
                component, design_issues, log_patterns, arch_patterns
            )
        }
    
    def _detect_good_practices(self, code_ast: Dict, alert: Dict) -> List[str]:
        """Detect GOOD code practices that can REDUCE severity"""
        practices = []
        
        alert_file = alert.get('file_path', '')
        alert_code = alert.get('code_snippet', '')
        code_lower = alert_code.lower()
        
        # Good practice: Input validation
        if any(term in code_lower for term in ['validate', 'sanitize', 'escape', 'clean']):
            if 'no_input_validation' not in code_lower:
                practices.append('has_input_validation')
        
        # Good practice: Using ORM (not direct SQL)
        if any(term in code_lower for term in ['orm', 'sqlalchemy', 'django.orm', 'sequelize']):
            if 'cursor.execute' not in code_lower and 'db.execute' not in code_lower:
                practices.append('uses_orm')
        
        # Good practice: Parameterized queries
        if any(term in code_lower for term in ['parameterized', 'prepared statement', '?', '%s']):
            practices.append('uses_parameterized_queries')
        
        # Good practice: Access controls
        if any(term in code_lower for term in ['check_permission', 'has_access', 'authorize', 'rbac']):
            practices.append('has_access_controls')
        
        # Good practice: Error handling
        if any(term in code_lower for term in ['try:', 'except', 'error handling', 'catch']):
            practices.append('has_error_handling')
        
        # Good practice: Logging (but sanitized)
        if 'log' in code_lower and 'sanitize' in code_lower:
            practices.append('has_sanitized_logging')
        
        return practices
    
    def _get_good_practice_reduction(self, practice: str) -> float:
        """Get severity reduction factor for good practice"""
        reductions = {
            'has_input_validation': -0.3,  # Reduces severity
            'uses_orm': -0.2,
            'uses_parameterized_queries': -0.4,  # Strong reduction
            'has_access_controls': -0.3,
            'has_error_handling': -0.1,
            'has_sanitized_logging': -0.2
        }
        return reductions.get(practice, 0.0)
    
    def _detect_component(self, code_ast: Dict, alert: Dict) -> Optional[str]:
        """Detect component type from code AST"""
        alert_file = alert.get('file_path', '').lower()
        alert_desc = alert.get('description', '').lower()
        
        # Check for critical components
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['auth', 'login', 'session', 'credential']):
            return 'authentication'
        
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['payment', 'billing', 'transaction', 'charge']):
            return 'payment'
        
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['pii', 'personal', 'customer', 'user_data']):
            return 'pii_storage'
        
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['cloud', 'aws', 'azure', 'metadata']):
            return 'cloud_metadata'
        
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['database', 'db', 'sql']):
            return 'database'
        
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['api', 'endpoint', 'route']):
            return 'api_endpoint'
        
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['update', 'upgrade', 'install']):
            return 'update_mechanism'
        
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['log', 'logger', 'logging']):
            return 'logging'
        
        return 'internal'
    
    def _detect_design_issues(self, code_ast: Dict, alert: Dict) -> List[str]:
        """Detect code design issues from breach patterns"""
        issues = []
        
        # Get code context
        alert_file = alert.get('file_path', '')
        alert_code = alert.get('code_snippet', '')
        code_lower = alert_code.lower()
        
        # Pattern 1: No input validation (Equifax)
        if 'sql' in alert.get('type', '').lower():
            if 'validate' not in code_lower and 'sanitize' not in code_lower:
                issues.append('no_input_validation')
        
        # Pattern 2: Direct database access (Equifax)
        if 'cursor.execute' in code_lower or 'db.execute' in code_lower:
            if 'orm' not in code_lower and 'sqlalchemy' not in code_lower:
                issues.append('direct_db_access')
                issues.append('no_orm')
        
        # Pattern 3: User input logged (Log4j)
        if 'log' in code_lower or 'logger' in code_lower:
            if 'request' in code_lower or 'input' in code_lower:
                if 'sanitize' not in code_lower:
                    issues.append('user_input_logged')
                    issues.append('no_sanitization')
        
        # Pattern 4: Shared credentials (Marriott)
        if 'password' in code_lower or 'credential' in code_lower:
            if 'shared' in code_lower or 'global' in code_lower:
                issues.append('shared_credentials')
        
        # Pattern 5: No access controls (Marriott)
        if 'database' in code_lower or 'db' in code_lower:
            if 'access' not in code_lower and 'permission' not in code_lower:
                issues.append('no_access_controls')
        
        return issues
    
    def _detect_log_patterns(self, logs: List[Dict], alert: Dict) -> List[str]:
        """Detect log patterns from breach cases"""
        patterns = []
        
        alert_type = alert.get('type', '').lower()
        
        # Combine all log text
        log_text = ' '.join(str(log).lower() for log in logs)
        
        # Pattern 1: Data exfiltration (Equifax, Marriott)
        if any(keyword in log_text for keyword in ['export', 'download', 'bulk', 'massive']):
            patterns.append('data_exfiltration')
        
        # Pattern 2: Metadata access (Capital One)
        if any(keyword in log_text for keyword in ['metadata', '169.254', 'instance-data']):
            patterns.append('metadata_access')
        
        # Pattern 3: JNDI/LDAP attempts (Log4j)
        if any(keyword in log_text for keyword in ['jndi', 'ldap', 'rmi']):
            patterns.append('jndi_ldap_attempts')
        
        # Pattern 4: Bulk data access (Marriott)
        if 'select *' in log_text or 'bulk' in log_text:
            patterns.append('bulk_data_access')
        
        # Pattern 5: Unauthorized queries (Marriott)
        if any(keyword in log_text for keyword in ['unauthorized', 'forbidden', '403', 'access denied']):
            patterns.append('unauthorized_queries')
        
        # Pattern 6: SQL injection attempts
        if any(keyword in log_text for keyword in ['union select', 'or 1=1', 'drop table']):
            patterns.append('sql_injection_attempts')
        
        # Pattern 7: High frequency failed auth (brute force)
        failed_auth_count = sum(1 for log in logs if 'failed' in str(log).lower() and 'auth' in str(log).lower())
        if failed_auth_count > 10:
            patterns.append('failed_auth_high_freq')
        
        return patterns
    
    def _detect_architecture_patterns(self, code_ast: Dict, alert: Dict) -> List[str]:
        """Detect architecture patterns from breach cases"""
        patterns = []
        
        alert_file = alert.get('file_path', '').lower()
        alert_desc = alert.get('description', '').lower()
        
        # Pattern 1: Critical infrastructure (SolarWinds)
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['infrastructure', 'network', 'monitoring', 'system']):
            patterns.append('critical_infrastructure')
        
        # Pattern 2: Cloud metadata access (Capital One)
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['cloud', 'aws', 'azure', 'metadata', 'instance']):
            patterns.append('cloud_metadata_access')
        
        # Pattern 3: Customer data (Equifax, Marriott)
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['customer', 'user', 'pii', 'personal']):
            patterns.append('customer_data')
        
        # Pattern 4: Authentication flow (Log4j)
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['auth', 'login', 'session']):
            patterns.append('authentication_flow')
        
        # Pattern 5: Update mechanism (SolarWinds)
        if any(keyword in alert_file or keyword in alert_desc 
               for keyword in ['update', 'upgrade', 'install', 'package']):
            patterns.append('update_mechanism')
        
        return patterns
    
    def _generate_breach_reasoning(
        self,
        original: Severity,
        adjusted: Severity,
        component: Optional[str],
        design_issues: List[str],
        log_patterns: List[str],
        arch_patterns: List[str],
        good_practices: List[str] = None
    ) -> List[str]:
        """Generate reasoning based on breach patterns (BIDIRECTIONAL)"""
        reasoning = []
        good_practices = good_practices or []
        
        if adjusted.value > original.value:
            # ESCALATION: Code/architecture makes alert WORSE
            if component and component in ['authentication', 'pii_storage', 'payment']:
                reasoning.append(
                    f"ESCALATION: Critical component ({component}) - "
                    f"Alert in critical component increases risk (Equifax/Marriott pattern)"
                )
            
            if 'no_input_validation' in design_issues:
                reasoning.append(
                    "ESCALATION: No input validation - "
                    "Poor code design increases exploitability (Equifax pattern: 147M records)"
                )
            
            if 'shared_credentials' in design_issues:
                reasoning.append(
                    "ESCALATION: Shared credentials - "
                    "Poor security practices increase risk (Marriott pattern: 500M records)"
                )
            
            if 'jndi_ldap_attempts' in log_patterns:
                reasoning.append(
                    "ESCALATION: Active exploitation detected - "
                    "Logs show actual attack attempts (Log4j pattern)"
                )
            
            if 'metadata_access' in log_patterns:
                reasoning.append(
                    "ESCALATION: Cloud metadata access - "
                    "Architecture vulnerability increases impact (Capital One pattern: 100M records)"
                )
        
        elif adjusted.value < original.value:
            # DE-ESCALATION: Good code practices REDUCE severity
            if 'has_input_validation' in good_practices:
                reasoning.append(
                    "DE-ESCALATION: Input validation present - "
                    "Good code practice reduces exploitability"
                )
            
            if 'uses_parameterized_queries' in good_practices:
                reasoning.append(
                    "DE-ESCALATION: Parameterized queries used - "
                    "SQL injection risk significantly reduced"
                )
            
            if 'has_access_controls' in good_practices:
                reasoning.append(
                    "DE-ESCALATION: Access controls implemented - "
                    "Unauthorized access risk reduced"
                )
            
            if 'uses_orm' in good_practices:
                reasoning.append(
                    "DE-ESCALATION: ORM usage - "
                    "Direct SQL injection risk reduced"
                )
            
            if len(good_practices) >= 3:
                reasoning.append(
                    "DE-ESCALATION: Multiple good practices detected - "
                    "Clean code design reduces overall risk"
                )
        
        else:
            # NO CHANGE: Code practices match expected
            if len(good_practices) > 0 and len(design_issues) == 0:
                reasoning.append(
                    "STABLE: Good code practices align with alert severity - "
                    "Alert severity appropriate for code quality"
                )
        
        return reasoning
    
    def _identify_breach_patterns(
        self,
        component: Optional[str],
        design_issues: List[str],
        log_patterns: List[str],
        arch_patterns: List[str]
    ) -> List[str]:
        """Identify which real-world breach patterns match"""
        patterns = []
        
        # Equifax pattern
        if component == 'pii_storage' and 'no_input_validation' in design_issues:
            patterns.append('Equifax_2017')
        
        # SolarWinds pattern
        if 'critical_infrastructure' in arch_patterns and 'no_code_signing' in design_issues:
            patterns.append('SolarWinds_2020')
        
        # Log4j pattern
        if component == 'authentication' and 'user_input_logged' in design_issues and 'jndi_ldap_attempts' in log_patterns:
            patterns.append('Log4j_2021')
        
        # Capital One pattern
        if 'cloud_metadata_access' in arch_patterns and 'metadata_access' in log_patterns:
            patterns.append('CapitalOne_2019')
        
        # Marriott pattern
        if component == 'customer_data' and 'shared_credentials' in design_issues:
            patterns.append('Marriott_2018')
        
        return patterns
    
    def _parse_severity(self, severity: str) -> Severity:
        """Parse severity string to enum"""
        severity_upper = severity.upper()
        try:
            return Severity[severity_upper]
        except KeyError:
            if 'critical' in severity_upper:
                return Severity.CRITICAL
            elif 'high' in severity_upper:
                return Severity.HIGH
            elif 'medium' in severity_upper:
                return Severity.MEDIUM
            elif 'low' in severity_upper:
                return Severity.LOW
            else:
                return Severity.MEDIUM
    
    def _score_to_severity(self, score: float) -> Severity:
        """Convert score to severity"""
        if score >= 3.5:
            return Severity.CRITICAL
        elif score >= 2.5:
            return Severity.HIGH
        elif score >= 1.5:
            return Severity.MEDIUM
        elif score >= 0.5:
            return Severity.LOW
        else:
            return Severity.INFO
    
    def _calculate_change(self, original: Severity, adjusted: Severity) -> str:
        """Calculate severity change"""
        change = adjusted.value - original.value
        if change > 0:
            return f"Escalated by {change} level(s) - Breach pattern detected"
        elif change < 0:
            return f"De-escalated by {abs(change)} level(s)"
        else:
            return "No change"


def main():
    """Test breach-based correlation"""
    engine = BreachBasedCorrelationEngine()
    
    # Example: Equifax-like scenario
    alert = {
        'type': 'SQL Injection',
        'severity': 'MEDIUM',
        'file_path': 'api/pii_storage.py',
        'description': 'SQL injection in customer data storage'
    }
    
    code_ast = {
        'files': [{
            'file_path': 'api/pii_storage.py',
            'ast_representation': []
        }]
    }
    
    logs = [
        {'Message': 'Bulk data export query executed'},
        {'Message': 'SELECT * FROM customers'}
    ]
    
    result = engine.correlate_and_adjust(alert, code_ast, logs)
    
    print("Original:", result['original_severity'])
    print("Adjusted:", result['adjusted_severity'])
    print("Change:", result['severity_change'])
    print("\nBreach Patterns:", result['breach_patterns_applied'])
    print("\nReasoning:")
    for reason in result['reasoning']:
        print(f"  - {reason}")


if __name__ == "__main__":
    main()

