"""
Log-Aware RAG System
Integrates data flow understanding and log analysis capabilities into RAG
"""

import logging
from typing import List, Dict, Any, Optional
import json
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


class LogAwareRAG:
    """
    RAG system that understands:
    1. Data flow patterns in the software
    2. Security alert context
    3. How to analyze logs
    4. Automated log analysis techniques
    """
    
    def __init__(self, data_flow_knowledge_path: str = None):
        self.data_flow_knowledge = self._load_data_flow_knowledge(data_flow_knowledge_path)
        self.log_analysis_patterns = self._load_log_analysis_patterns()
        self.security_context = self._load_security_context()
        
    def _load_data_flow_knowledge(self, path: str = None) -> Dict[str, Any]:
        """Load data flow knowledge from correlation analysis"""
        if path is None:
            path = Path(__file__).parent.parent / 'data_flow_security_correlation.json'
        
        try:
            if Path(path).exists():
                with open(path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.warning(f"Could not load data flow knowledge: {e}")
        
        # Default knowledge based on analysis
        return {
            'software_architecture': {
                'type': 'Microservices',
                'traffic_volume': '4.6M requests/day',
                'dependency_calls': '18M+ calls/day',
                'authentication': 'SharePoint AD token-based',
                'data_type': 'Work order management (business-critical)'
            },
            'data_flow_patterns': {
                'entry_points': ['SignalR WebSocket', 'GraphQL APIs', 'REST APIs'],
                'authentication': ['SharePoint AD token endpoint'],
                'api_endpoints': ['Work order APIs', 'GraphQL', 'External interfaces'],
                'data_processing': ['Microservices communication', 'Azure resource operations']
            },
            'security_correlations': [
                {
                    'alert_type': 'IDOR',
                    'pattern': 'Work Order IDs in URLs',
                    'severity': 'HIGH',
                    'false_positive_risk': 'LOW'
                },
                {
                    'alert_type': 'Token Theft',
                    'pattern': 'SharePoint AD token endpoint',
                    'severity': 'CRITICAL',
                    'false_positive_risk': 'LOW'
                },
                {
                    'alert_type': 'GraphQL DoS',
                    'pattern': 'GraphQL endpoints',
                    'severity': 'HIGH',
                    'false_positive_risk': 'MEDIUM'
                }
            ]
        }
    
    def _load_log_analysis_patterns(self) -> Dict[str, Any]:
        """Load automated log analysis patterns"""
        return {
            'anomaly_detection': {
                'statistical': ['z-score', 'percentile', 'moving_average'],
                'temporal': ['time_series_analysis', 'seasonality_detection'],
                'pattern': ['clustering', 'outlier_detection']
            },
            'security_patterns': {
                'brute_force': {
                    'indicators': ['repeated_failures', 'same_ip', 'progressive_attempts'],
                    'thresholds': {'failures_per_hour': 5, 'unique_ips': 1}
                },
                'dos': {
                    'indicators': ['high_request_volume', 'connection_exhaustion', 'resource_spike'],
                    'thresholds': {'requests_per_second': 1000, 'connection_count': 10000}
                },
                'injection': {
                    'indicators': ['suspicious_payloads', 'sql_keywords', 'script_tags'],
                    'patterns': ['union select', '<script>', 'exec(', 'eval(']
                },
                'idor': {
                    'indicators': ['sequential_ids', 'unauthorized_access', 'privilege_escalation'],
                    'context': 'Work order IDs in URLs = HIGH risk'
                }
            },
            'correlation_rules': {
                'failed_request_to_exception': {
                    'description': 'Correlate failed requests with exceptions',
                    'time_window': '5 minutes',
                    'significance': 'High failure rate + exceptions = potential attack'
                },
                'ip_to_geolocation': {
                    'description': 'Correlate IP addresses with geolocation',
                    'significance': 'Unusual locations = potential threat'
                },
                'dependency_failure_chain': {
                    'description': 'Track dependency failure cascades',
                    'significance': 'Service chain failures = system vulnerability'
                }
            }
        }
    
    def _load_security_context(self) -> Dict[str, Any]:
        """Load security context adjustments"""
        return {
            'severity_adjustments': {
                'IDOR': {'standard': 'MEDIUM', 'in_this_software': 'HIGH', 'reason': 'Work order IDs in URLs'},
                'Authentication': {'standard': 'HIGH', 'in_this_software': 'CRITICAL', 'reason': 'Business-critical data'},
                'DoS': {'standard': 'MEDIUM', 'in_this_software': 'HIGH', 'reason': 'High traffic volume'},
                'GraphQL': {'standard': 'MEDIUM', 'in_this_software': 'HIGH', 'reason': 'Complex queries amplify impact'}
            },
            'false_positive_indicators': {
                'high_failure_rate': 'Could be brute force OR legitimate errors - need IP correlation',
                'graphql_complexity': 'Depends on query depth limits',
                'lateral_movement': 'Normal for microservices, but needs monitoring'
            }
        }
    
    def enrich_query_with_context(self, query: str, log_data: Dict[str, Any] = None) -> str:
        """Enrich user query with data flow and security context"""
        context_parts = []
        
        # Add software context
        if 'work order' in query.lower() or 'idor' in query.lower():
            context_parts.append("Context: This software uses work order IDs in URLs, making IDOR attacks HIGH severity (not MEDIUM).")
        
        if 'auth' in query.lower() or 'token' in query.lower() or 'login' in query.lower():
            context_parts.append("Context: Authentication uses SharePoint AD tokens. Token theft = CRITICAL severity (full system access).")
        
        if 'graphql' in query.lower() or 'query' in query.lower():
            context_parts.append("Context: GraphQL endpoints are HIGH severity due to query complexity attacks. High dependency volume amplifies impact.")
        
        if 'dos' in query.lower() or 'denial' in query.lower():
            context_parts.append("Context: DoS attacks are HIGH severity due to 4.6M requests/day. Can impact many users quickly.")
        
        # Add log analysis context if log data provided
        if log_data:
            if log_data.get('failure_rate', 0) > 5:
                context_parts.append(f"Log Context: {log_data['failure_rate']:.1f}% failure rate detected. Could indicate brute force if from same IP, or legitimate errors if distributed.")
            
            if log_data.get('dependency_calls', 0) > 10000000:
                context_parts.append("Log Context: High dependency call volume indicates microservices architecture. Lateral movement risk is MEDIUM (not LOW).")
        
        if context_parts:
            enriched_query = f"{query}\n\nAdditional Context:\n" + "\n".join(context_parts)
            return enriched_query
        
        return query
    
    def analyze_log_entry(self, log_entry: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a single log entry using automated techniques"""
        analysis = {
            'anomalies': [],
            'security_indicators': [],
            'severity': 'LOW',
            'recommendations': []
        }
        
        # Check for brute force patterns
        if self._detect_brute_force(log_entry):
            analysis['security_indicators'].append('BRUTE_FORCE')
            analysis['severity'] = 'MEDIUM'
            analysis['recommendations'].append('Implement progressive delays, monitor IP patterns')
        
        # Check for injection patterns
        if self._detect_injection(log_entry):
            analysis['security_indicators'].append('INJECTION_ATTEMPT')
            analysis['severity'] = 'HIGH'
            analysis['recommendations'].append('Validate and sanitize input, implement WAF rules')
        
        # Check for IDOR patterns
        if self._detect_idor(log_entry):
            analysis['security_indicators'].append('IDOR_RISK')
            analysis['severity'] = 'HIGH'  # HIGH in this software context
            analysis['recommendations'].append('Implement authorization checks, use opaque tokens')
        
        # Check for DoS patterns
        if self._detect_dos(log_entry):
            analysis['security_indicators'].append('DOS_RISK')
            analysis['severity'] = 'HIGH'  # HIGH in this software context
            analysis['recommendations'].append('Implement rate limiting, connection limits')
        
        # Statistical anomaly detection
        anomalies = self._detect_statistical_anomalies(log_entry)
        if anomalies:
            analysis['anomalies'].extend(anomalies)
            if analysis['severity'] == 'LOW':
                analysis['severity'] = 'MEDIUM'
        
        return analysis
    
    def _detect_brute_force(self, log_entry: Dict[str, Any]) -> bool:
        """Detect brute force patterns"""
        patterns = self.log_analysis_patterns['security_patterns']['brute_force']
        
        # Check for repeated failures
        if log_entry.get('Success') == False or log_entry.get('ResultCode') in ['401', '403']:
            # Would need to correlate with IP and time window
            # For now, return if failure detected
            return True
        
        return False
    
    def _detect_injection(self, log_entry: Dict[str, Any]) -> bool:
        """Detect injection attack patterns"""
        patterns = self.log_analysis_patterns['security_patterns']['injection']
        suspicious_patterns = patterns['patterns']
        
        # Check URL, query parameters, request body
        for field in ['Url', 'Query', 'RequestBody', 'Message']:
            if field in log_entry:
                value = str(log_entry[field]).lower()
                for pattern in suspicious_patterns:
                    if pattern.lower() in value:
                        return True
        
        return False
    
    def _detect_idor(self, log_entry: Dict[str, Any]) -> bool:
        """Detect IDOR risk patterns"""
        # In this software, work order IDs in URLs = IDOR risk
        if 'Url' in log_entry:
            url = str(log_entry['Url']).lower()
            if 'woid' in url or 'workorder' in url or 'id=' in url:
                # Check if sequential or predictable
                # Would need more context, but presence in URL is risk indicator
                return True
        
        return False
    
    def _detect_dos(self, log_entry: Dict[str, Any]) -> bool:
        """Detect DoS patterns"""
        # Check for extreme durations
        if 'Duration' in log_entry:
            duration = log_entry.get('Duration', 0)
            if duration > 60000:  # > 60 seconds
                return True
        
        # Check for high request volume (would need aggregation)
        # This is simplified
        
        return False
    
    def _detect_statistical_anomalies(self, log_entry: Dict[str, Any]) -> List[str]:
        """Detect statistical anomalies"""
        anomalies = []
        
        # Would need baseline data for proper statistical analysis
        # This is a placeholder for the logic
        
        return anomalies
    
    def get_security_context_for_alert(self, alert_type: str) -> Dict[str, Any]:
        """Get security context for a specific alert type"""
        # Check severity adjustments
        if alert_type in self.security_context['severity_adjustments']:
            adj = self.security_context['severity_adjustments'][alert_type]
            return {
                'standard_severity': adj['standard'],
                'adjusted_severity': adj['in_this_software'],
                'reason': adj['reason'],
                'context': f"In this software, {alert_type} alerts should be treated as {adj['in_this_software']} (not {adj['standard']}) because {adj['reason']}"
            }
        
        return {'standard_severity': 'UNKNOWN', 'adjusted_severity': 'UNKNOWN'}
    
    def generate_log_analysis_query(self, analysis_type: str, filters: Dict[str, Any] = None) -> str:
        """Generate KQL query for log analysis"""
        queries = {
            'brute_force': """
AppRequests
| where TimeGenerated > ago(1h)
| where Success == false
| summarize 
    FailedAttempts = count(),
    UniqueIPs = dcount(ClientIP),
    LatestAttempt = max(TimeGenerated)
    by ClientIP, bin(TimeGenerated, 5m)
| where FailedAttempts > 5
| order by FailedAttempts desc
""",
            'injection_attempts': """
AppRequests
| where TimeGenerated > ago(24h)
| where Url contains "union" or Url contains "<script>" or Url contains "exec("
| project TimeGenerated, ClientIP, Url, ResultCode
| order by TimeGenerated desc
""",
            'idor_patterns': """
AppRequests
| where TimeGenerated > ago(24h)
| where Url contains "woID" or Url contains "workorder"
| summarize 
    RequestCount = count(),
    UniqueIPs = dcount(ClientIP),
    UniqueWorkOrders = dcount(extract(@"woID=(\d+)", 1, Url))
    by ClientIP
| order by RequestCount desc
""",
            'dos_indicators': """
AppRequests
| where TimeGenerated > ago(1h)
| where DurationMs_real > 60000
| summarize 
    SlowRequests = count(),
    AvgDuration = avg(DurationMs_real),
    MaxDuration = max(DurationMs_real)
    by ClientIP, bin(TimeGenerated, 5m)
| where SlowRequests > 10
| order by SlowRequests desc
"""
        }
        
        query = queries.get(analysis_type, '')
        
        # Apply filters if provided
        if filters and query:
            # Add custom filters to query
            # This is simplified - would need proper KQL query building
            pass
        
        return query
    
    def answer_with_context(self, question: str, retrieved_docs: List[Dict[str, Any]], log_data: Dict[str, Any] = None) -> str:
        """Answer question using RAG with data flow and security context"""
        # Enrich question with context
        enriched_question = self.enrich_query_with_context(question, log_data)
        
        # Build context from retrieved docs
        context = "\n\n".join([doc.get('text', '') for doc in retrieved_docs])
        
        # Add data flow knowledge
        if self.data_flow_knowledge:
            context += f"\n\nSoftware Context:\n{json.dumps(self.data_flow_knowledge, indent=2)}"
        
        # Generate answer (would use LLM here)
        # This is a placeholder
        answer = f"Based on the context and software architecture:\n\n{enriched_question}\n\nContext: {context[:500]}..."
        
        return answer


