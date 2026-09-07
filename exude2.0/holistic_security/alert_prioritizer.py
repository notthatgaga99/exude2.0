"""Alert Prioritizer - Intelligently prioritize or deprioritize alerts."""

import logging
from typing import Dict, Any, List, Optional
from dynamic_log_accessor import DynamicLogAccessor
from intelligent_severity_assessor import IntelligentSeverityAssessor
from relationship_inference_engine import RelationshipInferenceEngine

logger = logging.getLogger(__name__)


class AlertPrioritizer:
    """Prioritize or deprioritize alerts based on dynamic log analysis."""
    
    def __init__(self, log_accessor: DynamicLogAccessor = None):
        """Initialize alert prioritizer.
        
        Args:
            log_accessor: Dynamic log accessor instance
        """
        self.log_accessor = log_accessor or DynamicLogAccessor()
        self.severity_assessor = IntelligentSeverityAssessor()
        self.relationship_engine = RelationshipInferenceEngine()
    
    def assess_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Assess alert and determine actual priority.
        
        Args:
            alert: Alert dictionary with:
                - severity: Alert severity
                - type: Alert type
                - description: Alert description
                - source: Source of alert
                - metadata: Additional metadata (endpoint, IP, component, etc.)
        
        Returns:
            Assessment with priority action and reasoning
        """
        logger.info(f"Assessing alert: {alert.get('type', 'Unknown')}")
        
        # 1. Extract alert context
        alert_context = self._extract_alert_context(alert)
        
        # 2. Query relevant logs dynamically
        relevant_logs = self._query_relevant_logs(alert_context)
        
        # 3. Check protection layers
        protection = self._check_protection_layers(alert_context, relevant_logs)
        
        # 4. Check component status
        component_status = self._check_component_status(alert_context)
        
        # 5. Assess actual risk
        actual_risk = self.severity_assessor.assess_severity(
            alert,
            code_context=alert_context.get("code", {}),
            waf_context=protection.get("waf", {}),
            firewall_context=protection.get("firewall", {}),
            component_context=component_status
        )
        
        # 6. Determine priority action
        priority_action = self._determine_priority_action(
            alert, actual_risk, protection, component_status, relevant_logs
        )
        
        return {
            "alert": alert,
            "alert_severity": alert.get("severity", "Medium"),
            "actual_severity": actual_risk["actual_severity"],
            "severity_score": actual_risk["severity_score"],
            "priority_action": priority_action,  # PRIORITIZE, DEPRIORITIZE, KEEP, IGNORE
            "reasoning": actual_risk["reasoning"],
            "protection_layers": protection,
            "component_status": component_status,
            "log_evidence": self._summarize_log_evidence(relevant_logs),
            "recommended_actions": self._generate_actions(priority_action, actual_risk, protection)
        }
    
    def assess_alerts_batch(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Assess multiple alerts.
        
        Args:
            alerts: List of alert dictionaries
        
        Returns:
            List of assessments
        """
        assessments = []
        
        for alert in alerts:
            try:
                assessment = self.assess_alert(alert)
                assessments.append(assessment)
            except Exception as e:
                logger.error(f"Error assessing alert: {e}")
                # Add error assessment
                assessments.append({
                    "alert": alert,
                    "error": str(e),
                    "priority_action": "KEEP"  # Keep original if assessment fails
                })
        
        return assessments
    
    def _extract_alert_context(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Extract context from alert."""
        metadata = alert.get("metadata", {})
        
        return {
            "endpoint": metadata.get("endpoint") or metadata.get("url") or metadata.get("request_uri"),
            "source_ip": metadata.get("source_ip") or metadata.get("ip"),
            "component": metadata.get("component") or metadata.get("file") or metadata.get("service"),
            "function": metadata.get("function"),
            "package": metadata.get("package"),
            "cve_id": metadata.get("cve_id"),
            "code": {
                "validation": metadata.get("has_validation", False),
                "parameterized_queries": metadata.get("has_parameterized_queries", False)
            }
        }
    
    def _query_relevant_logs(self, context: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        """Query relevant logs dynamically."""
        logs = {}
        
        if not self.log_accessor:
            return logs
        
        # Query WAF logs if endpoint identified
        if context.get("endpoint"):
            try:
                logs["waf"] = self.log_accessor.query_logs(
                    source="azure",
                    log_type="ApplicationGatewayFirewallLog",
                    query=f"RequestUri contains '{context['endpoint']}'",
                    time_range={"hours": 24}
                )
            except Exception as e:
                logger.warning(f"Could not query WAF logs: {e}")
        
        # Query firewall logs if IP identified
        if context.get("source_ip"):
            try:
                logs["firewall"] = self.log_accessor.query_logs(
                    source="azure",
                    log_type="AZFWNetworkRule",
                    query=f"SourceIP == '{context['source_ip']}'",
                    time_range={"hours": 24}
                )
            except Exception as e:
                logger.warning(f"Could not query firewall logs: {e}")
            
            # Query threat intel
            try:
                logs["threat_intel"] = self.log_accessor.query_logs(
                    source="azure",
                    log_type="AZFWThreatIntel",
                    query=f"SourceIP == '{context['source_ip']}'",
                    time_range={"hours": 24}
                )
            except Exception as e:
                logger.warning(f"Could not query threat intel: {e}")
        
        return logs
    
    def _check_protection_layers(self,
                                context: Dict[str, Any],
                                logs: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
        """Check protection layers from logs."""
        protection = {
            "waf": {"configured": False, "effective": False},
            "firewall": {"configured": False, "effective": False},
            "threat_intel": {"configured": False, "matches": []}
        }
        
        # Check WAF
        waf_logs = logs.get("waf", [])
        if waf_logs:
            protection["waf"]["configured"] = True
            # Check if attacks are being blocked
            blocked = sum(1 for log in waf_logs if log.get("Action") == "Block")
            if blocked > 0:
                protection["waf"]["effective"] = True
                protection["waf"]["blocks_count"] = blocked
        
        # Check Firewall
        firewall_logs = logs.get("firewall", [])
        if firewall_logs:
            protection["firewall"]["configured"] = True
            # Check if connections are being blocked
            blocked = sum(1 for log in firewall_logs if log.get("Action") == "Deny")
            if blocked > 0:
                protection["firewall"]["effective"] = True
                protection["firewall"]["blocks_count"] = blocked
        
        # Check Threat Intel
        threat_logs = logs.get("threat_intel", [])
        if threat_logs:
            protection["threat_intel"]["configured"] = True
            protection["threat_intel"]["matches"] = [
                {
                    "threat_type": log.get("ThreatType"),
                    "severity": log.get("Severity")
                }
                for log in threat_logs
            ]
        
        return protection
    
    def _check_component_status(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Check component status."""
        component = context.get("component", "")
        
        # Check if component is stray/deprecated
        # This would typically come from codebase analysis
        # For now, use heuristics
        is_stray = (
            "deprecated" in component.lower() or
            "old" in component.lower() or
            "legacy" in component.lower() or
            component.endswith("_old") or
            component.endswith("_deprecated")
        )
        
        return {
            "component": component,
            "status": "stray" if is_stray else "active",
            "usage": "not_used" if is_stray else "in_use",
            "integration": "isolated" if is_stray else "integrated"
        }
    
    def _determine_priority_action(self,
                                  alert: Dict,
                                  actual_risk: Dict,
                                  protection: Dict,
                                  component: Dict,
                                  logs: Dict) -> str:
        """Determine if alert should be prioritized or deprioritized."""
        alert_severity = alert.get("severity", "Medium")
        actual_severity = actual_risk["actual_severity"]
        
        # DEPRIORITIZE if:
        # 1. Stray component
        if component.get("status") == "stray":
            return "DEPRIORITIZE"
        
        # 2. Well protected (actual risk much lower than alert)
        if alert_severity in ["High", "Critical"] and actual_severity == "Low":
            return "DEPRIORITIZE"
        
        # 3. No active attacks (check logs)
        if not self._has_active_attacks(protection, logs):
            if actual_severity == "Low":
                return "DEPRIORITIZE"
        
        # IGNORE if:
        # 1. Very low actual risk and well protected
        if actual_severity == "Low" and \
           protection.get("waf", {}).get("effective") and \
           protection.get("firewall", {}).get("effective"):
            return "IGNORE"
        
        # PRIORITIZE if:
        # 1. Actual risk is high despite alert being low
        if alert_severity == "Low" and actual_severity in ["High", "Critical"]:
            return "PRIORITIZE"
        
        # 2. No protection layers
        if not protection.get("waf", {}).get("configured") and \
           not protection.get("firewall", {}).get("configured"):
            if actual_severity in ["Medium", "High", "Critical"]:
                return "PRIORITIZE"
        
        # 3. Active attacks detected
        if self._has_active_attacks(protection, logs):
            return "PRIORITIZE"
        
        # 4. Threat intel matches
        if protection.get("threat_intel", {}).get("matches"):
            return "PRIORITIZE"
        
        # KEEP original priority
        return "KEEP"
    
    def _has_active_attacks(self, protection: Dict, logs: Dict) -> bool:
        """Check if there are active attacks in logs."""
        # Check WAF blocks
        if protection.get("waf", {}).get("effective"):
            waf_logs = logs.get("waf", [])
            recent_blocks = [
                log for log in waf_logs
                if log.get("Action") == "Block"
            ]
            if len(recent_blocks) > 0:
                return True
        
        # Check firewall blocks
        if protection.get("firewall", {}).get("effective"):
            firewall_logs = logs.get("firewall", [])
            recent_blocks = [
                log for log in firewall_logs
                if log.get("Action") == "Deny"
            ]
            if len(recent_blocks) > 0:
                return True
        
        # Check threat intel
        if protection.get("threat_intel", {}).get("matches"):
            return True
        
        return False
    
    def _summarize_log_evidence(self, logs: Dict) -> Dict[str, Any]:
        """Summarize log evidence."""
        evidence = {
            "waf_logs_count": len(logs.get("waf", [])),
            "firewall_logs_count": len(logs.get("firewall", [])),
            "threat_intel_count": len(logs.get("threat_intel", [])),
            "total_logs": sum(len(log_list) for log_list in logs.values())
        }
        
        return evidence
    
    def _generate_actions(self,
                         priority_action: str,
                         actual_risk: Dict,
                         protection: Dict) -> List[Dict[str, Any]]:
        """Generate recommended actions."""
        actions = []
        
        if priority_action == "PRIORITIZE":
            actions.append({
                "action": "Immediate investigation required",
                "priority": 10,
                "urgency": "High"
            })
            
            if not protection.get("waf", {}).get("configured"):
                actions.append({
                    "action": "Configure WAF rules",
                    "priority": 8,
                    "urgency": "High"
                })
            
            if not protection.get("firewall", {}).get("configured"):
                actions.append({
                    "action": "Configure firewall rules",
                    "priority": 7,
                    "urgency": "Medium"
                })
        
        elif priority_action == "DEPRIORITIZE":
            actions.append({
                "action": "Monitor but low priority",
                "priority": 3,
                "urgency": "Low"
            })
            
            if actual_risk["actual_severity"] == "Low":
                actions.append({
                    "action": "Consider fixing in next maintenance window",
                    "priority": 2,
                    "urgency": "Low"
                })
        
        elif priority_action == "IGNORE":
            actions.append({
                "action": "Safe to ignore - well protected",
                "priority": 1,
                "urgency": "None"
            })
        
        return actions



