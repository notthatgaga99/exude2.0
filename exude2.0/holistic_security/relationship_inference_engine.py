"""Relationship inference engine for cloud-native security analysis."""

import logging
from typing import Dict, Any, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


class RelationshipInferenceEngine:
    """Infers relationships between code, WAF, firewall, and components."""
    
    def __init__(self):
        self.component_map = {}
        self.attack_patterns = {}
        self.protection_layers = {}
    
    def infer_relationships(self, 
                          code_vulnerabilities: List[Dict[str, Any]],
                          waf_logs: List[Dict[str, Any]],
                          firewall_rules: List[Dict[str, Any]],
                          cloud_architecture: Dict[str, Any]) -> Dict[str, Any]:
        """Infer relationships between all components.
        
        Args:
            code_vulnerabilities: List of code vulnerabilities
            waf_logs: List of WAF log entries
            firewall_rules: List of firewall rules
            cloud_architecture: Cloud architecture map
        
        Returns:
            Dictionary with inferred relationships and risk assessments
        """
        # 1. Map components
        component_map = self._map_components(cloud_architecture)
        
        # 2. Correlate code vulnerabilities with WAF logs
        code_waf_correlations = self._correlate_code_waf(
            code_vulnerabilities, waf_logs, component_map
        )
        
        # 3. Assess protection layers
        protection_assessment = self._assess_protection_layers(
            code_vulnerabilities, waf_logs, firewall_rules, component_map
        )
        
        # 4. Identify stray components
        stray_components = self._identify_stray_components(
            code_vulnerabilities, component_map
        )
        
        # 5. Assess actual risk (not just code severity)
        risk_assessments = self._assess_actual_risk(
            code_vulnerabilities, code_waf_correlations, 
            protection_assessment, stray_components
        )
        
        # 6. Prioritize actions
        prioritized_actions = self._prioritize_actions(
            risk_assessments, stray_components
        )
        
        return {
            "component_map": component_map,
            "code_waf_correlations": code_waf_correlations,
            "protection_assessment": protection_assessment,
            "stray_components": stray_components,
            "risk_assessments": risk_assessments,
            "prioritized_actions": prioritized_actions,
            "timestamp": datetime.now().isoformat()
        }
    
    def _map_components(self, cloud_architecture: Dict[str, Any]) -> Dict[str, Any]:
        """Map cloud architecture components."""
        component_map = {
            "resource_groups": {},
            "components": {},
            "network_paths": [],
            "security_layers": []
        }
        
        # Map resource groups
        for rg in cloud_architecture.get("resource_groups", []):
            component_map["resource_groups"][rg["name"]] = {
                "components": rg.get("components", []),
                "subnets": rg.get("subnets", [])
            }
        
        # Map components
        for component in cloud_architecture.get("components", []):
            component_map["components"][component["name"]] = {
                "type": component.get("type"),
                "subnet": component.get("subnet"),
                "endpoints": component.get("endpoints", []),
                "connections": component.get("connections", [])
            }
        
        # Map network paths
        component_map["network_paths"] = cloud_architecture.get("network_paths", [])
        
        # Map security layers
        component_map["security_layers"] = cloud_architecture.get("security_layers", [])
        
        return component_map
    
    def _correlate_code_waf(self, 
                           code_vulns: List[Dict[str, Any]],
                           waf_logs: List[Dict[str, Any]],
                           component_map: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Correlate code vulnerabilities with WAF logs."""
        correlations = []
        
        for vuln in code_vulns:
            endpoint = vuln.get("endpoint")
            vuln_type = vuln.get("type")
            
            # Find related WAF logs
            related_waf_logs = [
                log for log in waf_logs
                if self._matches_endpoint(log.get("request_uri"), endpoint)
                and self._matches_attack_type(log.get("rule_name"), vuln_type)
            ]
            
            correlation = {
                "vulnerability": vuln,
                "waf_logs": related_waf_logs,
                "waf_protection": {
                    "configured": len(related_waf_logs) > 0,
                    "effective": any(log.get("action") == "BLOCK" for log in related_waf_logs),
                    "attacks_blocked": sum(1 for log in related_waf_logs if log.get("action") == "BLOCK"),
                    "attacks_allowed": sum(1 for log in related_waf_logs if log.get("action") == "ALLOW")
                }
            }
            
            correlations.append(correlation)
        
        return correlations
    
    def _assess_protection_layers(self,
                                  code_vulns: List[Dict[str, Any]],
                                  waf_logs: List[Dict[str, Any]],
                                  firewall_rules: List[Dict[str, Any]],
                                  component_map: Dict[str, Any]) -> Dict[str, Any]:
        """Assess protection layers for each vulnerability."""
        assessments = []
        
        for vuln in code_vulns:
            endpoint = vuln.get("endpoint")
            component = self._find_component_by_endpoint(endpoint, component_map)
            
            # Check WAF protection
            waf_protection = self._check_waf_protection(endpoint, waf_logs)
            
            # Check firewall protection
            firewall_protection = self._check_firewall_protection(
                component, firewall_rules
            )
            
            # Check code validation
            code_validation = vuln.get("validation", {})
            
            assessment = {
                "vulnerability": vuln,
                "component": component,
                "protection_layers": {
                    "waf": waf_protection,
                    "firewall": firewall_protection,
                    "code_validation": {
                        "input_validation": code_validation.get("input_validation", False),
                        "parameterized_queries": code_validation.get("parameterized_queries", False),
                        "authentication": code_validation.get("authentication", False)
                    }
                }
            }
            
            assessments.append(assessment)
        
        return {
            "assessments": assessments,
            "summary": self._summarize_protection(assessments)
        }
    
    def _identify_stray_components(self,
                                   code_vulns: List[Dict[str, Any]],
                                   component_map: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Identify stray/deprecated components."""
        stray_components = []
        
        for vuln in code_vulns:
            component = self._find_component_by_endpoint(
                vuln.get("endpoint"), component_map
            )
            
            if component:
                # Check if component is stray
                is_stray = (
                    component.get("status") == "deprecated" or
                    component.get("status") == "stray" or
                    component.get("usage") == "not_used" or
                    component.get("integration") == "isolated"
                )
                
                if is_stray:
                    stray_components.append({
                        "component": component,
                        "vulnerability": vuln,
                        "can_remove": True,
                        "impact_if_removed": "none"
                    })
        
        return stray_components
    
    def _assess_actual_risk(self,
                           code_vulns: List[Dict[str, Any]],
                           code_waf_correlations: List[Dict[str, Any]],
                           protection_assessment: Dict[str, Any],
                           stray_components: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Assess actual risk considering all factors."""
        risk_assessments = []
        
        for i, vuln in enumerate(code_vulns):
            code_severity = vuln.get("severity", "Medium")
            
            # Get correlation
            correlation = code_waf_correlations[i] if i < len(code_waf_correlations) else {}
            waf_protection = correlation.get("waf_protection", {})
            
            # Get protection assessment
            protection = protection_assessment["assessments"][i] if i < len(protection_assessment["assessments"]) else {}
            protection_layers = protection.get("protection_layers", {})
            
            # Check if stray component
            is_stray = any(
                sc["vulnerability"]["id"] == vuln.get("id")
                for sc in stray_components
            )
            
            # Calculate actual risk
            actual_risk = self._calculate_actual_risk(
                code_severity,
                waf_protection.get("effective", False),
                protection_layers.get("firewall", {}).get("configured", False),
                protection_layers.get("code_validation", {}).get("input_validation", False),
                is_stray
            )
            
            risk_assessment = {
                "vulnerability": vuln,
                "code_severity": code_severity,
                "actual_risk": actual_risk["level"],
                "risk_score": actual_risk["score"],
                "factors": actual_risk["factors"],
                "is_stray": is_stray,
                "recommendation": self._get_recommendation(actual_risk, is_stray)
            }
            
            risk_assessments.append(risk_assessment)
        
        return risk_assessments
    
    def _calculate_actual_risk(self,
                               code_severity: str,
                               waf_effective: bool,
                               firewall_configured: bool,
                               code_validation: bool,
                               is_stray: bool) -> Dict[str, Any]:
        """Calculate actual risk based on all factors."""
        # Base risk from code severity
        severity_scores = {
            "Critical": 10,
            "High": 8,
            "Medium": 5,
            "Low": 2
        }
        
        base_score = severity_scores.get(code_severity, 5)
        
        # Adjust based on protection layers
        factors = []
        
        if waf_effective:
            base_score -= 3
            factors.append({"factor": "WAF Protection", "impact": "reduces_risk"})
        else:
            base_score += 2
            factors.append({"factor": "WAF Protection", "impact": "increases_risk"})
        
        if firewall_configured:
            base_score -= 1
            factors.append({"factor": "Firewall Protection", "impact": "reduces_risk"})
        else:
            base_score += 1
            factors.append({"factor": "Firewall Protection", "impact": "increases_risk"})
        
        if code_validation:
            base_score -= 2
            factors.append({"factor": "Code Validation", "impact": "reduces_risk"})
        else:
            base_score += 2
            factors.append({"factor": "Code Validation", "impact": "increases_risk"})
        
        if is_stray:
            base_score = 1  # Stray components = low risk (can be removed)
            factors.append({"factor": "Stray Component", "impact": "reduces_risk"})
        
        # Normalize score
        risk_score = max(0, min(10, base_score))
        
        # Map to risk level
        if risk_score >= 8:
            risk_level = "Critical"
        elif risk_score >= 6:
            risk_level = "High"
        elif risk_score >= 4:
            risk_level = "Medium"
        else:
            risk_level = "Low"
        
        return {
            "level": risk_level,
            "score": risk_score,
            "factors": factors
        }
    
    def _prioritize_actions(self,
                           risk_assessments: List[Dict[str, Any]],
                           stray_components: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Prioritize remediation actions."""
        actions = []
        
        # Stray components - high priority (easy fix)
        for stray in stray_components:
            actions.append({
                "action": f"Remove stray component: {stray['component']['name']}",
                "priority": 9,
                "urgency": "High",
                "effort": "Low",
                "impact": "High",
                "reason": "Stray component can be removed quickly, reducing attack surface"
            })
        
        # High actual risk - high priority
        for assessment in risk_assessments:
            if assessment["actual_risk"] in ["Critical", "High"] and not assessment["is_stray"]:
                actions.append({
                    "action": f"Fix vulnerability: {assessment['vulnerability']['type']} in {assessment['vulnerability']['endpoint']}",
                    "priority": 8 if assessment["actual_risk"] == "Critical" else 7,
                    "urgency": "High" if assessment["actual_risk"] == "Critical" else "Medium",
                    "effort": "Medium",
                    "impact": "High",
                    "reason": f"High actual risk ({assessment['actual_risk']}) despite code severity ({assessment['code_severity']})"
                })
        
        # Configure protection - medium priority
        for assessment in risk_assessments:
            if not assessment["is_stray"]:
                factors = assessment.get("factors", [])
                needs_waf = any(f["factor"] == "WAF Protection" and "increases" in f["impact"] for f in factors)
                needs_firewall = any(f["factor"] == "Firewall Protection" and "increases" in f["impact"] for f in factors)
                
                if needs_waf:
                    actions.append({
                        "action": f"Configure WAF rules for {assessment['vulnerability']['endpoint']}",
                        "priority": 6,
                        "urgency": "Medium",
                        "effort": "Low",
                        "impact": "High",
                        "reason": "WAF can provide immediate protection while code is fixed"
                    })
        
        # Sort by priority
        actions.sort(key=lambda x: x["priority"], reverse=True)
        
        return actions
    
    def _matches_endpoint(self, request_uri: str, endpoint: str) -> bool:
        """Check if request URI matches endpoint."""
        if not request_uri or not endpoint:
            return False
        return endpoint in request_uri or request_uri.startswith(endpoint)
    
    def _matches_attack_type(self, rule_name: str, vuln_type: str) -> bool:
        """Check if WAF rule matches vulnerability type."""
        type_mapping = {
            "SQL Injection": ["SQL", "942100"],
            "XSS": ["XSS", "941100"],
            "RCE": ["RCE", "932100"],
            "Path Traversal": ["Path", "930100"]
        }
        
        if not rule_name or not vuln_type:
            return False
        
        rule_upper = rule_name.upper()
        vuln_upper = vuln_type.upper()
        
        # Direct match
        if vuln_upper in rule_upper:
            return True
        
        # Check mapping
        for key, patterns in type_mapping.items():
            if key.upper() in vuln_upper:
                return any(p.upper() in rule_upper for p in patterns)
        
        return False
    
    def _find_component_by_endpoint(self, endpoint: str, component_map: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Find component by endpoint."""
        for name, component in component_map.get("components", {}).items():
            if endpoint in component.get("endpoints", []):
                return {"name": name, **component}
        return None
    
    def _check_waf_protection(self, endpoint: str, waf_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check WAF protection for endpoint."""
        related_logs = [
            log for log in waf_logs
            if self._matches_endpoint(log.get("request_uri"), endpoint)
        ]
        
        return {
            "configured": len(related_logs) > 0,
            "effective": any(log.get("action") == "BLOCK" for log in related_logs),
            "attacks_blocked": sum(1 for log in related_logs if log.get("action") == "BLOCK"),
            "attacks_allowed": sum(1 for log in related_logs if log.get("action") == "ALLOW")
        }
    
    def _check_firewall_protection(self, component: Optional[Dict[str, Any]], 
                                   firewall_rules: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check firewall protection for component."""
        if not component:
            return {"configured": False, "effective": False}
        
        # Check if firewall rules exist for component's subnet
        subnet = component.get("subnet")
        relevant_rules = [
            rule for rule in firewall_rules
            if subnet in str(rule.get("destination", ""))
        ]
        
        return {
            "configured": len(relevant_rules) > 0,
            "effective": any(rule.get("action") == "DENY" for rule in relevant_rules),
            "rules": relevant_rules
        }
    
    def _summarize_protection(self, assessments: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Summarize protection across all vulnerabilities."""
        total = len(assessments)
        waf_protected = sum(1 for a in assessments if a["protection_layers"]["waf"].get("effective", False))
        firewall_protected = sum(1 for a in assessments if a["protection_layers"]["firewall"].get("configured", False))
        code_validated = sum(1 for a in assessments if a["protection_layers"]["code_validation"].get("input_validation", False))
        
        return {
            "total_vulnerabilities": total,
            "waf_protected": waf_protected,
            "firewall_protected": firewall_protected,
            "code_validated": code_validated,
            "fully_protected": sum(1 for a in assessments if all([
                a["protection_layers"]["waf"].get("effective", False),
                a["protection_layers"]["firewall"].get("configured", False),
                a["protection_layers"]["code_validation"].get("input_validation", False)
            ]))
        }
    
    def _get_recommendation(self, actual_risk: Dict[str, Any], is_stray: bool) -> str:
        """Get recommendation based on risk assessment."""
        if is_stray:
            return "Remove stray component (low effort, high impact)"
        
        risk_level = actual_risk["level"]
        
        if risk_level == "Critical":
            return "URGENT: Fix immediately, configure WAF if not already"
        elif risk_level == "High":
            return "Fix soon, configure WAF for immediate protection"
        elif risk_level == "Medium":
            return "Fix in next sprint, consider WAF rules"
        else:
            return "Monitor, fix in regular maintenance"



