"""Intelligent Severity Assessor - Context-aware severity assessment."""

import logging
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)


class IntelligentSeverityAssessor:
    """Assess alert severity considering all context."""
    
    def assess_severity(self, 
                       alert: Dict[str, Any],
                       code_context: Dict[str, Any] = None,
                       waf_context: Dict[str, Any] = None,
                       firewall_context: Dict[str, Any] = None,
                       component_context: Dict[str, Any] = None) -> Dict[str, Any]:
        """Assess severity considering all context.
        
        Args:
            alert: Alert dictionary with base severity
            code_context: Code context (validation, etc.)
            waf_context: WAF context (rules, effectiveness)
            firewall_context: Firewall context (rules, effectiveness)
            component_context: Component context (status, usage)
        
        Returns:
            Severity assessment with actual severity and reasoning
        """
        if code_context is None:
            code_context = {}
        if waf_context is None:
            waf_context = {}
        if firewall_context is None:
            firewall_context = {}
        if component_context is None:
            component_context = {}
        
        # 1. Base severity from alert
        base_severity = alert.get("severity", "Medium")
        
        # 2. Adjust based on protection layers
        protection_adjustment = self._assess_protection(
            waf_context, firewall_context, code_context
        )
        
        # 3. Adjust based on component status
        component_adjustment = self._assess_component(component_context)
        
        # 4. Adjust based on exploitability
        exploitability_adjustment = self._assess_exploitability(alert)
        
        # 5. Calculate actual severity
        actual_severity = self._calculate_actual_severity(
            base_severity,
            protection_adjustment,
            component_adjustment,
            exploitability_adjustment
        )
        
        return {
            "alert_severity": base_severity,
            "actual_severity": actual_severity["level"],
            "severity_score": actual_severity["score"],
            "adjustments": {
                "protection": protection_adjustment,
                "component": component_adjustment,
                "exploitability": exploitability_adjustment
            },
            "reasoning": actual_severity["reasoning"]
        }
    
    def _assess_protection(self, waf: Dict, firewall: Dict, code: Dict) -> Dict[str, Any]:
        """Assess protection layers."""
        protection_score = 0
        factors = []
        
        # WAF protection
        if waf.get("configured") and waf.get("effective"):
            protection_score += 3
            factors.append("WAF effectively blocks attacks")
        elif not waf.get("configured"):
            protection_score -= 2
            factors.append("WAF not configured - increases risk")
        elif waf.get("configured") and not waf.get("effective"):
            protection_score -= 1
            factors.append("WAF configured but not effective")
        
        # Firewall protection
        if firewall.get("configured") and firewall.get("effective"):
            protection_score += 1
            factors.append("Firewall effectively blocks network attacks")
        elif not firewall.get("configured"):
            protection_score -= 1
            factors.append("Firewall not configured - increases risk")
        
        # Code validation
        if code.get("validation"):
            protection_score += 2
            factors.append("Code has input validation")
        else:
            protection_score -= 2
            factors.append("Code lacks input validation - increases risk")
        
        return {
            "score": protection_score,
            "impact": "reduces" if protection_score > 0 else "increases",
            "factors": factors
        }
    
    def _assess_component(self, component: Dict[str, Any]) -> Dict[str, Any]:
        """Assess component status."""
        status = component.get("status", "active")
        usage = component.get("usage", "in_use")
        integration = component.get("integration", "integrated")
        
        if status == "stray" or usage == "not_used" or integration == "isolated":
            return {
                "score": -5,  # Stray component = much lower severity
                "impact": "reduces",
                "reason": "Stray component can be removed - low priority",
                "factors": ["Component is not in use", "Can be safely removed"]
            }
        
        return {
            "score": 0,
            "impact": "neutral",
            "factors": []
        }
    
    def _assess_exploitability(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Assess exploitability."""
        exploitability = alert.get("exploitability", {})
        factors = []
        score = 0
        
        if exploitability.get("public_exploits"):
            score += 2
            factors.append("Public exploits available - increases risk")
        
        difficulty = exploitability.get("difficulty", "Medium")
        if difficulty == "Easy":
            score += 1
            factors.append("Easy to exploit - increases risk")
        elif difficulty == "Hard":
            score -= 1
            factors.append("Hard to exploit - reduces risk")
        
        if exploitability.get("conditions"):
            conditions = exploitability.get("conditions", [])
            if len(conditions) == 0:
                score += 1
                factors.append("No special conditions needed - increases risk")
            else:
                score -= 1
                factors.append(f"Requires conditions: {conditions} - reduces risk")
        
        return {
            "score": score,
            "impact": "increases" if score > 0 else "reduces" if score < 0 else "neutral",
            "factors": factors
        }
    
    def _calculate_actual_severity(self, base: str, protection: Dict, 
                                   component: Dict, exploitability: Dict) -> Dict[str, Any]:
        """Calculate actual severity."""
        severity_scores = {
            "Critical": 10,
            "High": 8,
            "Medium": 5,
            "Low": 2
        }
        
        base_score = severity_scores.get(base, 5)
        
        # Apply adjustments
        actual_score = base_score
        actual_score += protection.get("score", 0)
        actual_score += component.get("score", 0)
        actual_score += exploitability.get("score", 0)
        
        # Normalize
        actual_score = max(0, min(10, actual_score))
        
        # Map to severity level
        if actual_score >= 8:
            level = "Critical"
        elif actual_score >= 6:
            level = "High"
        elif actual_score >= 4:
            level = "Medium"
        else:
            level = "Low"
        
        # Build reasoning
        reasoning_parts = [f"Base severity: {base}"]
        
        if protection.get("score", 0) != 0:
            impact = protection.get("impact", "neutral")
            reasoning_parts.append(f"Protection layers: {impact} risk")
            if protection.get("factors"):
                reasoning_parts.append(f"  - {', '.join(protection['factors'][:2])}")
        
        if component.get("score", 0) != 0:
            reason = component.get("reason", "")
            reasoning_parts.append(f"Component status: {reason}")
        
        if exploitability.get("score", 0) != 0:
            impact = exploitability.get("impact", "neutral")
            reasoning_parts.append(f"Exploitability: {impact} risk")
            if exploitability.get("factors"):
                reasoning_parts.append(f"  - {', '.join(exploitability['factors'][:2])}")
        
        reasoning_parts.append(f"Actual severity: {level} (score: {actual_score:.1f}/10)")
        
        reasoning = ". ".join(reasoning_parts) + "."
        
        return {
            "level": level,
            "score": actual_score,
            "reasoning": reasoning
        }



