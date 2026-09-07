"""Hidden Issue Detector - Find issues scanners miss."""

import logging
from typing import Dict, Any, List, Optional
from collections import defaultdict
from dynamic_log_accessor import DynamicLogAccessor

logger = logging.getLogger(__name__)


class HiddenIssueDetector:
    """Detect issues that scanners miss by analyzing logs + code."""
    
    def __init__(self, log_accessor: DynamicLogAccessor = None):
        """Initialize hidden issue detector.
        
        Args:
            log_accessor: Dynamic log accessor instance
        """
        self.log_accessor = log_accessor or DynamicLogAccessor()
    
    def detect_hidden_issues(self,
                            codebase: Dict[str, Any],
                            time_range: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """Detect issues scanners miss by analyzing logs + code.
        
        Args:
            codebase: Codebase analysis results with:
                - vulnerabilities: List of detected vulnerabilities
                - patterns: Code patterns
                - endpoints: API endpoints
            time_range: Time range for log analysis (default: 7 days)
        
        Returns:
            List of hidden issues found
        """
        if time_range is None:
            time_range = {"hours": 168}  # 7 days
        
        logger.info("Detecting hidden issues...")
        
        hidden_issues = []
        
        # 1. Query all relevant logs
        all_logs = self._query_all_logs(time_range)
        
        # 2. Analyze code patterns
        code_patterns = codebase.get("patterns", [])
        detected_vulns = codebase.get("vulnerabilities", [])
        endpoints = codebase.get("endpoints", [])
        
        # 3. Correlate logs with code
        correlations = self._correlate_logs_code(all_logs, code_patterns, endpoints)
        
        # 4. Find mismatches (attacks in logs but no code vulnerability detected)
        mismatches = self._find_mismatches(correlations, detected_vulns)
        hidden_issues.extend(mismatches)
        
        # 5. Find unprotected code (code vulnerable but no WAF/firewall protection)
        unprotected = self._find_unprotected_code(code_patterns, detected_vulns, all_logs)
        hidden_issues.extend(unprotected)
        
        # 6. Find configuration issues (WAF rules not matching code patterns)
        config_issues = self._find_config_issues(code_patterns, all_logs)
        hidden_issues.extend(config_issues)
        
        # 7. Find attack patterns not covered by code analysis
        uncovered_attacks = self._find_uncovered_attacks(all_logs, detected_vulns)
        hidden_issues.extend(uncovered_attacks)
        
        logger.info(f"Found {len(hidden_issues)} hidden issues")
        
        return hidden_issues
    
    def _query_all_logs(self, time_range: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        """Query all relevant logs."""
        logs = {}
        
        if not self.log_accessor:
            return logs
        
        # Query WAF logs
        try:
            logs["waf"] = self.log_accessor.query_logs(
                source="azure",
                log_type="ApplicationGatewayFirewallLog",
                query="",
                time_range=time_range
            )
        except Exception as e:
            logger.warning(f"Could not query WAF logs: {e}")
            logs["waf"] = []
        
        # Query firewall logs
        try:
            logs["firewall"] = self.log_accessor.query_logs(
                source="azure",
                log_type="AZFWNetworkRule",
                query="",
                time_range=time_range
            )
        except Exception as e:
            logger.warning(f"Could not query firewall logs: {e}")
            logs["firewall"] = []
        
        # Query threat intel
        try:
            logs["threat_intel"] = self.log_accessor.query_logs(
                source="azure",
                log_type="AZFWThreatIntel",
                query="",
                time_range=time_range
            )
        except Exception as e:
            logger.warning(f"Could not query threat intel: {e}")
            logs["threat_intel"] = []
        
        # Query application logs
        try:
            logs["app"] = self.log_accessor.query_logs(
                source="azure",
                log_type="AppServiceHTTPLogs",
                query="",
                time_range=time_range
            )
        except Exception as e:
            logger.warning(f"Could not query app logs: {e}")
            logs["app"] = []
        
        return logs
    
    def _correlate_logs_code(self,
                            logs: Dict[str, List[Dict]],
                            code_patterns: List[Dict],
                            endpoints: List[str]) -> List[Dict[str, Any]]:
        """Correlate logs with code."""
        correlations = []
        
        # Map endpoints to code patterns
        endpoint_pattern_map = {}
        for pattern in code_patterns:
            endpoint = pattern.get("endpoint")
            if endpoint:
                endpoint_pattern_map[endpoint] = pattern
        
        # Check WAF logs
        for log in logs.get("waf", []):
            request_uri = log.get("RequestUri", "")
            rule_id = log.get("RuleId", "")
            action = log.get("Action", "")
            
            # Find matching endpoint
            matching_endpoint = None
            for endpoint in endpoints:
                if endpoint in request_uri:
                    matching_endpoint = endpoint
                    break
            
            if matching_endpoint:
                pattern = endpoint_pattern_map.get(matching_endpoint)
                correlations.append({
                    "log_type": "waf",
                    "log_entry": log,
                    "endpoint": matching_endpoint,
                    "code_pattern": pattern,
                    "attack_detected": action == "Block",
                    "rule_id": rule_id
                })
        
        return correlations
    
    def _find_mismatches(self,
                        correlations: List[Dict],
                        detected_vulns: List[Dict]) -> List[Dict[str, Any]]:
        """Find cases where logs show attacks but scanner didn't find vulnerability."""
        mismatches = []
        
        # Map detected vulnerabilities by endpoint
        vuln_by_endpoint = {}
        for vuln in detected_vulns:
            endpoint = vuln.get("endpoint") or vuln.get("location", "")
            if endpoint:
                vuln_by_endpoint[endpoint] = vuln
        
        for correlation in correlations:
            endpoint = correlation.get("endpoint")
            log_shows_attack = correlation.get("attack_detected", False)
            code_pattern = correlation.get("code_pattern")
            
            # If logs show attack but no vulnerability detected for this endpoint
            if log_shows_attack and endpoint not in vuln_by_endpoint:
                mismatches.append({
                    "type": "Scanner Miss",
                    "severity": "High",
                    "description": f"Logs show attack on {endpoint} but scanner didn't detect vulnerability",
                    "location": endpoint,
                    "attack_pattern": correlation.get("log_entry", {}).get("RuleName", "Unknown"),
                    "rule_id": correlation.get("rule_id"),
                    "evidence": {
                        "waf_log": correlation.get("log_entry"),
                        "code_pattern": code_pattern
                    },
                    "recommendation": "Review code manually - scanner may have missed this vulnerability. Check for: " + \
                                    correlation.get("log_entry", {}).get("RuleName", "attack pattern")
                })
        
        return mismatches
    
    def _find_unprotected_code(self,
                               code_patterns: List[Dict],
                               detected_vulns: List[Dict],
                               logs: Dict[str, List[Dict]]) -> List[Dict[str, Any]]:
        """Find vulnerable code without protection."""
        unprotected = []
        
        # Get WAF rules from logs
        waf_rules = set()
        for log in logs.get("waf", []):
            rule_id = log.get("RuleId")
            if rule_id:
                waf_rules.add(rule_id)
        
        # Check each vulnerability
        for vuln in detected_vulns:
            endpoint = vuln.get("endpoint") or vuln.get("location", "")
            vuln_type = vuln.get("type", "")
            
            if not endpoint:
                continue
            
            # Check if WAF protects this endpoint
            waf_protection = self._check_waf_protection(endpoint, logs.get("waf", []))
            
            # Check if firewall protects this
            firewall_protection = self._check_firewall_protection(endpoint, logs.get("firewall", []))
            
            if not waf_protection and not firewall_protection:
                unprotected.append({
                    "type": "Unprotected Vulnerability",
                    "severity": "High",
                    "description": f"Vulnerable code at {endpoint} has no WAF/firewall protection",
                    "location": endpoint,
                    "vulnerability_type": vuln_type,
                    "vulnerability": vuln,
                    "recommendation": f"Configure WAF rules for {vuln_type} attacks on {endpoint} or add firewall rules"
                })
        
        return unprotected
    
    def _find_config_issues(self,
                           code_patterns: List[Dict],
                           logs: Dict[str, List[Dict]]) -> List[Dict[str, Any]]:
        """Find WAF/firewall configuration issues."""
        config_issues = []
        
        # Analyze WAF rules vs code patterns
        waf_rules = {}
        for log in logs.get("waf", []):
            rule_id = log.get("RuleId")
            rule_name = log.get("RuleName", "")
            if rule_id:
                waf_rules[rule_id] = rule_name
        
        # Check if code patterns have corresponding WAF rules
        for pattern in code_patterns:
            if pattern.get("vulnerable"):
                vuln_type = pattern.get("type", "")
                endpoint = pattern.get("endpoint", "")
                
                # Check if WAF has rule for this vulnerability type
                has_rule = self._rule_matches_vulnerability(waf_rules, vuln_type)
                
                if not has_rule:
                    config_issues.append({
                        "type": "WAF Configuration Gap",
                        "severity": "Medium",
                        "description": f"WAF rules don't cover vulnerability pattern: {vuln_type}",
                        "pattern": vuln_type,
                        "endpoint": endpoint,
                        "recommendation": f"Add WAF rule for {vuln_type} attacks (e.g., OWASP rule for {vuln_type})"
                    })
        
        return config_issues
    
    def _find_uncovered_attacks(self,
                               logs: Dict[str, List[Dict]],
                               detected_vulns: List[Dict]) -> List[Dict[str, Any]]:
        """Find attack patterns in logs not covered by code analysis."""
        uncovered = []
        
        # Get attack types from logs
        attack_types = set()
        for log in logs.get("waf", []):
            rule_name = log.get("RuleName", "")
            if rule_name:
                attack_types.add(rule_name)
        
        # Get vulnerability types from code analysis
        vuln_types = {vuln.get("type", "") for vuln in detected_vulns}
        
        # Find attacks not covered
        for attack_type in attack_types:
            # Check if this attack type is covered by code analysis
            if not self._is_covered_by_code_analysis(attack_type, vuln_types):
                uncovered.append({
                    "type": "Uncovered Attack Pattern",
                    "severity": "Medium",
                    "description": f"Attack pattern {attack_type} detected in logs but not found in code analysis",
                    "attack_pattern": attack_type,
                    "recommendation": f"Review code for {attack_type} vulnerabilities. Scanner may not detect this pattern."
                })
        
        return uncovered
    
    def _check_waf_protection(self, endpoint: str, waf_logs: List[Dict]) -> bool:
        """Check if endpoint is protected by WAF."""
        for log in waf_logs:
            request_uri = log.get("RequestUri", "")
            if endpoint in request_uri:
                # If WAF is logging for this endpoint, it's likely protected
                return True
        return False
    
    def _check_firewall_protection(self, endpoint: str, firewall_logs: List[Dict]) -> bool:
        """Check if endpoint is protected by firewall."""
        # Firewall protection is harder to determine from logs alone
        # Would need firewall configuration
        return False
    
    def _rule_matches_vulnerability(self, waf_rules: Dict[str, str], vuln_type: str) -> bool:
        """Check if WAF rules match vulnerability type."""
        vuln_type_lower = vuln_type.lower()
        
        for rule_name in waf_rules.values():
            rule_lower = rule_name.lower()
            # Check if rule name contains vulnerability type keywords
            if any(keyword in rule_lower for keyword in [vuln_type_lower, "injection", "xss", "rce"]):
                return True
        
        return False
    
    def _is_covered_by_code_analysis(self, attack_type: str, vuln_types: set) -> bool:
        """Check if attack type is covered by code analysis."""
        attack_lower = attack_type.lower()
        
        # Map attack types to vulnerability types
        type_mapping = {
            "sql injection": "SQL Injection",
            "xss": "XSS",
            "cross-site scripting": "XSS",
            "rce": "RCE",
            "remote code execution": "RCE",
            "path traversal": "Path Traversal"
        }
        
        for keyword, vuln_type in type_mapping.items():
            if keyword in attack_lower:
                if vuln_type in vuln_types:
                    return True
        
        return False



