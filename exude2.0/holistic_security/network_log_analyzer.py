"""Network Log Analyzer - Analyze logs for security issues."""

import logging
import re
from typing import Dict, Any, List
from datetime import datetime, timedelta
from collections import defaultdict

logger = logging.getLogger(__name__)


class NetworkLogAnalyzer:
    """Analyze network logs for security issues."""
    
    def __init__(self):
        """Initialize network log analyzer."""
        self.attack_patterns = {
            "port_scan": self._detect_port_scan,
            "ddos": self._detect_ddos,
            "brute_force": self._detect_brute_force,
            "threat_intel": self._detect_threat_intel,
            "suspicious_traffic": self._detect_suspicious_traffic
        }
    
    def analyze(self, parsed_log: Dict[str, Any], log_type: str) -> Dict[str, Any]:
        """Analyze log for security issues.
        
        Args:
            parsed_log: Parsed log data
            log_type: Type of log
        
        Returns:
            Analysis results
        """
        analysis = {
            "log_type": log_type,
            "timestamp": parsed_log.get("timestamp"),
            "security_issues": [],
            "attack_patterns": [],
            "anomalies": [],
            "risk_level": "Low",
            "recommendations": []
        }
        
        # Check for attack patterns
        attack_patterns = self._detect_attack_patterns(parsed_log, log_type)
        analysis["attack_patterns"] = attack_patterns
        
        # Check for anomalies
        anomalies = self._detect_anomalies(parsed_log, log_type)
        analysis["anomalies"] = anomalies
        
        # Assess risk
        analysis["risk_level"] = self._assess_risk(attack_patterns, anomalies)
        
        # Generate recommendations
        analysis["recommendations"] = self._generate_recommendations(
            attack_patterns, anomalies, log_type
        )
        
        return analysis
    
    def analyze_batch(self, parsed_logs: List[Dict[str, Any]], log_type: str) -> Dict[str, Any]:
        """Analyze batch of logs.
        
        Args:
            parsed_logs: List of parsed logs
            log_type: Type of logs
        
        Returns:
            Batch analysis results
        """
        # Analyze individual logs
        analyses = [self.analyze(log, log_type) for log in parsed_logs]
        
        # Aggregate analysis
        aggregated = {
            "log_type": log_type,
            "total_logs": len(parsed_logs),
            "high_risk_logs": sum(1 for a in analyses if a["risk_level"] == "High"),
            "medium_risk_logs": sum(1 for a in analyses if a["risk_level"] == "Medium"),
            "low_risk_logs": sum(1 for a in analyses if a["risk_level"] == "Low"),
            "attack_patterns": self._aggregate_patterns(analyses),
            "anomalies": self._aggregate_anomalies(analyses),
            "top_source_ips": self._get_top_source_ips(parsed_logs),
            "top_destinations": self._get_top_destinations(parsed_logs)
        }
        
        return {
            "individual_analyses": analyses,
            "aggregated": aggregated
        }
    
    def _detect_attack_patterns(self, log: Dict, log_type: str) -> List[Dict]:
        """Detect attack patterns in log."""
        patterns = []
        
        for pattern_name, detector in self.attack_patterns.items():
            try:
                if detector(log, log_type):
                    pattern_info = self._get_pattern_info(pattern_name)
                    patterns.append(pattern_info)
            except Exception as e:
                logger.warning(f"Error detecting pattern {pattern_name}: {e}")
        
        # Check for threat intelligence matches
        if log.get("threat_type") or log.get("threat_category"):
            patterns.append({
                "type": "Threat Intelligence Match",
                "severity": "High",
                "indicators": [
                    log.get("threat_type", "Unknown threat"),
                    log.get("threat_category", "Unknown category")
                ],
                "description": f"Threat intelligence match: {log.get('threat_type', 'Unknown')}"
            })
        
        return patterns
    
    def _detect_port_scan(self, log: Dict, log_type: str) -> bool:
        """Detect port scanning pattern."""
        # This would need context from multiple logs
        # For single log, check for suspicious patterns
        if log_type in ["azfw_network_rule", "generic_firewall"]:
            # Check for multiple destination ports from same source
            # This requires batch analysis
            return False
        return False
    
    def _detect_ddos(self, log: Dict, log_type: str) -> bool:
        """Detect DDoS pattern."""
        # DDoS detection requires batch analysis
        return False
    
    def _detect_brute_force(self, log: Dict, log_type: str) -> bool:
        """Detect brute force pattern."""
        # Check for multiple failed attempts
        if log.get("action") == "Deny" or log.get("status_code") in [401, 403]:
            # Would need context from multiple logs
            return False
        return False
    
    def _detect_threat_intel(self, log: Dict, log_type: str) -> bool:
        """Detect threat intelligence match."""
        return bool(log.get("threat_type") or log.get("threat_category"))
    
    def _detect_suspicious_traffic(self, log: Dict, log_type: str) -> bool:
        """Detect suspicious traffic patterns."""
        # Check for suspicious ports
        suspicious_ports = [22, 23, 135, 139, 445, 1433, 3389]
        dest_port = log.get("destination_port")
        if dest_port in suspicious_ports:
            return True
        
        # Check for suspicious protocols
        suspicious_protocols = ["ICMP"]
        if log.get("protocol") in suspicious_protocols:
            return True
        
        return False
    
    def _detect_anomalies(self, log: Dict, log_type: str) -> List[Dict]:
        """Detect anomalies in log."""
        anomalies = []
        
        # Check for unusual ports
        dest_port = log.get("destination_port")
        if dest_port and dest_port > 49152:  # Ephemeral ports
            anomalies.append({
                "type": "Unusual Port",
                "description": f"Connection to ephemeral port {dest_port}"
            })
        
        # Check for blocked connections
        if log.get("action") == "Deny" or log.get("action") == "BLOCK":
            anomalies.append({
                "type": "Blocked Connection",
                "description": "Connection was blocked by firewall/WAF",
                "severity": "Medium"
            })
        
        return anomalies
    
    def _assess_risk(self, attack_patterns: List[Dict], anomalies: List[Dict]) -> str:
        """Assess risk level."""
        # Count high severity patterns
        high_severity = sum(1 for p in attack_patterns if p.get("severity") == "High")
        medium_severity = sum(1 for p in attack_patterns if p.get("severity") == "Medium")
        
        if high_severity > 0:
            return "High"
        elif medium_severity > 0 or len(anomalies) > 2:
            return "Medium"
        else:
            return "Low"
    
    def _generate_recommendations(self, patterns: List[Dict], 
                                 anomalies: List[Dict], log_type: str) -> List[str]:
        """Generate recommendations."""
        recommendations = []
        
        if patterns:
            recommendations.append("Review attack patterns and consider blocking source IPs")
        
        if any(p.get("type") == "Threat Intelligence Match" for p in patterns):
            recommendations.append("URGENT: Threat intelligence match detected - block source IP immediately")
        
        if anomalies:
            recommendations.append("Investigate anomalies and review firewall rules")
        
        if log_type.startswith("azfw"):
            recommendations.append("Review Azure Firewall rules and policies")
        
        return recommendations
    
    def _get_pattern_info(self, pattern_name: str) -> Dict[str, Any]:
        """Get pattern information."""
        pattern_info = {
            "port_scan": {
                "type": "Port Scanning",
                "severity": "Medium",
                "description": "Multiple ports accessed from same source IP"
            },
            "ddos": {
                "type": "DDoS",
                "severity": "High",
                "description": "Distributed denial of service attack"
            },
            "brute_force": {
                "type": "Brute Force",
                "severity": "High",
                "description": "Multiple failed authentication attempts"
            },
            "threat_intel": {
                "type": "Threat Intelligence Match",
                "severity": "High",
                "description": "Source IP matches threat intelligence"
            },
            "suspicious_traffic": {
                "type": "Suspicious Traffic",
                "severity": "Medium",
                "description": "Traffic to suspicious ports or protocols"
            }
        }
        
        return pattern_info.get(pattern_name, {
            "type": pattern_name,
            "severity": "Medium",
            "description": "Unknown pattern"
        })
    
    def _aggregate_patterns(self, analyses: List[Dict]) -> Dict[str, int]:
        """Aggregate attack patterns."""
        pattern_counts = defaultdict(int)
        
        for analysis in analyses:
            for pattern in analysis.get("attack_patterns", []):
                pattern_type = pattern.get("type", "Unknown")
                pattern_counts[pattern_type] += 1
        
        return dict(pattern_counts)
    
    def _aggregate_anomalies(self, analyses: List[Dict]) -> Dict[str, int]:
        """Aggregate anomalies."""
        anomaly_counts = defaultdict(int)
        
        for analysis in analyses:
            for anomaly in analysis.get("anomalies", []):
                anomaly_type = anomaly.get("type", "Unknown")
                anomaly_counts[anomaly_type] += 1
        
        return dict(anomaly_counts)
    
    def _get_top_source_ips(self, logs: List[Dict], top_n: int = 10) -> List[Dict]:
        """Get top source IPs."""
        ip_counts = defaultdict(int)
        
        for log in logs:
            source_ip = log.get("source_ip")
            if source_ip:
                ip_counts[source_ip] += 1
        
        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:top_n]
        
        return [{"ip": ip, "count": count} for ip, count in top_ips]
    
    def _get_top_destinations(self, logs: List[Dict], top_n: int = 10) -> List[Dict]:
        """Get top destinations."""
        dest_counts = defaultdict(int)
        
        for log in logs:
            dest = log.get("destination_ip") or log.get("destination_fqdn") or log.get("request_uri")
            if dest:
                dest_counts[dest] += 1
        
        top_dests = sorted(dest_counts.items(), key=lambda x: x[1], reverse=True)[:top_n]
        
        return [{"destination": dest, "count": count} for dest, count in top_dests]



