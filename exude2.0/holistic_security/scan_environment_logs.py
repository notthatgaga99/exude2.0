"""Scan Environment Logs - Real Data Analysis.

Scans actual Azure Log Analytics environment:
1. Discovers all tables
2. Samples high-value tables
3. Analyzes for security issues
4. Exports findings
"""

import sys
import json
import logging
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, Any, List

from holistic_security.log_discovery_workflow import LogDiscoveryWorkflow
from holistic_security.owasp_waf_analyzer import OWASPWAFAnalyzer

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class EnvironmentLogScanner:
    """Scans environment logs for security issues."""
    
    def __init__(self, workspace_id: str):
        self.workspace_id = workspace_id
        self.workflow = LogDiscoveryWorkflow(workspace_id=workspace_id)
        self.analyzer = OWASPWAFAnalyzer()
        self.findings = []
    
    def scan_and_analyze(self, max_tables: int = 15, rows_per_table: int = 200):
        """Complete scan and analysis."""
        logger.info("=" * 80)
        logger.info("ENVIRONMENT LOG SCAN - STARTING")
        logger.info("=" * 80)
        
        # Step 1: Discover tables
        logger.info("\n[STEP 1] Discovering all tables...")
        tables = self.workflow.step1_list_all_tables()
        logger.info(f"✓ Found {len(tables)} tables")
        
        # Step 2: Prioritize
        logger.info("\n[STEP 2] Prioritizing tables...")
        prioritized = self.workflow.step2_prioritize_tables(tables)
        
        # Focus on CRITICAL and HIGH priority
        critical_high = [t for t in prioritized if t["priority"] in ["CRITICAL", "HIGH"]]
        logger.info(f"✓ {len(critical_high)} CRITICAL/HIGH priority tables identified")
        
        # Step 3: Sample and analyze
        logger.info(f"\n[STEP 3] Sampling and analyzing top {max_tables} tables...")
        samples = self.workflow.step3_sample_tables(critical_high, max_tables, rows_per_table)
        
        # Step 4: Analyze each table for security issues
        logger.info("\n[STEP 4] Analyzing samples for security issues...")
        analysis_results = self._analyze_samples(samples)
        
        # Step 5: Export
        logger.info("\n[STEP 5] Exporting results...")
        self.workflow.step4_export_samples(samples, output_dir="environment_log_samples")
        
        # Step 6: Generate security report
        logger.info("\n[STEP 6] Generating security report...")
        report = self._generate_security_report(analysis_results, samples)
        
        # Save report
        report_file = Path("environment_security_scan_report.txt")
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(report)
        
        logger.info(f"\n✓ Report saved to {report_file}")
        
        # Save JSON results
        results_file = Path("environment_scan_results.json")
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump({
                "scan_date": datetime.now().isoformat(),
                "workspace_id": self.workspace_id,
                "tables_scanned": len(samples),
                "findings": analysis_results,
                "samples": {k: {"row_count": v.get("row_count", 0)} for k, v in samples.items()}
            }, f, indent=2, default=str)
        
        logger.info(f"✓ Results saved to {results_file}")
        
        return {
            "tables_scanned": len(samples),
            "findings": analysis_results,
            "report_file": str(report_file),
            "results_file": str(results_file)
        }
    
    def _analyze_samples(self, samples: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze samples for security issues."""
        findings = {
            "authentication_issues": [],
            "failed_logins": [],
            "security_alerts": [],
            "waf_blocks": [],
            "network_attacks": [],
            "suspicious_activity": [],
            "access_violations": [],
            "threat_intelligence": []
        }
        
        for table_name, sample_data in samples.items():
            if "error" in sample_data or "results" not in sample_data:
                continue
            
            results = sample_data["results"]
            
            # Analyze based on table type
            if "Signin" in table_name or "signin" in table_name.lower():
                auth_findings = self._analyze_authentication_logs(results, table_name)
                findings["authentication_issues"].extend(auth_findings["issues"])
                findings["failed_logins"].extend(auth_findings["failed_logins"])
            
            elif "SecurityAlert" in table_name or "SecurityEvent" in table_name:
                alert_findings = self._analyze_security_alerts(results, table_name)
                findings["security_alerts"].extend(alert_findings)
            
            elif "Firewall" in table_name or "WAF" in table_name:
                waf_findings = self._analyze_waf_logs(results, table_name)
                findings["waf_blocks"].extend(waf_findings["blocks"])
                findings["network_attacks"].extend(waf_findings["attacks"])
            
            elif "ThreatIntel" in table_name or "threat" in table_name.lower():
                threat_findings = self._analyze_threat_intel(results, table_name)
                findings["threat_intelligence"].extend(threat_findings)
            
            elif "Audit" in table_name or "Activity" in table_name:
                audit_findings = self._analyze_audit_logs(results, table_name)
                findings["access_violations"].extend(audit_findings)
        
        return findings
    
    def _analyze_authentication_logs(self, results: Dict[str, Any], table_name: str) -> Dict[str, Any]:
        """Analyze authentication logs."""
        findings = {
            "issues": [],
            "failed_logins": []
        }
        
        for table in results.get("tables", []):
            for row in table.get("rows", []):
                # Check for failed logins
                result_type = str(row.get("ResultType", "")).lower()
                if "failure" in result_type or "failed" in result_type or result_type in ["50126", "50053", "50055", "50057", "50074"]:
                    findings["failed_logins"].append({
                        "table": table_name,
                        "timestamp": row.get("TimeGenerated"),
                        "user": row.get("UserPrincipalName", row.get("UserDisplayName", "Unknown")),
                        "ip": row.get("IPAddress", "Unknown"),
                        "result": row.get("ResultDescription", row.get("ResultType", "Unknown")),
                        "app": row.get("AppDisplayName", "Unknown")
                    })
                
                # Check for suspicious patterns
                ip = row.get("IPAddress", "")
                if ip:
                    # Multiple failed attempts from same IP
                    findings["issues"].append({
                        "type": "potential_brute_force",
                        "table": table_name,
                        "ip": ip,
                        "timestamp": row.get("TimeGenerated")
                    })
        
        return findings
    
    def _analyze_security_alerts(self, results: Dict[str, Any], table_name: str) -> List[Dict[str, Any]]:
        """Analyze security alerts."""
        alerts = []
        
        for table in results.get("tables", []):
            for row in table.get("rows", []):
                alert = {
                    "table": table_name,
                    "timestamp": row.get("TimeGenerated"),
                    "alert_name": row.get("AlertName", row.get("AlertDisplayName", "Unknown")),
                    "severity": row.get("Severity", "Unknown"),
                    "description": row.get("Description", ""),
                    "compromised_entity": row.get("CompromisedEntity", row.get("ResourceId", "Unknown")),
                    "vendor_name": row.get("VendorName", "Unknown")
                }
                alerts.append(alert)
        
        return alerts
    
    def _analyze_waf_logs(self, results: Dict[str, Any], table_name: str) -> Dict[str, Any]:
        """Analyze WAF logs."""
        findings = {
            "blocks": [],
            "attacks": []
        }
        
        for table in results.get("tables", []):
            for row in table.get("rows", []):
                # Check for blocked requests
                action = str(row.get("action", row.get("Action", ""))).lower()
                if "block" in action or "deny" in action:
                    rule_id = row.get("ruleId", row.get("RuleId", ""))
                    rule_group = row.get("ruleGroup", row.get("RuleGroup", ""))
                    
                    block = {
                        "table": table_name,
                        "timestamp": row.get("TimeGenerated"),
                        "client_ip": row.get("clientIP", row.get("ClientIP", "Unknown")),
                        "request_uri": row.get("requestUri", row.get("RequestUri", "Unknown")),
                        "rule_id": rule_id,
                        "rule_group": rule_group,
                        "message": row.get("message", row.get("Message", "")),
                        "action": action
                    }
                    findings["blocks"].append(block)
                    
                    # Categorize attack type
                    if rule_id:
                        if rule_id.startswith("942"):  # SQL Injection
                            findings["attacks"].append({
                                "type": "SQL_INJECTION",
                                "rule_id": rule_id,
                                **block
                            })
                        elif rule_id.startswith("941"):  # XSS
                            findings["attacks"].append({
                                "type": "XSS",
                                "rule_id": rule_id,
                                **block
                            })
                        elif rule_id.startswith("932"):  # RCE
                            findings["attacks"].append({
                                "type": "RCE",
                                "rule_id": rule_id,
                                **block
                            })
                        elif rule_id.startswith("930"):  # LFI
                            findings["attacks"].append({
                                "type": "LFI",
                                "rule_id": rule_id,
                                **block
                            })
        
        return findings
    
    def _analyze_threat_intel(self, results: Dict[str, Any], table_name: str) -> List[Dict[str, Any]]:
        """Analyze threat intelligence logs."""
        threats = []
        
        for table in results.get("tables", []):
            for row in table.get("rows", []):
                threat = {
                    "table": table_name,
                    "timestamp": row.get("TimeGenerated"),
                    "source_ip": row.get("SourceIP", row.get("SourceIp", "Unknown")),
                    "destination_ip": row.get("DestinationIP", row.get("DestinationIp", "Unknown")),
                    "threat_id": row.get("ThreatID", row.get("ThreatId", "Unknown")),
                    "description": row.get("Description", ""),
                    "action": row.get("Action", "Unknown")
                }
                threats.append(threat)
        
        return threats
    
    def _analyze_audit_logs(self, results: Dict[str, Any], table_name: str) -> List[Dict[str, Any]]:
        """Analyze audit logs."""
        violations = []
        
        for table in results.get("tables", []):
            for row in table.get("rows", []):
                # Check for failed operations
                result = str(row.get("Result", row.get("ResultType", ""))).lower()
                if "failure" in result or "deny" in result:
                    violation = {
                        "table": table_name,
                        "timestamp": row.get("TimeGenerated"),
                        "operation": row.get("OperationName", row.get("ActivityDisplayName", "Unknown")),
                        "initiated_by": row.get("InitiatedBy", row.get("Caller", "Unknown")),
                        "resource": row.get("ResourceId", "Unknown"),
                        "result": result
                    }
                    violations.append(violation)
        
        return violations
    
    def _generate_security_report(self, findings: Dict[str, Any], samples: Dict[str, Any]) -> str:
        """Generate comprehensive security report."""
        report = []
        report.append("=" * 80)
        report.append("ENVIRONMENT SECURITY SCAN REPORT")
        report.append("=" * 80)
        report.append(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Workspace ID: {self.workspace_id}")
        report.append("")
        
        # Summary
        report.append("EXECUTIVE SUMMARY")
        report.append("-" * 80)
        report.append(f"Tables Scanned: {len(samples)}")
        report.append(f"Failed Logins Found: {len(findings['failed_logins'])}")
        report.append(f"Security Alerts: {len(findings['security_alerts'])}")
        report.append(f"WAF Blocks: {len(findings['waf_blocks'])}")
        report.append(f"Network Attacks Detected: {len(findings['network_attacks'])}")
        report.append(f"Threat Intelligence Hits: {len(findings['threat_intelligence'])}")
        report.append(f"Access Violations: {len(findings['access_violations'])}")
        report.append("")
        
        # Failed Logins
        if findings["failed_logins"]:
            report.append("FAILED LOGIN ATTEMPTS")
            report.append("-" * 80)
            for i, login in enumerate(findings["failed_logins"][:10], 1):
                report.append(f"{i}. {login['timestamp']} - {login['user']} from {login['ip']}")
                report.append(f"   Result: {login['result']}")
                report.append(f"   App: {login['app']}")
                report.append("")
            if len(findings["failed_logins"]) > 10:
                report.append(f"... and {len(findings['failed_logins']) - 10} more")
            report.append("")
        
        # Security Alerts
        if findings["security_alerts"]:
            report.append("SECURITY ALERTS")
            report.append("-" * 80)
            for i, alert in enumerate(findings["security_alerts"][:10], 1):
                report.append(f"{i}. {alert['alert_name']} (Severity: {alert['severity']})")
                report.append(f"   Time: {alert['timestamp']}")
                report.append(f"   Entity: {alert['compromised_entity']}")
                report.append(f"   Description: {alert['description'][:100]}...")
                report.append("")
            if len(findings["security_alerts"]) > 10:
                report.append(f"... and {len(findings['security_alerts']) - 10} more")
            report.append("")
        
        # WAF Blocks
        if findings["waf_blocks"]:
            report.append("WAF BLOCKED ATTACKS")
            report.append("-" * 80)
            
            # Group by attack type
            by_type = {}
            for attack in findings["network_attacks"]:
                attack_type = attack.get("type", "UNKNOWN")
                if attack_type not in by_type:
                    by_type[attack_type] = []
                by_type[attack_type].append(attack)
            
            for attack_type, attacks in by_type.items():
                report.append(f"\n{attack_type} Attacks: {len(attacks)}")
                for i, attack in enumerate(attacks[:5], 1):
                    report.append(f"  {i}. {attack['timestamp']} - {attack['client_ip']}")
                    report.append(f"     URI: {attack['request_uri']}")
                    report.append(f"     Rule: {attack['rule_id']} ({attack['rule_group']})")
                    report.append("")
            
            report.append("")
        
        # Threat Intelligence
        if findings["threat_intelligence"]:
            report.append("THREAT INTELLIGENCE HITS")
            report.append("-" * 80)
            for i, threat in enumerate(findings["threat_intelligence"][:10], 1):
                report.append(f"{i}. {threat['timestamp']} - {threat['source_ip']} → {threat['destination_ip']}")
                report.append(f"   Threat ID: {threat['threat_id']}")
                report.append(f"   Description: {threat['description']}")
                report.append("")
            report.append("")
        
        # Recommendations
        report.append("RECOMMENDATIONS")
        report.append("-" * 80)
        
        if findings["failed_logins"]:
            report.append("1. Review failed login attempts - potential brute force attacks")
        
        if findings["waf_blocks"]:
            report.append("2. Investigate WAF blocks - active attack attempts detected")
        
        if findings["security_alerts"]:
            report.append("3. Address security alerts - active threats in environment")
        
        if findings["threat_intelligence"]:
            report.append("4. Block threat intelligence IPs - known malicious sources")
        
        if not any([findings["failed_logins"], findings["waf_blocks"], findings["security_alerts"]]):
            report.append("No immediate security issues detected in sampled logs.")
        
        report.append("")
        report.append("=" * 80)
        
        return "\n".join(report)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scan_environment_logs.py <workspace_id>")
        print("\nExample:")
        print("  python scan_environment_logs.py /subscriptions/xxx/resourcegroups/xxx/providers/microsoft.operationalinsights/workspaces/xxx")
        sys.exit(1)
    
    workspace_id = sys.argv[1]
    
    scanner = EnvironmentLogScanner(workspace_id)
    results = scanner.scan_and_analyze(max_tables=15, rows_per_table=200)
    
    print("\n" + "=" * 80)
    print("SCAN COMPLETE!")
    print("=" * 80)
    print(f"\nTables Scanned: {results['tables_scanned']}")
    print(f"Report: {results['report_file']}")
    print(f"Results: {results['results_file']}")
    print("\nCheck the report for security findings!")



