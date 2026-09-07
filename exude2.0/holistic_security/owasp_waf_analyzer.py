"""OWASP Top 20 + WAF Rules Integrated Security Analyzer.

Combines:
- OWASP Top 20 vulnerability detection
- WAF rule mapping
- Code analysis
- WAF log correlation
"""

import re
import ast
import logging
from typing import Dict, Any, List, Optional, Tuple
from pathlib import Path

logger = logging.getLogger(__name__)


# OWASP Top 20 to WAF Rule Mapping
OWASP_WAF_MAPPING = {
    "A01": {
        "name": "Broken Access Control",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100", "920120", "920200", "920220"],
        "cwe_ids": ["CWE-284", "CWE-285", "CWE-639"]
    },
    "A02": {
        "name": "Cryptographic Failures",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100", "920120"],
        "cwe_ids": ["CWE-327", "CWE-798", "CWE-295"]
    },
    "A03": {
        "name": "Injection",
        "waf_rule_group": "REQUEST-942-APPLICATION-ATTACK-SQLI",
        "waf_rule_ids": ["942100", "942110", "942120", "942130", "942140"],
        "cwe_ids": ["CWE-89", "CWE-78", "CWE-79", "CWE-91", "CWE-95"]
    },
    "A04": {
        "name": "Insecure Design",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT, REQUEST-921-PROTOCOL-ATTACK",
        "waf_rule_ids": ["920100", "921100", "921110", "921120"],
        "cwe_ids": ["CWE-209", "CWE-213", "CWE-214"]
    },
    "A05": {
        "name": "Security Misconfiguration",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100", "920120", "920140"],
        "cwe_ids": ["CWE-16", "CWE-209", "CWE-798"]
    },
    "A06": {
        "name": "Vulnerable and Outdated Components",
        "waf_rule_group": "REQUEST-913-SCANNER-DETECTION",
        "waf_rule_ids": ["913100", "913110", "913120"],
        "cwe_ids": ["CWE-1104"]
    },
    "A07": {
        "name": "Identification and Authentication Failures",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT, REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION",
        "waf_rule_ids": ["920100", "943100", "943110", "943120"],
        "cwe_ids": ["CWE-287", "CWE-384", "CWE-613"]
    },
    "A08": {
        "name": "Software and Data Integrity Failures",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100", "920120"],
        "cwe_ids": ["CWE-345", "CWE-494", "CWE-502"]
    },
    "A09": {
        "name": "Security Logging and Monitoring Failures",
        "waf_rule_group": "All",
        "waf_rule_ids": ["All"],
        "cwe_ids": ["CWE-778", "CWE-117"]
    },
    "A10": {
        "name": "Server-Side Request Forgery (SSRF)",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT, REQUEST-921-PROTOCOL-ATTACK",
        "waf_rule_ids": ["920100", "920200", "920220", "921100"],
        "cwe_ids": ["CWE-918"]
    },
    "A11": {
        "name": "Cross-Site Scripting (XSS)",
        "waf_rule_group": "REQUEST-941-APPLICATION-ATTACK-XSS",
        "waf_rule_ids": ["941100", "941110", "941120", "941130", "941140"],
        "cwe_ids": ["CWE-79", "CWE-80", "CWE-83"]
    },
    "A12": {
        "name": "XML External Entity (XXE)",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100", "920140"],
        "cwe_ids": ["CWE-611"]
    },
    "A13": {
        "name": "Deserialization Vulnerabilities",
        "waf_rule_group": "REQUEST-944-APPLICATION-ATTACK-JAVA",
        "waf_rule_ids": ["944100", "944110", "944120"],
        "cwe_ids": ["CWE-502", "CWE-915"]
    },
    "A14": {
        "name": "Insecure Direct Object References (IDOR)",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920200", "920220"],
        "cwe_ids": ["CWE-639"]
    },
    "A15": {
        "name": "Security Misconfiguration (Extended)",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100", "920120", "920140"],
        "cwe_ids": ["CWE-16", "CWE-209"]
    },
    "A16": {
        "name": "Using Components with Known Vulnerabilities",
        "waf_rule_group": "REQUEST-913-SCANNER-DETECTION",
        "waf_rule_ids": ["913100", "913110"],
        "cwe_ids": ["CWE-1104"]
    },
    "A17": {
        "name": "Insufficient Logging & Monitoring",
        "waf_rule_group": "All",
        "waf_rule_ids": ["All"],
        "cwe_ids": ["CWE-778", "CWE-117"]
    },
    "A18": {
        "name": "Weak Cryptography",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100"],
        "cwe_ids": ["CWE-327", "CWE-295"]
    },
    "A19": {
        "name": "API Security Issues",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT, REQUEST-942-APPLICATION-ATTACK-SQLI",
        "waf_rule_ids": ["920100", "942100"],
        "cwe_ids": ["CWE-287", "CWE-306", "CWE-798"]
    },
    "A20": {
        "name": "Business Logic Vulnerabilities",
        "waf_rule_group": "REQUEST-920-PROTOCOL-ENFORCEMENT",
        "waf_rule_ids": ["920100", "920200"],
        "cwe_ids": ["CWE-840"]
    }
}


class OWASPWAFAnalyzer:
    """Analyzes code for OWASP Top 20 vulnerabilities and maps to WAF rules."""
    
    def __init__(self):
        self.patterns = self._load_detection_patterns()
    
    def _load_detection_patterns(self) -> Dict[str, List[Dict[str, Any]]]:
        """Load detection patterns for each OWASP category."""
        return {
            "A01": [
                {"type": "missing_auth", "pattern": r"@app\.route.*\ndef\s+\w+\(\):", "description": "Missing authentication decorator"},
                {"type": "idor", "pattern": r"User\.get\(.*\)|User\.query\.filter_by\(.*\)", "description": "Direct object access without permission check"}
            ],
            "A02": [
                {"type": "weak_hash", "pattern": r"hashlib\.(md5|sha1)\(|bcrypt|argon2", "description": "Weak hashing algorithm"},
                {"type": "hardcoded_secret", "pattern": r"(SECRET_KEY|API_KEY|PASSWORD)\s*=\s*['\"][^'\"]+['\"]", "description": "Hardcoded secret"}
            ],
            "A03": [
                {"type": "sql_injection", "pattern": r"f?['\"]SELECT.*\{.*\}.*FROM|execute\(.*\+.*\)|query\(.*\+.*\)", "description": "SQL injection vulnerability"},
                {"type": "command_injection", "pattern": r"os\.system\(|subprocess\.(run|call|Popen)\(.*shell\s*=\s*True", "description": "Command injection vulnerability"},
                {"type": "code_injection", "pattern": r"eval\(|exec\(|compile\(|__import__\(", "description": "Code injection vulnerability"}
            ],
            "A11": [
                {"type": "xss", "pattern": r"f?['\"].*<script.*\{.*\}.*</script>|innerHTML\s*=|\.html\(.*\+", "description": "XSS vulnerability"},
                {"type": "reflected_xss", "pattern": r"return\s+.*f?['\"].*\{.*\}.*['\"]", "description": "Reflected XSS"}
            ],
            "A10": [
                {"type": "ssrf", "pattern": r"requests\.(get|post|put|delete)\(.*\+|urllib\.(urlopen|request)\(.*\+", "description": "SSRF vulnerability"}
            ],
            "A13": [
                {"type": "deserialization", "pattern": r"pickle\.(loads|load)\(|yaml\.(load|safe_load)\(|json\.loads\(.*\)", "description": "Insecure deserialization"}
            ],
            "A05": [
                {"type": "debug_mode", "pattern": r"DEBUG\s*=\s*True|debug\s*=\s*True", "description": "Debug mode enabled"},
                {"type": "default_credentials", "pattern": r"(admin|password|root)\s*=\s*['\"](admin|password|12345|root)['\"]", "description": "Default credentials"}
            ],
            "A18": [
                {"type": "weak_crypto", "pattern": r"hashlib\.(md5|sha1)|DES\.new\(|MD5\(|SHA1\(", "description": "Weak cryptography"}
            ]
        }
    
    def analyze_code(self, code: str, file_path: str = "unknown") -> List[Dict[str, Any]]:
        """Analyze code for OWASP vulnerabilities."""
        findings = []
        
        # Pattern-based detection
        for owasp_id, patterns in self.patterns.items():
            for pattern_info in patterns:
                matches = re.finditer(pattern_info["pattern"], code, re.MULTILINE)
                for match in matches:
                    line_num = code[:match.start()].count('\n') + 1
                    findings.append({
                        "owasp_id": owasp_id,
                        "owasp_name": OWASP_WAF_MAPPING[owasp_id]["name"],
                        "type": pattern_info["type"],
                        "description": pattern_info["description"],
                        "file_path": file_path,
                        "line_number": line_num,
                        "code_snippet": match.group(0),
                        "waf_rule_group": OWASP_WAF_MAPPING[owasp_id]["waf_rule_group"],
                        "waf_rule_ids": OWASP_WAF_MAPPING[owasp_id]["waf_rule_ids"],
                        "cwe_ids": OWASP_WAF_MAPPING[owasp_id]["cwe_ids"]
                    })
        
        # AST-based detection for more complex patterns
        try:
            tree = ast.parse(code)
            ast_findings = self._analyze_ast(tree, file_path)
            findings.extend(ast_findings)
        except SyntaxError:
            logger.warning(f"Could not parse {file_path} for AST analysis")
        
        return findings
    
    def _analyze_ast(self, tree: ast.AST, file_path: str) -> List[Dict[str, Any]]:
        """Analyze AST for vulnerabilities."""
        findings = []
        
        for node in ast.walk(tree):
            # SQL Injection detection
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in ['execute', 'query']:
                        # Check for string concatenation in arguments
                        for arg in node.args:
                            if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                                findings.append({
                                    "owasp_id": "A03",
                                    "owasp_name": "Injection",
                                    "type": "sql_injection",
                                    "description": "SQL injection via string concatenation",
                                    "file_path": file_path,
                                    "line_number": node.lineno,
                                    "code_snippet": f"Line {node.lineno}",
                                    "waf_rule_group": OWASP_WAF_MAPPING["A03"]["waf_rule_group"],
                                    "waf_rule_ids": OWASP_WAF_MAPPING["A03"]["waf_rule_ids"],
                                    "cwe_ids": OWASP_WAF_MAPPING["A03"]["cwe_ids"]
                                })
            
            # Code injection detection
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id in ['eval', 'exec', 'compile']:
                        findings.append({
                            "owasp_id": "A03",
                            "owasp_name": "Injection",
                            "type": "code_injection",
                            "description": f"Code injection via {node.func.id}()",
                            "file_path": file_path,
                            "line_number": node.lineno,
                            "code_snippet": f"{node.func.id}()",
                            "waf_rule_group": OWASP_WAF_MAPPING["A03"]["waf_rule_group"],
                            "waf_rule_ids": OWASP_WAF_MAPPING["A03"]["waf_rule_ids"],
                            "cwe_ids": OWASP_WAF_MAPPING["A03"]["cwe_ids"]
                        })
        
        return findings
    
    def correlate_with_waf_logs(self, 
                                 code_findings: List[Dict[str, Any]],
                                 waf_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Correlate code findings with WAF logs."""
        correlation = {
            "code_vulnerabilities": len(code_findings),
            "waf_blocks": len([log for log in waf_logs if log.get("action") == "Blocked"]),
            "correlated_findings": [],
            "risk_assessment": {}
        }
        
        # Group code findings by OWASP category
        findings_by_owasp = {}
        for finding in code_findings:
            owasp_id = finding["owasp_id"]
            if owasp_id not in findings_by_owasp:
                findings_by_owasp[owasp_id] = []
            findings_by_owasp[owasp_id].append(finding)
        
        # Correlate with WAF logs
        for owasp_id, findings in findings_by_owasp.items():
            waf_rule_ids = OWASP_WAF_MAPPING[owasp_id]["waf_rule_ids"]
            
            # Find matching WAF blocks
            matching_waf_blocks = [
                log for log in waf_logs
                if log.get("action") == "Blocked" and
                any(rule_id in str(log.get("ruleId", "")) for rule_id in waf_rule_ids)
            ]
            
            if findings and matching_waf_blocks:
                correlation["correlated_findings"].append({
                    "owasp_id": owasp_id,
                    "owasp_name": OWASP_WAF_MAPPING[owasp_id]["name"],
                    "code_findings_count": len(findings),
                    "waf_blocks_count": len(matching_waf_blocks),
                    "risk_level": "HIGH",  # Code vulnerability + WAF blocks = high risk
                    "waf_rule_ids": waf_rule_ids,
                    "code_findings": findings[:3],  # Sample
                    "waf_blocks": matching_waf_blocks[:3]  # Sample
                })
        
        # Risk assessment
        total_correlated = len(correlation["correlated_findings"])
        if total_correlated > 0:
            correlation["risk_assessment"] = {
                "overall_risk": "HIGH" if total_correlated > 3 else "MEDIUM",
                "exploitable_vulnerabilities": total_correlated,
                "recommendation": "Immediate remediation required" if total_correlated > 3 else "Remediation recommended"
            }
        
        return correlation
    
    def generate_report(self, 
                       code_findings: List[Dict[str, Any]],
                       waf_correlation: Optional[Dict[str, Any]] = None) -> str:
        """Generate comprehensive security report."""
        report = []
        report.append("=" * 80)
        report.append("OWASP Top 20 + WAF Rules Security Analysis Report")
        report.append("=" * 80)
        report.append("")
        
        # Code findings summary
        report.append("Code Vulnerabilities Found:")
        report.append("-" * 80)
        
        findings_by_owasp = {}
        for finding in code_findings:
            owasp_id = finding["owasp_id"]
            if owasp_id not in findings_by_owasp:
                findings_by_owasp[owasp_id] = []
            findings_by_owasp[owasp_id].append(finding)
        
        for owasp_id, findings in sorted(findings_by_owasp.items()):
            report.append(f"\n{owasp_id}: {OWASP_WAF_MAPPING[owasp_id]['name']}")
            report.append(f"  Findings: {len(findings)}")
            report.append(f"  WAF Rule Group: {OWASP_WAF_MAPPING[owasp_id]['waf_rule_group']}")
            report.append(f"  WAF Rule IDs: {', '.join(OWASP_WAF_MAPPING[owasp_id]['waf_rule_ids'][:3])}...")
            
            # Sample findings
            for finding in findings[:2]:
                report.append(f"    - {finding['type']}: {finding['description']}")
                report.append(f"      File: {finding['file_path']}:{finding['line_number']}")
        
        # WAF correlation
        if waf_correlation:
            report.append("\n" + "=" * 80)
            report.append("WAF Log Correlation")
            report.append("=" * 80)
            report.append(f"Code Vulnerabilities: {waf_correlation['code_vulnerabilities']}")
            report.append(f"WAF Blocks: {waf_correlation['waf_blocks']}")
            report.append(f"Correlated Findings: {len(waf_correlation['correlated_findings'])}")
            
            if waf_correlation['correlated_findings']:
                report.append("\nHigh-Risk Correlations:")
                for corr in waf_correlation['correlated_findings']:
                    report.append(f"\n  {corr['owasp_id']}: {corr['owasp_name']}")
                    report.append(f"    Code Findings: {corr['code_findings_count']}")
                    report.append(f"    WAF Blocks: {corr['waf_blocks_count']}")
                    report.append(f"    Risk Level: {corr['risk_level']}")
            
            if waf_correlation.get('risk_assessment'):
                risk = waf_correlation['risk_assessment']
                report.append(f"\nOverall Risk Assessment:")
                report.append(f"  Risk Level: {risk['overall_risk']}")
                report.append(f"  Exploitable Vulnerabilities: {risk['exploitable_vulnerabilities']}")
                report.append(f"  Recommendation: {risk['recommendation']}")
        
        return "\n".join(report)


if __name__ == "__main__":
    analyzer = OWASPWAFAnalyzer()
    
    # Test code
    test_code = """
from flask import Flask, request
import os
import sqlite3

app = Flask(__name__)

@app.route('/login')
def login():
    username = request.args.get('username')
    query = f"SELECT * FROM users WHERE username = '{username}'"
    conn = sqlite3.connect('db.sqlite')
    cursor = conn.cursor()
    cursor.execute(query)  # SQL Injection
    return "OK"

@app.route('/eval')
def eval_code():
    code = request.args.get('code')
    result = eval(code)  # Code Injection
    return str(result)

SECRET_KEY = "my-secret-key-12345"  # Hardcoded secret
"""
    
    findings = analyzer.analyze_code(test_code, "test.py")
    
    print("=" * 80)
    print("OWASP + WAF Analysis Test")
    print("=" * 80)
    print(f"\nFound {len(findings)} vulnerabilities:\n")
    
    for finding in findings:
        print(f"{finding['owasp_id']}: {finding['owasp_name']}")
        print(f"  Type: {finding['type']}")
        print(f"  Description: {finding['description']}")
        print(f"  WAF Rule Group: {finding['waf_rule_group']}")
        print(f"  WAF Rule IDs: {', '.join(finding['waf_rule_ids'][:3])}...")
        print()
    
    # Generate report
    report = analyzer.generate_report(findings)
    print(report)



