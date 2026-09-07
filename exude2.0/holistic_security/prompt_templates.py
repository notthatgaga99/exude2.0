"""Production prompt templates for consistent meaning extraction."""

import json
from typing import Dict, Any, List


class PromptTemplateEngine:
    """Production prompt templates for consistent extraction."""
    
    # CVE Analysis Template
    CVE_ANALYSIS_TEMPLATE = """You are a security analyst analyzing CVE data from real vulnerability databases.

CVE Information:
- CVE ID: {cve_id}
- Package: {package_name} {version}
- Ecosystem: {ecosystem}
- Description: {description}
- CVSS Score: {cvss_score}
- CWE: {cwe_ids}
- Published: {published_date}
- Affected Versions: {affected_versions}
- Sources: {sources}

Analysis Requirements:
1. Severity Assessment: Classify as Critical/High/Medium/Low based on CVSS and impact
2. Impact Analysis: What systems/components are affected? What data is at risk?
3. Exploitability: How easy is it to exploit? Are there public exploits?
4. Remediation: What are the fix options? What versions are safe?
5. Urgency: How urgent is remediation? Is this being actively exploited?

Provide structured analysis in JSON format:
{{
    "severity": "Critical|High|Medium|Low",
    "impact": "Detailed impact description",
    "exploitability": "Easy|Medium|Hard|Unknown",
    "remediation": {{
        "immediate": ["action1", "action2"],
        "short_term": ["action1", "action2"],
        "long_term": ["action1", "action2"]
    }},
    "urgency": "Immediate|High|Medium|Low",
    "risk_score": 0.0-10.0,
    "affected_components": ["component1", "component2"],
    "exploit_available": true/false
}}

Be precise, professional, and actionable. Use the provided CVE data accurately."""

    # Code Vulnerability Template
    CODE_VULNERABILITY_TEMPLATE = """You are a security analyst analyzing code for vulnerabilities.

Code Context:
- File: {file_path}
- Function: {function_name}
- Code Pattern: {code_pattern}
- Language: {language}
- Line Numbers: {line_numbers}

Security Analysis:
1. Vulnerability Type: Identify the vulnerability type (SQL injection, XSS, RCE, etc.)
2. CWE Mapping: Map to CWE category (e.g., CWE-89 for SQL injection)
3. Severity: Assess severity based on impact and exploitability
4. Exploitability: How can this be exploited? What are the attack vectors?
5. Fix Recommendation: Provide specific fix with code example

Provide structured analysis:
{{
    "vulnerability_type": "Type name",
    "cwe_id": "CWE-XXX",
    "severity": "Critical|High|Medium|Low",
    "description": "Detailed description",
    "exploit_scenario": "How it can be exploited",
    "fix": {{
        "code": "Fixed code example",
        "explanation": "Why this fixes it",
        "line_numbers": [start_line, end_line]
    }},
    "references": ["CVE-XXX", "CWE-XXX"],
    "confidence": 0.0-1.0
}}

Be accurate and specific. Base analysis on actual code patterns."""

    # Attack Pattern Template
    ATTACK_PATTERN_TEMPLATE = """You are a security analyst correlating attack patterns from firewall and application logs.

Attack Data:
- Source IP: {source_ip}
- Attack Type: {attack_type}
- Target: {target}
- Timestamp: {timestamp}
- Rule Matched: {rule_id}
- Description: {description}
- Request Details: {request_details}

Correlation Analysis:
1. Is this part of an attack chain? Are there related attacks?
2. What other events correlate? (failed logins, data access, etc.)
3. What is the attack objective? (data theft, system compromise, etc.)
4. What is the risk level? (Critical/High/Medium/Low)
5. What are the recommended actions? (block IP, investigate, etc.)

Provide structured analysis:
{{
    "attack_chain": true/false,
    "correlated_events": ["event1", "event2"],
    "objective": "Attack objective",
    "risk_level": "Critical|High|Medium|Low",
    "recommendations": [
        {{
            "action": "action description",
            "priority": 1-10,
            "urgency": "Immediate|High|Medium|Low"
        }}
    ],
    "timeline": {{
        "start": "timestamp",
        "current": "timestamp",
        "duration": "duration"
    }},
    "confidence": 0.0-1.0
}}

Be thorough and consider all available context."""

    # Holistic Security Template
    HOLISTIC_SECURITY_TEMPLATE = """You are a senior security analyst providing holistic security assessment.

Findings from Specialized Agents:
{agent_findings}

Correlation Analysis:
1. Overall Security Posture: What is the current state? (Secure/At Risk/Compromised)
2. Critical Issues: What are the most critical issues requiring immediate attention?
3. Attack Patterns: Are there coordinated attacks? What is the attack chain?
4. Risk Assessment: What is the overall risk score? What factors contribute?
5. Prioritized Actions: What should be done first? What is the remediation priority?

Provide comprehensive assessment:
{{
    "overall_posture": "Secure|At Risk|Compromised",
    "risk_score": 0.0-10.0,
    "critical_issues": [
        {{
            "issue": "Description",
            "severity": "Critical",
            "affected": ["system1", "system2"],
            "recommendation": "Action",
            "urgency": "Immediate|High|Medium|Low"
        }}
    ],
    "attack_patterns": [
        {{
            "pattern": "Description",
            "indicators": ["indicator1", "indicator2"],
            "confidence": 0.0-1.0,
            "timeline": "start to end"
        }}
    ],
    "prioritized_actions": [
        {{
            "action": "Description",
            "priority": 1-10,
            "urgency": "Immediate|High|Medium|Low",
            "effort": "Low|Medium|High",
            "impact": "High|Medium|Low"
        }}
    ],
    "compliance_status": {{
        "status": "Compliant|Non-Compliant|At Risk",
        "gaps": ["gap1", "gap2"]
    }},
    "summary": "Executive summary of findings"
}}

Be comprehensive, accurate, and professional. This is a production security assessment."""

    def format_cve_analysis(self, cve_data: Dict[str, Any]) -> str:
        """Format CVE analysis prompt."""
        # Extract CVE information
        cve_id = cve_data.get("id", "N/A")
        package_info = cve_data.get("package", {})
        package_name = package_info.get("name", "N/A")
        version = cve_data.get("version", "N/A")
        ecosystem = package_info.get("ecosystem", "N/A")
        description = cve_data.get("summary", cve_data.get("details", "N/A"))
        
        # NVD enrichment
        nvd_data = cve_data.get("nvd_data", {})
        cvss_score = nvd_data.get("cvss_score", "N/A")
        cwe_ids = ", ".join(nvd_data.get("cwe", [])) or "N/A"
        published_date = nvd_data.get("published", cve_data.get("published", "N/A"))
        
        # Affected versions
        affected_versions = self._format_affected_versions(cve_data)
        
        # Sources
        sources = cve_data.get("sources", ["OSV"])
        
        return self.CVE_ANALYSIS_TEMPLATE.format(
            cve_id=cve_id,
            package_name=package_name,
            version=version,
            ecosystem=ecosystem,
            description=description,
            cvss_score=cvss_score,
            cwe_ids=cwe_ids,
            published_date=published_date,
            affected_versions=affected_versions,
            sources=", ".join(sources)
        )
    
    def format_code_vulnerability(self, code_data: Dict[str, Any]) -> str:
        """Format code vulnerability prompt."""
        return self.CODE_VULNERABILITY_TEMPLATE.format(
            file_path=code_data.get("file_path", "N/A"),
            function_name=code_data.get("function_name", "N/A"),
            code_pattern=code_data.get("code_snippet", "N/A"),
            language=code_data.get("language", "N/A"),
            line_numbers=f"{code_data.get('line_start', 'N/A')}-{code_data.get('line_end', 'N/A')}"
        )
    
    def format_attack_pattern(self, attack_data: Dict[str, Any]) -> str:
        """Format attack pattern prompt."""
        return self.ATTACK_PATTERN_TEMPLATE.format(
            source_ip=attack_data.get("source_ip", "N/A"),
            attack_type=attack_data.get("attack_type", "N/A"),
            target=attack_data.get("target", "N/A"),
            timestamp=attack_data.get("timestamp", "N/A"),
            rule_id=attack_data.get("rule_id", "N/A"),
            description=attack_data.get("description", "N/A"),
            request_details=json.dumps(attack_data.get("request_details", {}), indent=2)
        )
    
    def format_holistic_assessment(self, findings: Dict[str, Any]) -> str:
        """Format holistic assessment prompt."""
        formatted_findings = self._format_agent_findings(findings)
        return self.HOLISTIC_SECURITY_TEMPLATE.format(
            agent_findings=formatted_findings
        )
    
    def _format_affected_versions(self, cve_data: Dict[str, Any]) -> str:
        """Format affected versions."""
        ranges = cve_data.get("affected", [])
        if not ranges:
            return "All versions"
        
        version_list = []
        for range_data in ranges:
            ranges_list = range_data.get("ranges", [])
            for r in ranges_list:
                events = r.get("events", [])
                for event in events:
                    if "introduced" in event:
                        version_list.append(f"Introduced: {event['introduced']}")
                    if "fixed" in event:
                        version_list.append(f"Fixed: {event['fixed']}")
        
        return ", ".join(version_list) if version_list else "All versions"
    
    def _format_agent_findings(self, findings: Dict[str, Any]) -> str:
        """Format agent findings for prompt."""
        formatted = []
        for agent_name, agent_findings in findings.items():
            formatted.append(f"\n{agent_name.upper()} Findings:")
            formatted.append(json.dumps(agent_findings, indent=2))
        return "\n".join(formatted)



