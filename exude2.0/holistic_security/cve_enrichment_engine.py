"""CVE Enrichment Engine - Enrich sparse CVE data."""

import logging
from typing import Dict, Any, List, Optional
from production_cve_client import ProductionCVEClient

logger = logging.getLogger(__name__)


class CVEEnrichmentEngine:
    """Enrich sparse CVE data with additional context."""
    
    def __init__(self, llm_client=None, cve_client=None):
        """Initialize CVE enrichment engine.
        
        Args:
            llm_client: LLM client for analysis
            cve_client: CVE client for queries
        """
        self.llm = llm_client
        self.cve_client = cve_client or ProductionCVEClient()
    
    def enrich_cve(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich CVE with additional context.
        
        Args:
            cve_data: CVE data dictionary
        
        Returns:
            Enriched CVE data
        """
        enriched = cve_data.copy()
        
        # Check if enrichment needed
        if not self._needs_enrichment(cve_data):
            return enriched
        
        logger.info(f"Enriching CVE: {cve_data.get('id', 'N/A')}")
        
        # 1. Technical Analysis
        enriched["technical_analysis"] = self._analyze_technically(cve_data)
        
        # 2. Impact Assessment
        enriched["impact_assessment"] = self._assess_impact(cve_data)
        
        # 3. Remediation Suggestions
        enriched["remediation"] = self._suggest_remediation(cve_data)
        
        # 4. Code Patterns
        enriched["code_patterns"] = self._identify_code_patterns(cve_data)
        
        # 5. Similar CVEs
        enriched["similar_cves"] = self._find_similar_cves(cve_data)
        
        # 6. Exploitability
        enriched["exploitability"] = self._assess_exploitability(cve_data)
        
        return enriched
    
    def _needs_enrichment(self, cve_data: Dict[str, Any]) -> bool:
        """Check if CVE needs enrichment."""
        # Check if description is sparse
        summary = cve_data.get("summary", "")
        details = cve_data.get("details", "")
        
        # Sparse if:
        # - Summary is short (< 50 chars)
        # - No details
        # - No remediation info
        # - No technical details
        
        is_sparse = (
            len(summary) < 50 or
            not details or
            not cve_data.get("references") or
            not cve_data.get("affected", [])
        )
        
        return is_sparse
    
    def _analyze_technically(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze CVE technically when description is vague."""
        if not self.llm:
            return self._default_technical_analysis(cve_data)
        
        prompt = f"""
        Analyze this CVE technically:
        
        CVE ID: {cve_data.get('id', 'N/A')}
        Package: {cve_data.get('package', {}).get('name', 'N/A')}
        Version: {cve_data.get('version', 'N/A')}
        Ecosystem: {cve_data.get('package', {}).get('ecosystem', 'N/A')}
        Description: {cve_data.get('summary', 'N/A')}
        Details: {cve_data.get('details', 'N/A')[:500]}
        
        Provide technical analysis in JSON format:
        {{
            "vulnerability_type": "SQL Injection|XSS|RCE|etc",
            "code_patterns": ["pattern1", "pattern2"],
            "exploit_scenario": "How this could be exploited",
            "technical_details": "Detailed technical explanation"
        }}
        """
        
        try:
            analysis = self.llm.generate(prompt)
            return analysis
        except Exception as e:
            logger.error(f"Technical analysis failed: {e}")
            return self._default_technical_analysis(cve_data)
    
    def _default_technical_analysis(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Default technical analysis when LLM unavailable."""
        # Infer from package name and description
        summary = cve_data.get("summary", "").upper()
        
        vuln_type = "Unknown"
        if "SQL" in summary or "INJECTION" in summary:
            vuln_type = "SQL Injection"
        elif "XSS" in summary or "CROSS-SITE" in summary:
            vuln_type = "XSS"
        elif "RCE" in summary or "EXEC" in summary:
            vuln_type = "RCE"
        elif "PATH" in summary or "TRAVERSAL" in summary:
            vuln_type = "Path Traversal"
        
        return {
            "vulnerability_type": vuln_type,
            "code_patterns": [],
            "exploit_scenario": "Analysis unavailable",
            "technical_details": cve_data.get("summary", "No details available")
        }
    
    def _assess_impact(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Assess impact when CVE doesn't specify."""
        if not self.llm:
            return self._default_impact_assessment(cve_data)
        
        prompt = f"""
        Assess impact of this CVE:
        
        CVE: {cve_data.get('id', 'N/A')}
        Package: {cve_data.get('package', {}).get('name', 'N/A')}
        Ecosystem: {cve_data.get('package', {}).get('ecosystem', 'N/A')}
        Description: {cve_data.get('summary', 'N/A')}
        
        Consider:
        1. What functionality does this package provide?
        2. How is it used in typical applications?
        3. What attack vectors are possible?
        4. What data/systems could be affected?
        
        Provide impact assessment in JSON:
        {{
            "affected_functionality": "description",
            "attack_vectors": ["vector1", "vector2"],
            "potential_impact": "High|Medium|Low",
            "affected_systems": ["system1", "system2"]
        }}
        """
        
        try:
            impact = self.llm.generate(prompt)
            return impact
        except Exception as e:
            logger.error(f"Impact assessment failed: {e}")
            return self._default_impact_assessment(cve_data)
    
    def _default_impact_assessment(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Default impact assessment."""
        return {
            "affected_functionality": "Unknown",
            "attack_vectors": ["Unknown"],
            "potential_impact": "Medium",
            "affected_systems": ["Unknown"]
        }
    
    def _suggest_remediation(self, cve_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Suggest remediation when CVE doesn't provide steps."""
        if not self.llm:
            return self._default_remediation(cve_data)
        
        vuln_type = cve_data.get("technical_analysis", {}).get("vulnerability_type", "Unknown")
        package = cve_data.get("package", {}).get("name", "N/A")
        ecosystem = cve_data.get("package", {}).get("ecosystem", "N/A")
        
        prompt = f"""
        Suggest remediation for this CVE:
        
        CVE: {cve_data.get('id', 'N/A')}
        Package: {package}
        Ecosystem: {ecosystem}
        Vulnerability Type: {vuln_type}
        
        Provide remediation in JSON:
        {{
            "actions": [
                {{
                    "action": "action_description",
                    "priority": 1-10,
                    "effort": "Low|Medium|High",
                    "description": "detailed_description"
                }}
            ]
        }}
        """
        
        try:
            remediation = self.llm.generate(prompt)
            return remediation.get("actions", [])
        except Exception as e:
            logger.error(f"Remediation suggestion failed: {e}")
            return self._default_remediation(cve_data)
    
    def _default_remediation(self, cve_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Default remediation suggestions."""
        return [
            {
                "action": "Upgrade package to latest secure version",
                "priority": 8,
                "effort": "Medium",
                "description": "Check package repository for security updates"
            },
            {
                "action": "Review code usage of this package",
                "priority": 6,
                "effort": "Low",
                "description": "Identify where package is used and assess risk"
            }
        ]
    
    def _identify_code_patterns(self, cve_data: Dict[str, Any]) -> List[str]:
        """Identify vulnerable code patterns."""
        vuln_type = cve_data.get("technical_analysis", {}).get("vulnerability_type", "")
        
        patterns = {
            "SQL Injection": [
                "f'SELECT * FROM {table} WHERE id = {user_input}'",
                "query = 'SELECT * FROM users WHERE id = ' + user_id",
                "execute(f'SELECT * FROM {table}')",
                "cursor.execute('SELECT * FROM users WHERE id = ' + user_id)"
            ],
            "XSS": [
                "render_template(user_input)",
                "innerHTML = user_input",
                "document.write(user_input)",
                "element.innerHTML = user_input"
            ],
            "RCE": [
                "eval(user_input)",
                "exec(user_input)",
                "subprocess.call(user_input)",
                "os.system(user_input)"
            ],
            "Path Traversal": [
                "open('../' + user_input)",
                "file_path = base_path + user_input",
                "read_file(user_input)"
            ]
        }
        
        return patterns.get(vuln_type, [])
    
    def _find_similar_cves(self, cve_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Find similar CVEs for context."""
        package = cve_data.get("package", {}).get("name")
        if not package:
            return []
        
        try:
            # Query for other CVEs in same package
            # This would require additional CVE client methods
            # For now, return empty
            return []
        except Exception as e:
            logger.error(f"Similar CVE search failed: {e}")
            return []
    
    def _assess_exploitability(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Assess exploitability when CVE doesn't specify."""
        if not self.llm:
            return self._default_exploitability(cve_data)
        
        vuln_type = cve_data.get("technical_analysis", {}).get("vulnerability_type", "")
        technical_details = cve_data.get("technical_analysis", {}).get("technical_details", "")
        
        prompt = f"""
        Assess exploitability:
        
        CVE: {cve_data.get('id', 'N/A')}
        Vulnerability Type: {vuln_type}
        Technical Details: {technical_details[:500]}
        
        Assess in JSON:
        {{
            "difficulty": "Easy|Medium|Hard",
            "public_exploits": true/false,
            "conditions": ["condition1", "condition2"],
            "complexity": "Low|Medium|High"
        }}
        """
        
        try:
            exploitability = self.llm.generate(prompt)
            return exploitability
        except Exception as e:
            logger.error(f"Exploitability assessment failed: {e}")
            return self._default_exploitability(cve_data)
    
    def _default_exploitability(self, cve_data: Dict[str, Any]) -> Dict[str, Any]:
        """Default exploitability assessment."""
        return {
            "difficulty": "Medium",
            "public_exploits": False,
            "conditions": ["Unknown"],
            "complexity": "Medium"
        }



