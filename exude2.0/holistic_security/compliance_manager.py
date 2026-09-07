"""Compliance Manager - GenAI-powered compliance checking and policy generation."""

import logging
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)


class ComplianceManager:
    """GenAI-powered compliance and governance."""
    
    def __init__(self, llm_client=None):
        """Initialize compliance manager.
        
        Args:
            llm_client: LLM client for analysis and generation
        """
        self.llm = llm_client
        self.compliance_frameworks = {
            "GDPR": self._gdpr_requirements,
            "SOC2": self._soc2_requirements,
            "ISO27001": self._iso27001_requirements,
            "HIPAA": self._hipaa_requirements,
            "PCI-DSS": self._pci_dss_requirements
        }
    
    def check_compliance(self,
                        framework: str,
                        codebase: Dict[str, Any],
                        infrastructure: Dict[str, Any],
                        policies: Dict[str, Any]) -> Dict[str, Any]:
        """Check compliance against framework.
        
        Args:
            framework: Compliance framework (GDPR, SOC2, ISO27001, etc.)
            codebase: Codebase analysis results
            infrastructure: Infrastructure configuration
            policies: Security policies
        
        Returns:
            Compliance assessment
        """
        logger.info(f"Checking compliance with {framework}")
        
        if not self.llm:
            return self._default_compliance_check(framework)
        
        requirements = self.compliance_frameworks.get(framework.upper(), {})
        
        prompt = f"""
        Check compliance with {framework} framework:
        
        Requirements: {requirements}
        
        Codebase:
        - Data handling: {codebase.get('data_handling', {})}
        - Encryption: {codebase.get('encryption', {})}
        - Access controls: {codebase.get('access_controls', {})}
        
        Infrastructure:
        - Network security: {infrastructure.get('network_security', {})}
        - Data storage: {infrastructure.get('data_storage', {})}
        - Monitoring: {infrastructure.get('monitoring', {})}
        
        Policies:
        - Security policies: {policies.get('security', {})}
        - Data policies: {policies.get('data', {})}
        
        Provide compliance assessment in JSON:
        {{
            "compliance_score": 0-100,
            "compliant": true/false,
            "requirements_met": ["req1", "req2"],
            "requirements_missing": ["req1", "req2"],
            "gaps": [
                {{
                    "requirement": "requirement_name",
                    "status": "missing|partial|compliant",
                    "description": "description",
                    "recommendation": "how_to_fix"
                }}
            ],
            "recommendations": ["rec1", "rec2"]
        }}
        """
        
        try:
            assessment = self.llm.assess(prompt)
            return assessment
        except Exception as e:
            logger.error(f"Error checking compliance: {e}")
            return self._default_compliance_check(framework)
    
    def generate_policies(self, 
                         requirements: Dict[str, Any],
                         framework: str = "ISO27001") -> Dict[str, Any]:
        """Generate security policies.
        
        Args:
            requirements: Business and compliance requirements
            framework: Framework to base policies on
        
        Returns:
            Generated policies
        """
        if not self.llm:
            return self._default_policies()
        
        prompt = f"""
        Generate security policies based on:
        - Framework: {framework}
        - Requirements: {requirements}
        
        Provide policies in JSON:
        {{
            "access_control_policy": {{
                "purpose": "purpose",
                "scope": "scope",
                "policy": "policy_text",
                "procedures": ["proc1", "proc2"]
            }},
            "data_protection_policy": {{
                "purpose": "purpose",
                "scope": "scope",
                "policy": "policy_text",
                "procedures": ["proc1", "proc2"]
            }},
            "incident_response_policy": {{
                "purpose": "purpose",
                "scope": "scope",
                "policy": "policy_text",
                "procedures": ["proc1", "proc2"]
            }},
            "vulnerability_management_policy": {{
                "purpose": "purpose",
                "scope": "scope",
                "policy": "policy_text",
                "procedures": ["proc1", "proc2"]
            }}
        }}
        """
        
        try:
            policies = self.llm.generate(prompt)
            return policies
        except Exception as e:
            logger.error(f"Error generating policies: {e}")
            return self._default_policies()
    
    def _gdpr_requirements(self) -> Dict[str, Any]:
        """GDPR requirements."""
        return {
            "data_protection": "Encrypt personal data",
            "data_minimization": "Collect only necessary data",
            "right_to_access": "Provide data access to subjects",
            "right_to_erasure": "Delete data on request",
            "data_breach_notification": "Notify within 72 hours",
            "privacy_by_design": "Privacy built into systems"
        }
    
    def _soc2_requirements(self) -> Dict[str, Any]:
        """SOC 2 requirements."""
        return {
            "security": "Protect against unauthorized access",
            "availability": "Ensure system availability",
            "processing_integrity": "Ensure processing accuracy",
            "confidentiality": "Protect confidential information",
            "privacy": "Protect personal information"
        }
    
    def _iso27001_requirements(self) -> Dict[str, Any]:
        """ISO 27001 requirements."""
        return {
            "information_security_policy": "Establish security policy",
            "access_control": "Control access to information",
            "cryptography": "Use encryption",
            "incident_management": "Manage security incidents",
            "business_continuity": "Ensure business continuity"
        }
    
    def _hipaa_requirements(self) -> Dict[str, Any]:
        """HIPAA requirements."""
        return {
            "administrative_safeguards": "Administrative security measures",
            "physical_safeguards": "Physical security measures",
            "technical_safeguards": "Technical security measures",
            "encryption": "Encrypt PHI",
            "access_controls": "Control access to PHI"
        }
    
    def _pci_dss_requirements(self) -> Dict[str, Any]:
        """PCI DSS requirements."""
        return {
            "firewall": "Maintain firewall configuration",
            "default_passwords": "Change default passwords",
            "protect_cardholder_data": "Protect stored cardholder data",
            "encryption": "Encrypt transmission of cardholder data",
            "antivirus": "Use and update antivirus software"
        }
    
    def _default_compliance_check(self, framework: str) -> Dict[str, Any]:
        """Default compliance check."""
        return {
            "compliance_score": 50,
            "compliant": False,
            "requirements_met": [],
            "requirements_missing": ["Requires assessment"],
            "gaps": [
                {
                    "requirement": "Assessment required",
                    "status": "missing",
                    "description": "Full compliance assessment needed",
                    "recommendation": "Run full compliance check with LLM"
                }
            ],
            "recommendations": ["Complete compliance assessment"]
        }
    
    def _default_policies(self) -> Dict[str, Any]:
        """Default policies."""
        return {
            "access_control_policy": {
                "purpose": "Control access to systems and data",
                "scope": "All systems and users",
                "policy": "Implement least privilege access control",
                "procedures": ["User access review", "Access revocation"]
            },
            "data_protection_policy": {
                "purpose": "Protect sensitive data",
                "scope": "All data",
                "policy": "Encrypt sensitive data at rest and in transit",
                "procedures": ["Data classification", "Encryption implementation"]
            }
        }



