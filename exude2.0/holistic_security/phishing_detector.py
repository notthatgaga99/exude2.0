"""Phishing Detector - GenAI-powered phishing detection."""

import logging
import re
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class PhishingDetector:
    """GenAI-powered phishing detection."""
    
    def __init__(self, llm_client=None):
        """Initialize phishing detector.
        
        Args:
            llm_client: LLM client for analysis
        """
        self.llm = llm_client
        self.suspicious_patterns = [
            r'urgent',
            r'verify.*account',
            r'click.*here',
            r'suspended',
            r'locked',
            r'expired',
            r'limited.*time'
        ]
    
    def detect_phishing(self, email: Dict[str, Any]) -> Dict[str, Any]:
        """Detect phishing emails using GenAI.
        
        Args:
            email: Email dictionary with:
                - from: Sender email
                - subject: Email subject
                - body: Email body
                - links: List of URLs
                - attachments: List of attachments
        
        Returns:
            Phishing detection results
        """
        logger.info(f"Analyzing email from: {email.get('from', 'Unknown')}")
        
        # Quick pattern check first
        pattern_score = self._pattern_check(email)
        
        if not self.llm:
            return self._rule_based_detection(email, pattern_score)
        
        prompt = f"""
        Analyze this email for phishing indicators:
        
        From: {email.get('from', 'N/A')}
        Subject: {email.get('subject', 'N/A')}
        Body: {email.get('body', 'N/A')[:1000]}
        Links: {email.get('links', [])}
        
        Detect:
        - Phishing patterns (urgency, threats, requests)
        - Social engineering techniques
        - Suspicious links (typosquatting, redirects)
        - Suspicious content (grammar, formatting)
        - Sender verification issues
        
        Provide assessment in JSON:
        {{
            "is_phishing": true/false,
            "confidence": 0.0-1.0,
            "indicators": [
                {{
                    "type": "urgency|threat|suspicious_link|social_engineering",
                    "description": "description",
                    "severity": "High|Medium|Low"
                }}
            ],
            "risk_score": 0.0-10.0,
            "recommendation": "action_to_take"
        }}
        """
        
        try:
            analysis = self.llm.analyze(prompt)
            
            # Enhance with link analysis
            link_analysis = self._analyze_links(email.get("links", []))
            analysis["link_analysis"] = link_analysis
            
            # Combine scores
            final_score = (analysis.get("risk_score", 0) + link_analysis.get("risk_score", 0)) / 2
            analysis["risk_score"] = final_score
            
            return analysis
        except Exception as e:
            logger.error(f"Error detecting phishing: {e}")
            return self._rule_based_detection(email, pattern_score)
    
    def _pattern_check(self, email: Dict[str, Any]) -> float:
        """Quick pattern-based check."""
        score = 0.0
        
        subject = email.get("subject", "").lower()
        body = email.get("body", "").lower()
        
        for pattern in self.suspicious_patterns:
            if re.search(pattern, subject, re.IGNORECASE):
                score += 0.2
            if re.search(pattern, body, re.IGNORECASE):
                score += 0.2
        
        return min(score, 1.0)
    
    def _analyze_links(self, links: List[str]) -> Dict[str, Any]:
        """Analyze links for phishing indicators."""
        analysis = {
            "suspicious_links": [],
            "risk_score": 0.0,
            "indicators": []
        }
        
        for link in links:
            try:
                parsed = urlparse(link)
                domain = parsed.netloc.lower()
                
                # Check for typosquatting patterns
                if self._is_typosquatting(domain):
                    analysis["suspicious_links"].append({
                        "link": link,
                        "reason": "Possible typosquatting",
                        "severity": "High"
                    })
                    analysis["risk_score"] += 2.0
                
                # Check for redirects
                if "redirect" in link.lower() or "url=" in link.lower():
                    analysis["suspicious_links"].append({
                        "link": link,
                        "reason": "Redirect link",
                        "severity": "Medium"
                    })
                    analysis["risk_score"] += 1.0
                
                # Check for suspicious domains
                if self._is_suspicious_domain(domain):
                    analysis["suspicious_links"].append({
                        "link": link,
                        "reason": "Suspicious domain",
                        "severity": "High"
                    })
                    analysis["risk_score"] += 2.0
                    
            except Exception as e:
                logger.warning(f"Error analyzing link {link}: {e}")
        
        analysis["risk_score"] = min(analysis["risk_score"], 10.0)
        return analysis
    
    def _is_typosquatting(self, domain: str) -> bool:
        """Check for typosquatting patterns."""
        # Common typosquatting patterns
        suspicious_patterns = [
            r'[a-z]{1,2}\d+[a-z]+',  # Random character sequences
            r'\d{4,}',  # Long number sequences
            r'[a-z]+-[a-z]+-[a-z]+'  # Multiple hyphens
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, domain):
                return True
        
        return False
    
    def _is_suspicious_domain(self, domain: str) -> bool:
        """Check for suspicious domain characteristics."""
        # Suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf']
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            return True
        
        # Very short domains
        if len(domain.split('.')[0]) < 3:
            return True
        
        return False
    
    def _rule_based_detection(self, email: Dict[str, Any], pattern_score: float) -> Dict[str, Any]:
        """Rule-based detection when LLM unavailable."""
        is_phishing = pattern_score > 0.5
        
        return {
            "is_phishing": is_phishing,
            "confidence": pattern_score,
            "indicators": [
                {
                    "type": "pattern_match",
                    "description": "Suspicious patterns detected",
                    "severity": "Medium" if pattern_score > 0.5 else "Low"
                }
            ],
            "risk_score": pattern_score * 10,
            "recommendation": "Block email" if is_phishing else "Review manually"
        }



