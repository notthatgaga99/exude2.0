"""
Security News Analyzer
Fetches security news, analyzes breaches, and learns from them to adjust weights dynamically
"""

import logging
import requests
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
import json
import re
from pathlib import Path

logger = logging.getLogger(__name__)


class SecurityNewsAnalyzer:
    """
    Analyzes security news and breaches to learn patterns
    Adjusts weights dynamically based on real-world incidents
    """
    
    # Free, open source security news APIs
    NEWS_SOURCES = {
        "cve_mitre": "https://cve.mitre.org/api/cve/",
        "nvd_recent": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "github_security": "https://api.github.com/repos/github/advisory-database/contents/advisories",
        "osv_recent": "https://api.osv.dev/v1/query"
    }
    
    def __init__(self, cache_dir: Path = None):
        """Initialize security news analyzer"""
        self.cache_dir = cache_dir or Path(__file__).parent / "cache" / "security_news"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        
        # Breach patterns learned from news
        self.learned_patterns = []
        self.weight_adjustments = {}
        
        # Load cached patterns
        self._load_cached_patterns()
    
    def fetch_recent_security_news(self, days: int = 7) -> List[Dict[str, Any]]:
        """
        Fetch recent security news from multiple sources
        
        Args:
            days: Number of days to look back
        
        Returns:
            List of security news items
        """
        news_items = []
        
        # Fetch from OSV (recent vulnerabilities)
        try:
            osv_news = self._fetch_osv_recent(days)
            news_items.extend(osv_news)
        except Exception as e:
            logger.warning(f"Failed to fetch OSV news: {e}")
        
        # Fetch from GitHub Security Advisories
        try:
            github_news = self._fetch_github_advisories(days)
            news_items.extend(github_news)
        except Exception as e:
            logger.warning(f"Failed to fetch GitHub advisories: {e}")
        
        # Fetch from NVD (recent CVEs)
        try:
            nvd_news = self._fetch_nvd_recent(days)
            news_items.extend(nvd_news)
        except Exception as e:
            logger.warning(f"Failed to fetch NVD news: {e}")
        
        return news_items
    
    def _fetch_osv_recent(self, days: int) -> List[Dict]:
        """Fetch recent vulnerabilities from OSV"""
        try:
            # OSV query for recent vulnerabilities
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            # Query OSV for recent vulnerabilities
            response = requests.get(
                "https://api.osv.dev/v1/query",
                params={"since": cutoff_date},
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulns', [])
                
                return [{
                    "source": "OSV",
                    "id": vuln.get('id', ''),
                    "summary": vuln.get('summary', ''),
                    "severity": self._extract_severity(vuln),
                    "published": vuln.get('published', ''),
                    "type": "vulnerability"
                } for vuln in vulns[:20]]  # Limit to 20
            
            return []
        except Exception as e:
            logger.error(f"OSV fetch error: {e}")
            return []
    
    def _fetch_github_advisories(self, days: int) -> List[Dict]:
        """Fetch recent GitHub security advisories"""
        try:
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            response = requests.get(
                "https://api.github.com/advisories",
                params={"since": cutoff_date},
                headers={"Accept": "application/vnd.github+json"},
                timeout=10
            )
            
            if response.status_code == 200:
                advisories = response.json() if isinstance(response.json(), list) else []
                
                return [{
                    "source": "GitHub",
                    "id": adv.get('ghsa_id', ''),
                    "summary": adv.get('summary', ''),
                    "severity": adv.get('severity', 'MEDIUM'),
                    "published": adv.get('published_at', ''),
                    "type": "advisory"
                } for adv in advisories[:20]]
            
            return []
        except Exception as e:
            logger.error(f"GitHub fetch error: {e}")
            return []
    
    def _fetch_nvd_recent(self, days: int) -> List[Dict]:
        """Fetch recent CVEs from NVD"""
        try:
            cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
            
            response = requests.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={
                    "pubStartDate": cutoff_date,
                    "resultsPerPage": 20
                },
                timeout=15
            )
            
            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulnerabilities', [])
                
                return [{
                    "source": "NVD",
                    "id": vuln.get('cve', {}).get('id', ''),
                    "summary": vuln.get('cve', {}).get('descriptions', [{}])[0].get('value', ''),
                    "severity": self._extract_cvss_severity(vuln),
                    "published": vuln.get('cve', {}).get('published', ''),
                    "type": "cve"
                } for vuln in vulns]
            
            return []
        except Exception as e:
            logger.error(f"NVD fetch error: {e}")
            return []
    
    def analyze_breach_patterns(self, news_items: List[Dict]) -> List[Dict[str, Any]]:
        """
        Analyze security news to extract breach patterns
        
        Returns:
            List of learned patterns with weight adjustments
        """
        patterns = []
        
        for item in news_items:
            # Extract key information
            summary = item.get('summary', '').lower()
            severity = item.get('severity', 'MEDIUM')
            
            # Analyze pattern
            pattern = self._extract_pattern(summary, severity)
            if pattern:
                patterns.append(pattern)
        
        # Learn from patterns
        self._learn_from_patterns(patterns)
        
        return patterns
    
    def _extract_pattern(self, summary: str, severity: str) -> Optional[Dict]:
        """Extract pattern from security news summary"""
        pattern = {
            "keywords": [],
            "severity": severity,
            "code_issues": [],
            "impact": "unknown"
        }
        
        # Detect code design issues
        if any(term in summary for term in ['no validation', 'missing validation', 'lack of validation']):
            pattern["code_issues"].append("no_input_validation")
        
        if any(term in summary for term in ['shared credentials', 'hardcoded', 'exposed credentials']):
            pattern["code_issues"].append("shared_credentials")
        
        if any(term in summary for term in ['direct database', 'raw sql', 'sql injection']):
            pattern["code_issues"].append("direct_db_access")
        
        if any(term in summary for term in ['no sanitization', 'unsanitized', 'unvalidated']):
            pattern["code_issues"].append("no_sanitization")
        
        if any(term in summary for term in ['authentication', 'auth bypass', 'login']):
            pattern["keywords"].append("authentication")
        
        if any(term in summary for term in ['data breach', 'data exposed', 'leak']):
            pattern["impact"] = "data_breach"
        
        if any(term in summary for term in ['critical', 'high severity', 'exploited']):
            pattern["impact"] = "critical"
        
        # Only return if we found meaningful patterns
        if pattern["code_issues"] or pattern["keywords"]:
            return pattern
        
        return None
    
    def _learn_from_patterns(self, patterns: List[Dict]):
        """Learn from patterns and adjust weights"""
        # Count occurrences
        issue_counts = {}
        severity_counts = {}
        
        for pattern in patterns:
            for issue in pattern.get("code_issues", []):
                issue_counts[issue] = issue_counts.get(issue, 0) + 1
            
            severity = pattern.get("severity", "MEDIUM")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Calculate weight adjustments (small, incremental)
        adjustments = {}
        for issue, count in issue_counts.items():
            # Small adjustment: +0.1 per 10 occurrences (max +0.5)
            adjustment = min(0.5, (count / 10) * 0.1)
            adjustments[issue] = adjustment
        
        # Store adjustments (will be applied gradually)
        self.weight_adjustments = adjustments
        
        # Cache patterns
        self._cache_patterns(patterns)
    
    def get_weight_adjustments(self) -> Dict[str, float]:
        """
        Get current weight adjustments based on learned patterns
        
        Returns:
            Dictionary of weight adjustments (to be added to base weights)
        """
        return self.weight_adjustments.copy()
    
    def _extract_severity(self, vuln: Dict) -> str:
        """Extract severity from OSV vulnerability"""
        db_specific = vuln.get('database_specific', {})
        severity = db_specific.get('severity', 'MEDIUM')
        return severity.upper() if isinstance(severity, str) else 'MEDIUM'
    
    def _extract_cvss_severity(self, vuln: Dict) -> str:
        """Extract severity from NVD CVE"""
        metrics = vuln.get('cve', {}).get('metrics', {})
        cvss_v3 = metrics.get('cvssMetricV31', [{}])[0] if metrics.get('cvssMetricV31') else {}
        severity = cvss_v3.get('cvssData', {}).get('baseSeverity', 'MEDIUM')
        return severity.upper() if isinstance(severity, str) else 'MEDIUM'
    
    def _cache_patterns(self, patterns: List[Dict]):
        """Cache learned patterns"""
        cache_file = self.cache_dir / "learned_patterns.json"
        
        try:
            # Load existing
            if cache_file.exists():
                with open(cache_file, 'r') as f:
                    existing = json.load(f)
            else:
                existing = []
            
            # Add new patterns
            existing.extend(patterns)
            
            # Keep only last 100 patterns
            existing = existing[-100:]
            
            # Save
            with open(cache_file, 'w') as f:
                json.dump(existing, f, indent=2)
            
            self.learned_patterns = existing
        except Exception as e:
            logger.error(f"Failed to cache patterns: {e}")
    
    def _load_cached_patterns(self):
        """Load cached patterns"""
        cache_file = self.cache_dir / "learned_patterns.json"
        
        try:
            if cache_file.exists():
                with open(cache_file, 'r') as f:
                    self.learned_patterns = json.load(f)
        except Exception as e:
            logger.warning(f"Failed to load cached patterns: {e}")
            self.learned_patterns = []


def main():
    """Test security news analyzer"""
    analyzer = SecurityNewsAnalyzer()
    
    # Fetch recent news
    news = analyzer.fetch_recent_security_news(days=7)
    print(f"Fetched {len(news)} security news items")
    
    # Analyze patterns
    patterns = analyzer.analyze_breach_patterns(news)
    print(f"Extracted {len(patterns)} patterns")
    
    # Get weight adjustments
    adjustments = analyzer.get_weight_adjustments()
    print(f"Weight adjustments: {adjustments}")


if __name__ == "__main__":
    main()


