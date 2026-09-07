"""
External Source API Clients
Dynamically queries: OSV, NVD, GitHub Advisories, OWASP, CVE DB
"""

import logging
import requests
from typing import Dict, List, Any, Optional
from datetime import datetime
import json

logger = logging.getLogger(__name__)


class OSVAPIClient:
    """OSV API Client (Google's Open Source Vulnerabilities) - Free, Open Source
    
    OSV is completely free, open source, and requires no authentication
    Maintained by Google, provides comprehensive vulnerability database
    """
    
    BASE_URL = "https://api.osv.dev/v1"
    
    def query(self, package_name: str = None, cve_id: str = None, 
              version: str = None) -> List[Dict]:
        """
        Query OSV API (Free, Open Source, No Auth Required)
        
        Args:
            package_name: Package name (e.g., 'flask')
            cve_id: CVE ID (e.g., 'CVE-2024-1234')
            version: Package version
        
        Returns:
            List of vulnerabilities
        """
        try:
            if cve_id:
                # Query by CVE
                url = f"{self.BASE_URL}/vulns/{cve_id}"
                response = requests.get(url, timeout=10)
                if response.status_code == 200:
                    return [response.json()]
            elif package_name:
                # Query by package
                payload = {
                    "package": {"name": package_name},
                    "version": version
                }
                url = f"{self.BASE_URL}/query"
                response = requests.post(url, json=payload, timeout=10)
                if response.status_code == 200:
                    data = response.json()
                    return data.get('vulns', [])
            
            return []
        except Exception as e:
            logger.error(f"OSV API query error: {e}")
            return []
    
    def querybatch(self, queries: List[Dict]) -> Dict:
        """Batch query OSV API"""
        try:
            url = f"{self.BASE_URL}/querybatch"
            response = requests.post(url, json={"queries": queries}, timeout=30)
            if response.status_code == 200:
                return response.json()
            return {}
        except Exception as e:
            logger.error(f"OSV API batch query error: {e}")
            return {}


class NVDAPIClient:
    """NVD API Client (National Vulnerability Database) - Free, Open Source
    
    NVD is free and open source, maintained by NIST
    API key is optional (recommended for higher rate limits, but not required)
    Without API key: 5 requests per 30 seconds
    With API key: 50 requests per 30 seconds
    """
    
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    
    def __init__(self, api_key: str = None):
        """
        Initialize NVD API client
        
        Args:
            api_key: Optional API key (free to obtain, increases rate limits)
        """
        self.api_key = api_key
        self.headers = {}
        if api_key:
            self.headers['apiKey'] = api_key
    
    def query(self, cve_id: str = None, keyword: str = None, 
              cvss_v3_severity: str = None) -> List[Dict]:
        """
        Query NVD API (Free, Open Source)
        
        Args:
            cve_id: CVE ID
            keyword: Keyword search
            cvss_v3_severity: HIGH, MEDIUM, LOW
        
        Returns:
            List of CVEs
        """
        try:
            params = {}
            
            if cve_id:
                params['cveId'] = cve_id
            if keyword:
                params['keywordSearch'] = keyword
            if cvss_v3_severity:
                params['cvssV3Severity'] = cvss_v3_severity
            
            # Add pagination
            params['startIndex'] = 0
            params['resultsPerPage'] = 20
            
            # NVD API is free - no authentication required (API key is optional)
            response = requests.get(self.BASE_URL, params=params, headers=self.headers, timeout=15)
            
            if response.status_code == 200:
                data = response.json()
                return data.get('vulnerabilities', [])
            elif response.status_code == 403:
                logger.warning("NVD API rate limit reached (5 req/30s without key)")
                return []
            
            return []
        except Exception as e:
            logger.error(f"NVD API query error: {e}")
            return []


class GitHubAdvisoriesClient:
    """GitHub Security Advisories API Client"""
    
    BASE_URL = "https://api.github.com/advisories"
    
    def query(self, package: str = None, severity: str = None,
              cve_id: str = None) -> List[Dict]:
        """
        Query GitHub Security Advisories
        
        Args:
            package: Package name
            severity: CRITICAL, HIGH, MEDIUM, LOW
            cve_id: CVE ID
        
        Returns:
            List of advisories
        """
        try:
            params = {}
            if severity:
                params['severity'] = severity.lower()
            
            # GitHub API requires authentication for advisories
            # For now, return structure - can add token if available
            headers = {}
            # headers['Authorization'] = f'token {github_token}'  # If available
            
            response = requests.get(self.BASE_URL, params=params, headers=headers, timeout=10)
            
            if response.status_code == 200:
                advisories = response.json()
                
                # Filter by package or CVE if specified
                if package:
                    advisories = [a for a in advisories if package.lower() in str(a).lower()]
                if cve_id:
                    advisories = [a for a in advisories if cve_id in str(a)]
                
                return advisories
            
            return []
        except Exception as e:
            logger.error(f"GitHub Advisories API query error: {e}")
            return []


class OWASPClient:
    """OWASP Vulnerabilities and Top 10/20 Client"""
    
    # OWASP doesn't have a unified API, so we'll use:
    # 1. OWASP Top 10/20 knowledge base
    # 2. OWASP ASVS (Application Security Verification Standard)
    # 3. OWASP Cheat Sheets
    
    def query(self, vulnerability_type: str = None, 
              owasp_category: str = None) -> List[Dict]:
        """
        Query OWASP knowledge base
        
        Args:
            vulnerability_type: SQL Injection, XSS, etc.
            owasp_category: A01-Injection, A02-Broken Auth, etc.
        
        Returns:
            OWASP vulnerability information
        """
        # OWASP knowledge is typically static, but we can:
        # 1. Load OWASP Top 20 patterns
        # 2. Match against vulnerability type
        # 3. Return relevant OWASP guidance
        
        owasp_knowledge = self._load_owasp_knowledge()
        
        results = []
        for item in owasp_knowledge:
            if vulnerability_type and vulnerability_type.lower() in item.get('name', '').lower():
                results.append(item)
            if owasp_category and owasp_category in item.get('category', ''):
                results.append(item)
        
        return results
    
    def _load_owasp_knowledge(self) -> List[Dict]:
        """Load OWASP Top 20 knowledge"""
        return [
            {
                'category': 'A01:2021-Broken Access Control',
                'name': 'IDOR',
                'description': 'Insecure Direct Object Reference',
                'severity': 'HIGH',
                'owasp_guidance': 'Validate user access to resources'
            },
            {
                'category': 'A03:2021-Injection',
                'name': 'SQL Injection',
                'description': 'SQL injection vulnerabilities',
                'severity': 'HIGH',
                'owasp_guidance': 'Use parameterized queries'
            },
            # Add more OWASP Top 20 items
        ]


class CVEDetailsClient:
    """CVE Details API Client"""
    
    BASE_URL = "https://cvedetails.com/api"
    
    def query(self, cve_id: str = None, vendor: str = None,
              product: str = None) -> List[Dict]:
        """
        Query CVE Details
        
        Args:
            cve_id: CVE ID
            vendor: Vendor name
            product: Product name
        
        Returns:
            CVE details
        """
        try:
            # CVE Details API structure (may vary)
            params = {}
            if cve_id:
                params['cve'] = cve_id
            if vendor:
                params['vendor'] = vendor
            if product:
                params['product'] = product
            
            response = requests.get(self.BASE_URL, params=params, timeout=10)
            
            if response.status_code == 200:
                return response.json() if isinstance(response.json(), list) else [response.json()]
            
            return []
        except Exception as e:
            logger.error(f"CVE Details API query error: {e}")
            return []


class ExternalSourceManager:
    """Manages all external source API clients (All Free, Open Source)"""
    
    def __init__(self, nvd_api_key: str = None):
        """
        Initialize external source manager
        
        Args:
            nvd_api_key: Optional NVD API key (free to obtain, increases rate limits)
        """
        self.osv = OSVAPIClient()  # Free, no auth
        self.nvd = NVDAPIClient(api_key=nvd_api_key)  # Free, optional key
        self.github = GitHubAdvisoriesClient()  # Free, public API
        self.owasp = OWASPClient()  # Free, open source knowledge base
        # Removed cvedetails - using NVD instead (more reliable, free)
    
    def query_all_sources(self, query: str, package: str = None, 
                         cve_id: str = None) -> Dict[str, List[Dict]]:
        """
        Query all external sources for a vulnerability (All Free APIs)
        
        Args:
            query: Vulnerability query
            package: Package name (if applicable)
            cve_id: CVE ID (if applicable)
        
        Returns:
            Results from all sources
        """
        results = {
            'osv': [],      # Free, open source
            'nvd': [],      # Free, open source (optional API key)
            'github': [],   # Free, public API
            'owasp': []     # Free, open source knowledge base
        }
        
        # Query OSV (Free, no auth required)
        if package:
            results['osv'] = self.osv.query(package_name=package)
        if cve_id:
            results['osv'].extend(self.osv.query(cve_id=cve_id))
        
        # Query NVD (Free, optional API key for higher rate limits)
        if cve_id:
            results['nvd'] = self.nvd.query(cve_id=cve_id)
        elif query:
            results['nvd'] = self.nvd.query(keyword=query)
        
        # Query GitHub Advisories (Free, public API)
        if package:
            results['github'] = self.github.query(package=package)
        if cve_id:
            results['github'].extend(self.github.query(cve_id=cve_id))
        
        # Query OWASP (Free, open source knowledge base)
        if query:
            results['owasp'] = self.owasp.query(vulnerability_type=query)
        
        return results


def main():
    """Test external source APIs"""
    manager = ExternalSourceManager()
    
    # Test query
    results = manager.query_all_sources(
        query="SQL injection",
        package="flask",
        cve_id=None
    )
    
    print("OSV Results:", len(results['osv']))
    print("NVD Results:", len(results['nvd']))
    print("GitHub Results:", len(results['github']))
    print("OWASP Results:", len(results['owasp']))


if __name__ == "__main__":
    main()

