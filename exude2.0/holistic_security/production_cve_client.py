"""Production CVE client using real, free, online databases."""

import requests
import time
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
import logging
import hashlib
import json

logger = logging.getLogger(__name__)


class ProductionCVEClient:
    """Production CVE client using real, free, online databases.
    
    Uses:
    - OSV (primary) - Fast, comprehensive, free
    - NVD (enrichment) - Official, detailed
    - GitHub (open source) - Package-specific
    """
    
    def __init__(self, cache_ttl_hours: int = 6, nvd_api_key: str = None, 
                 github_token: str = None):
        """Initialize production CVE client.
        
        Args:
            cache_ttl_hours: Cache TTL in hours
            nvd_api_key: Optional NVD API key (register at nvd.nist.gov)
            github_token: Optional GitHub token (for higher rate limits)
        """
        # Primary: OSV (fast, comprehensive, free)
        self.osv_base = "https://api.osv.dev/v1"
        
        # Enrichment: NVD (official, detailed)
        self.nvd_base = "https://services.nvd.nist.gov/rest/json"
        self.nvd_api_key = nvd_api_key
        
        # Open Source: GitHub (package-specific)
        self.github_base = "https://api.github.com"
        self.github_token = github_token
        
        # Caching
        self.cache = {}
        self.cache_ttl = timedelta(hours=cache_ttl_hours)
        
        # Rate limiting
        self.osv_last_call = 0
        self.osv_min_interval = 0.1  # 100ms between calls
        
        self.nvd_last_call = 0
        self.nvd_min_interval = 6.0  # 6s between calls (5 req/30s without key)
        
        logger.info("Production CVE client initialized")
    
    def query_vulnerability(self, package_name: str, version: str, 
                           ecosystem: str) -> Dict[str, Any]:
        """Query vulnerability for a package - PRODUCTION IMPLEMENTATION.
        
        Args:
            package_name: Package name (e.g., "requests")
            version: Package version (e.g., "2.28.0")
            ecosystem: Ecosystem (e.g., "PyPI", "npm", "Maven")
        
        Returns:
            Dictionary with vulnerability information
        """
        # Check cache first
        cache_key = self._get_cache_key(package_name, version, ecosystem)
        cached = self._get_from_cache(cache_key)
        if cached:
            logger.info(f"Cache hit for {package_name} {version}")
            return cached
        
        logger.info(f"Querying vulnerabilities for {package_name} {version} ({ecosystem})")
        
        # Query OSV (primary source)
        osv_result = self._query_osv(package_name, version, ecosystem)
        
        # Enrich with NVD if CVEs found
        if osv_result.get("vulns"):
            osv_result = self._enrich_with_nvd(osv_result)
        
        # Enrich with GitHub if applicable
        if ecosystem.lower() in ["pypi", "npm", "maven", "nuget"]:
            osv_result = self._enrich_with_github(osv_result, package_name, ecosystem)
        
        # Cache result
        self._save_to_cache(cache_key, osv_result)
        
        return osv_result
    
    def _query_osv(self, package_name: str, version: str, ecosystem: str) -> Dict[str, Any]:
        """Query OSV API - PRIMARY SOURCE."""
        # Rate limiting
        self._rate_limit_osv()
        
        query = {
            "package": {
                "name": package_name,
                "ecosystem": ecosystem
            },
            "version": version
        }
        
        try:
            response = requests.post(
                f"{self.osv_base}/query",
                json=query,
                timeout=10
            )
            response.raise_for_status()
            
            result = response.json()
            
            # Format for our system
            formatted = {
                "package": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "vulns": result.get("vulns", []),
                "sources": ["OSV"],
                "timestamp": datetime.now().isoformat(),
                "query_success": True
            }
            
            logger.info(f"OSV query successful: {package_name} {version} - {len(formatted['vulns'])} vulns")
            return formatted
            
        except requests.exceptions.RequestException as e:
            logger.error(f"OSV query failed: {e}")
            return {
                "package": package_name,
                "version": version,
                "ecosystem": ecosystem,
                "vulns": [],
                "sources": [],
                "error": str(e),
                "query_success": False,
                "timestamp": datetime.now().isoformat()
            }
    
    def _enrich_with_nvd(self, osv_result: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich OSV results with NVD data."""
        # Extract CVE IDs
        cve_ids = []
        for vuln in osv_result.get("vulns", []):
            for alias in vuln.get("aliases", []):
                if alias.startswith("CVE-"):
                    cve_ids.append(alias)
        
        if not cve_ids:
            return osv_result
        
        logger.info(f"Enriching with NVD data for {len(cve_ids)} CVEs")
        
        # Query NVD for each CVE (with rate limiting)
        nvd_data = {}
        for cve_id in cve_ids[:5]:  # Limit to 5 to avoid rate limits
            try:
                self._rate_limit_nvd()
                nvd_info = self._query_nvd_cve(cve_id)
                if nvd_info:
                    nvd_data[cve_id] = nvd_info
            except Exception as e:
                logger.warning(f"NVD query failed for {cve_id}: {e}")
        
        # Enrich OSV results
        for vuln in osv_result["vulns"]:
            for alias in vuln.get("aliases", []):
                if alias in nvd_data:
                    vuln["nvd_data"] = nvd_data[alias]
                    break
        
        if nvd_data:
            osv_result["sources"].append("NVD")
        
        return osv_result
    
    def _query_nvd_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Query NVD for specific CVE."""
        try:
            headers = {}
            if self.nvd_api_key:
                headers["apiKey"] = self.nvd_api_key
            
            response = requests.get(
                f"{self.nvd_base}/cve/2.0/{cve_id}",
                headers=headers,
                timeout=10
            )
            response.raise_for_status()
            
            data = response.json()
            
            if data.get("vulnerabilities"):
                vuln = data["vulnerabilities"][0]["cve"]
                return {
                    "cve_id": cve_id,
                    "description": vuln.get("descriptions", [{}])[0].get("value", ""),
                    "cvss_score": self._extract_cvss(vuln),
                    "cwe": self._extract_cwe(vuln),
                    "published": vuln.get("published", ""),
                    "modified": vuln.get("lastModified", "")
                }
        except Exception as e:
            logger.warning(f"NVD query failed for {cve_id}: {e}")
        
        return None
    
    def _enrich_with_github(self, osv_result: Dict[str, Any], 
                           package_name: str, ecosystem: str) -> Dict[str, Any]:
        """Enrich with GitHub advisories."""
        # Map ecosystem to GitHub format
        ecosystem_map = {
            "pypi": "pip",
            "npm": "npm",
            "maven": "maven",
            "nuget": "nuget"
        }
        
        gh_ecosystem = ecosystem_map.get(ecosystem.lower())
        if not gh_ecosystem:
            return osv_result
        
        try:
            # Query GitHub advisories
            params = {"ecosystem": gh_ecosystem}
            headers = {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28"
            }
            if self.github_token:
                headers["Authorization"] = f"Bearer {self.github_token}"
            
            response = requests.get(
                f"{self.github_base}/advisories",
                params=params,
                headers=headers,
                timeout=10
            )
            response.raise_for_status()
            
            advisories = response.json()
            
            # Match advisories to package
            matched = False
            for advisory in advisories:
                if self._matches_package(advisory, package_name):
                    # Add GitHub data to relevant vulns
                    for vuln in osv_result["vulns"]:
                        if self._vuln_matches_advisory(vuln, advisory):
                            vuln["github_advisory"] = {
                                "ghsa_id": advisory.get("ghsa_id"),
                                "severity": advisory.get("severity"),
                                "summary": advisory.get("summary"),
                                "url": advisory.get("html_url")
                            }
                            matched = True
            
            if matched:
                osv_result["sources"].append("GitHub")
            
        except Exception as e:
            logger.warning(f"GitHub query failed: {e}")
        
        return osv_result
    
    def _rate_limit_osv(self):
        """Rate limit OSV API calls."""
        now = time.time()
        elapsed = now - self.osv_last_call
        if elapsed < self.osv_min_interval:
            time.sleep(self.osv_min_interval - elapsed)
        self.osv_last_call = time.time()
    
    def _rate_limit_nvd(self):
        """Rate limit NVD API calls."""
        now = time.time()
        elapsed = now - self.nvd_last_call
        if elapsed < self.nvd_min_interval:
            time.sleep(self.nvd_min_interval - elapsed)
        self.nvd_last_call = time.time()
    
    def _get_cache_key(self, package: str, version: str, ecosystem: str) -> str:
        """Generate cache key."""
        key_string = f"{ecosystem}:{package}:{version}"
        return hashlib.md5(key_string.encode()).hexdigest()
    
    def _get_from_cache(self, key: str) -> Optional[Dict[str, Any]]:
        """Get from cache."""
        if key in self.cache:
            cached_data = self.cache[key]
            age = datetime.now() - cached_data["timestamp"]
            if age < self.cache_ttl:
                return cached_data["data"]
            else:
                del self.cache[key]
        return None
    
    def _save_to_cache(self, key: str, data: Dict[str, Any]):
        """Save to cache."""
        self.cache[key] = {
            "data": data,
            "timestamp": datetime.now()
        }
    
    def _extract_cvss(self, vuln: Dict[str, Any]) -> Optional[float]:
        """Extract CVSS score from NVD data."""
        metrics = vuln.get("metrics", {})
        if "cvssMetricV31" in metrics:
            return metrics["cvssMetricV31"][0].get("cvssData", {}).get("baseScore")
        elif "cvssMetricV30" in metrics:
            return metrics["cvssMetricV30"][0].get("cvssData", {}).get("baseScore")
        elif "cvssMetricV2" in metrics:
            return metrics["cvssMetricV2"][0].get("cvssData", {}).get("baseScore")
        return None
    
    def _extract_cwe(self, vuln: Dict[str, Any]) -> List[str]:
        """Extract CWE IDs from NVD data."""
        weaknesses = vuln.get("weaknesses", [])
        cwes = []
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                cwe_id = desc.get("value", "")
                if cwe_id.startswith("CWE-"):
                    cwes.append(cwe_id)
        return cwes
    
    def _matches_package(self, advisory: Dict[str, Any], package_name: str) -> bool:
        """Check if advisory matches package."""
        # Check package name in advisory
        advisory_str = json.dumps(advisory).lower()
        return package_name.lower() in advisory_str
    
    def _vuln_matches_advisory(self, vuln: Dict[str, Any], advisory: Dict[str, Any]) -> bool:
        """Check if vulnerability matches advisory."""
        # Match by CVE ID or package
        vuln_ids = vuln.get("aliases", [])
        advisory_id = advisory.get("ghsa_id", "")
        advisory_str = json.dumps(advisory).lower()
        
        return any(adv_id.lower() in advisory_str for adv_id in vuln_ids)
    
    def query_batch(self, packages: List[Dict[str, str]]) -> List[Dict[str, Any]]:
        """Query multiple packages - OPTIMIZED with OSV batch API."""
        # Use OSV batch API for efficiency
        queries = [
            {
                "package": {
                    "name": pkg["name"],
                    "ecosystem": pkg["ecosystem"]
                },
                "version": pkg["version"]
            }
            for pkg in packages
        ]
        
        try:
            self._rate_limit_osv()
            response = requests.post(
                f"{self.osv_base}/querybatch",
                json={"queries": queries},
                timeout=30
            )
            response.raise_for_status()
            
            results = response.json().get("results", [])
            
            # Format results
            formatted_results = []
            for i, result in enumerate(results):
                pkg = packages[i]
                formatted = {
                    "package": pkg["name"],
                    "version": pkg["version"],
                    "ecosystem": pkg["ecosystem"],
                    "vulns": result.get("vulns", []),
                    "sources": ["OSV"],
                    "timestamp": datetime.now().isoformat(),
                    "query_success": True
                }
                formatted_results.append(formatted)
            
            return formatted_results
            
        except Exception as e:
            logger.error(f"Batch query failed: {e}")
            # Fallback to individual queries
            return [self.query_vulnerability(p["name"], p["version"], p["ecosystem"]) 
                   for p in packages]



