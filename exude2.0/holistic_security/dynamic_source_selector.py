"""
Dynamic Source Selector - Like Flight Booking System
Agents query multiple sources and select best ones
"""

import logging
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


class SourceType(Enum):
    CVE_DATABASE = "cve_database"
    ADVISORY = "advisory"
    THREAT_INTEL = "threat_intel"
    RUNTIME_LOGS = "runtime_logs"
    CODE_ANALYSIS = "code_analysis"


@dataclass
class SourceInfo:
    """Information about a security data source"""
    source_id: str
    name: str
    type: SourceType
    url: str
    coverage: str  # comprehensive, official, package_specific, detailed
    speed: str  # fast, medium, slow
    cost: str  # free, paid, requires_access
    reliability: int  # 1-10
    query_method: str  # method name to query this source


class SourceRegistry:
    """Registry of available security information sources"""
    
    SOURCES: Dict[str, SourceInfo] = {
        "osv": SourceInfo(
            source_id="osv",
            name="OSV API",
            type=SourceType.CVE_DATABASE,
            url="https://api.osv.dev/v1/query",
            coverage="comprehensive",
            speed="fast",
            cost="free",
            reliability=9,
            query_method="query_osv_api"
        ),
        "nvd": SourceInfo(
            source_id="nvd",
            name="NVD API",
            type=SourceType.CVE_DATABASE,
            url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            coverage="official",
            speed="medium",
            cost="free",
            reliability=10,
            query_method="query_nvd_api"
        ),
        "github": SourceInfo(
            source_id="github",
            name="GitHub Security Advisories",
            type=SourceType.ADVISORY,
            url="https://api.github.com/advisories",
            coverage="package_specific",
            speed="fast",
            cost="free",
            reliability=8,
            query_method="query_github_advisories"
        ),
        # Removed cvedetails - using NVD instead (more reliable, free, open source)
        "azure_logs": SourceInfo(
            source_id="azure_logs",
            name="Azure Log Analytics",
            type=SourceType.RUNTIME_LOGS,
            url="https://api.loganalytics.io",
            coverage="your_system",
            speed="depends_on_access",
            cost="free_if_accessible",  # Free if you have access
            reliability=9,
            query_method="query_azure_logs"
        )
    }
    
    @classmethod
    def get_source(cls, source_id: str) -> Optional[SourceInfo]:
        """Get source information by ID"""
        return cls.SOURCES.get(source_id)
    
    @classmethod
    def list_sources(cls, source_type: Optional[SourceType] = None) -> List[SourceInfo]:
        """List all sources, optionally filtered by type"""
        if source_type:
            return [s for s in cls.SOURCES.values() if s.type == source_type]
        return list(cls.SOURCES.values())


class DynamicSourceSelector:
    """
    Selects best sources for a query - like flight booking selects best deal
    
    Criteria:
    - Coverage: Does source have relevant data?
    - Speed: How fast is the source?
    - Reliability: How trusted is the source?
    - Cost: Is it accessible?
    - Recency: How fresh is the data?
    """
    
    def __init__(self):
        self.registry = SourceRegistry()
    
    def select_sources(
        self, 
        query: str, 
        requirements: Dict[str, Any] = None,
        max_sources: int = 3
    ) -> List[str]:
        """
        Select best sources for query
        
        Args:
            query: Security query (e.g., "CVE-2024-1234", "SQL injection in Flask")
            requirements: Additional requirements (has_code_ast, has_logs, etc.)
            max_sources: Maximum number of sources to select
        
        Returns:
            List of source IDs (e.g., ["osv", "nvd", "github"])
        """
        requirements = requirements or {}
        scores = {}
        
        # Analyze query to determine what type of information is needed
        query_type = self._analyze_query_type(query)
        
        for source_id, source_info in self.registry.SOURCES.items():
            score = 0.0
            
            # 1. Coverage score (does source have this type of data?)
            coverage_score = self._score_coverage(source_info, query_type)
            score += coverage_score * 0.3  # 30% weight
            
            # 2. Speed score (faster = better)
            speed_score = self._score_speed(source_info)
            score += speed_score * 0.2  # 20% weight
            
            # 3. Reliability score (more reliable = better)
            reliability_score = source_info.reliability / 10.0
            score += reliability_score * 0.3  # 30% weight
            
            # 4. Accessibility score (free/accessible = better)
            accessibility_score = self._score_accessibility(source_info, requirements)
            score += accessibility_score * 0.2  # 20% weight
            
            scores[source_id] = score
        
        # Select top N sources
        sorted_sources = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        selected = [source_id for source_id, score in sorted_sources[:max_sources]]
        
        logger.info(f"Selected sources for query '{query[:50]}...': {selected}")
        return selected
    
    def _analyze_query_type(self, query: str) -> str:
        """Analyze query to determine what type of information is needed"""
        query_lower = query.lower()
        
        if any(keyword in query_lower for keyword in ['cve', 'cve-', 'vulnerability']):
            return "cve"
        elif any(keyword in query_lower for keyword in ['package', 'dependency', 'library']):
            return "dependency"
        elif any(keyword in query_lower for keyword in ['log', 'alert', 'runtime']):
            return "runtime"
        elif any(keyword in query_lower for keyword in ['code', 'function', 'module']):
            return "code"
        else:
            return "general"
    
    def _score_coverage(self, source_info: SourceInfo, query_type: str) -> float:
        """Score how well source covers query type"""
        if query_type == "cve":
            if source_info.type == SourceType.CVE_DATABASE:
                if source_info.coverage == "comprehensive":
                    return 1.0
                elif source_info.coverage == "official":
                    return 0.9
                else:
                    return 0.7
        elif query_type == "dependency":
            if source_info.type == SourceType.ADVISORY:
                return 0.9
            elif source_info.coverage == "package_specific":
                return 0.8
        elif query_type == "runtime":
            if source_info.type == SourceType.RUNTIME_LOGS:
                return 1.0
        
        # Default coverage score
        return 0.5
    
    def _score_speed(self, source_info: SourceInfo) -> float:
        """Score source speed"""
        if source_info.speed == "fast":
            return 1.0
        elif source_info.speed == "medium":
            return 0.7
        elif source_info.speed == "slow":
            return 0.4
        else:
            return 0.5  # unknown
    
    def _score_accessibility(self, source_info: SourceInfo, requirements: Dict) -> float:
        """Score source accessibility"""
        if source_info.cost == "free":
            return 1.0
        elif source_info.cost == "requires_access":
            # Check if we have access
            if requirements.get(f"has_{source_info.source_id}_access", False):
                return 0.8
            else:
                return 0.3  # Lower score if no access
        else:
            return 0.5  # paid sources
    
    def compare_sources(self, query: str, source_ids: List[str]) -> Dict[str, Any]:
        """
        Compare multiple sources for a query (like comparing flight prices)
        
        Returns comparison showing which source is best for what
        """
        comparison = {
            "query": query,
            "sources": {},
            "recommendation": None
        }
        
        for source_id in source_ids:
            source_info = self.registry.get_source(source_id)
            if source_info:
                comparison["sources"][source_id] = {
                    "name": source_info.name,
                    "coverage": source_info.coverage,
                    "speed": source_info.speed,
                    "reliability": source_info.reliability,
                    "cost": source_info.cost
                }
        
        # Recommend best overall
        if comparison["sources"]:
            best = max(
                comparison["sources"].items(),
                key=lambda x: (
                    x[1]["reliability"],
                    len(x[1]["coverage"])
                )
            )
            comparison["recommendation"] = best[0]
        
        return comparison


def main():
    """Test the source selector"""
    selector = DynamicSourceSelector()
    
    # Test query
    query = "CVE-2024-1234 SQL injection vulnerability"
    selected = selector.select_sources(query, max_sources=3)
    
    print(f"Query: {query}")
    print(f"Selected sources: {selected}")
    
    # Compare sources
    comparison = selector.compare_sources(query, selected)
    print(f"\nComparison:\n{comparison}")


if __name__ == "__main__":
    main()

