"""
Direct Log Feed Integration - Query logs directly from source (like external APIs)
"""

import logging
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


class LogSourceType(Enum):
    """Types of log sources"""
    AZURE_LOG_ANALYTICS = "azure_log_analytics"
    AZURE_MONITOR = "azure_monitor"
    CSV_DUMP = "csv_dump"
    EXTERNAL_API = "external_api"


@dataclass
class LogQualityMetrics:
    """Metrics for log quality assessment"""
    completeness: float  # 0-1: Are all required fields present?
    freshness: float  # 0-1: How recent is the data?
    consistency: float  # 0-1: Are formats consistent?
    relevance: float  # 0-1: How relevant to security queries?
    credibility: float  # 0-1: Source credibility score
    volume: int  # Number of log entries
    coverage: float  # 0-1: Time range coverage
    overall_score: float  # Weighted overall score


@dataclass
class LogSourceCredibility:
    """Credibility assessment for log sources"""
    source_name: str
    source_type: LogSourceType
    is_official: bool  # Is it an official source?
    is_verified: bool  # Has it been verified?
    update_frequency: str  # How often updated?
    data_quality: float  # 0-1: Historical data quality
    reliability_score: float  # 0-1: Overall reliability
    verification_method: str  # How was it verified?


class DirectLogFeedIntegrator:
    """
    Integrates logs directly from source (like external APIs)
    - Queries Azure Log Analytics API on-demand
    - No storage in vector DB (like external APIs)
    - Real-time data access
    """
    
    def __init__(self):
        """Initialize direct log feed integrator"""
        self.azure_connector = None
        self.source_credibility = self._initialize_source_credibility()
        logger.info("Direct log feed integrator initialized")
    
    def _initialize_source_credibility(self) -> Dict[str, LogSourceCredibility]:
        """Initialize credibility scores for log sources"""
        return {
            "azure_log_analytics": LogSourceCredibility(
                source_name="Azure Log Analytics",
                source_type=LogSourceType.AZURE_LOG_ANALYTICS,
                is_official=True,
                is_verified=True,
                update_frequency="real-time",
                data_quality=0.95,
                reliability_score=0.98,
                verification_method="Microsoft official API"
            ),
            "azure_monitor": LogSourceCredibility(
                source_name="Azure Monitor",
                source_type=LogSourceType.AZURE_MONITOR,
                is_official=True,
                is_verified=True,
                update_frequency="real-time",
                data_quality=0.95,
                reliability_score=0.98,
                verification_method="Microsoft official API"
            ),
            "csv_dump": LogSourceCredibility(
                source_name="CSV Export",
                source_type=LogSourceType.CSV_DUMP,
                is_official=False,
                is_verified=False,
                update_frequency="manual",
                data_quality=0.70,
                reliability_score=0.75,
                verification_method="User-provided export"
            )
        }
    
    def connect_azure(self, workspace_id: str, subscription_id: Optional[str] = None) -> bool:
        """
        Connect to Azure Log Analytics (like connecting to external APIs)
        
        Args:
            workspace_id: Azure Log Analytics workspace ID
            subscription_id: Optional subscription ID
        
        Returns:
            True if connected successfully
        """
        try:
            from holistic_security.dynamic_log_accessor import AzureLogAnalyticsConnector
            
            self.azure_connector = AzureLogAnalyticsConnector()
            credentials = {
                "workspace_id": workspace_id,
                "subscription_id": subscription_id
            }
            
            success = self.azure_connector.connect(credentials)
            if success:
                logger.info(f"Connected to Azure Log Analytics workspace: {workspace_id}")
            return success
            
        except Exception as e:
            logger.error(f"Failed to connect to Azure Log Analytics: {e}")
            return False
    
    def query_logs_directly(self,
                           log_type: str,
                           query: str = "",
                           time_range: Dict[str, Any] = None,
                           filters: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """
        Query logs directly from Azure (like querying external APIs)
        
        Args:
            log_type: Log table name (e.g., 'SecurityEvent', 'SigninLogs')
            query: Optional KQL query filters
            time_range: Time range dict (default: 24 hours)
            filters: Additional filters (severity, source, etc.)
        
        Returns:
            List of log entries (NOT stored in vector DB)
        """
        if not self.azure_connector or not self.azure_connector.connected:
            logger.warning("Azure Log Analytics not connected. Cannot query directly.")
            return []
        
        if time_range is None:
            time_range = {"hours": 24}
        
        try:
            # Build enhanced KQL query with filters
            kql_filters = self._build_kql_filters(filters) if filters else ""
            
            # Query directly from Azure
            logs = self.azure_connector.query(
                log_type=log_type,
                query=f"{query}\n{kql_filters}" if query or kql_filters else kql_filters,
                time_range=time_range
            )
            
            logger.info(f"Retrieved {len(logs)} logs directly from Azure ({log_type})")
            return logs
            
        except Exception as e:
            logger.error(f"Error querying logs directly: {e}")
            return []
    
    def _build_kql_filters(self, filters: Dict[str, Any]) -> str:
        """Build KQL filter string from filters dict"""
        kql_parts = []
        
        if filters.get("severity"):
            severity = filters["severity"]
            kql_parts.append(f"| where Severity == '{severity}'")
        
        if filters.get("event_id"):
            event_id = filters["event_id"]
            kql_parts.append(f"| where EventID == {event_id}")
        
        if filters.get("account"):
            account = filters["account"]
            kql_parts.append(f"| where Account == '{account}'")
        
        if filters.get("source_ip"):
            source_ip = filters["source_ip"]
            kql_parts.append(f"| where SourceIP == '{source_ip}'")
        
        return "\n".join(kql_parts)
    
    def query_multiple_log_types(self,
                                 log_types: List[str],
                                 query: str = "",
                                 time_range: Dict[str, Any] = None) -> Dict[str, List[Dict[str, Any]]]:
        """
        Query multiple log types in parallel (like querying multiple external APIs)
        
        Args:
            log_types: List of log table names
            query: Optional KQL query
            time_range: Time range dict
        
        Returns:
            Dict mapping log types to results
        """
        results = {}
        
        for log_type in log_types:
            try:
                logs = self.query_logs_directly(
                    log_type=log_type,
                    query=query,
                    time_range=time_range
                )
                results[log_type] = logs
            except Exception as e:
                logger.error(f"Error querying {log_type}: {e}")
                results[log_type] = []
        
        return results
    
    def assess_log_quality(self, logs: List[Dict[str, Any]], 
                          source_type: LogSourceType,
                          expected_fields: Optional[List[str]] = None) -> LogQualityMetrics:
        """
        Assess quality of logs (like grading external API responses)
        
        Args:
            logs: List of log entries
            source_type: Type of log source
            expected_fields: Expected fields in log entries
        
        Returns:
            LogQualityMetrics with quality scores
        """
        if not logs:
            return LogQualityMetrics(
                completeness=0.0,
                freshness=0.0,
                consistency=0.0,
                relevance=0.0,
                credibility=0.0,
                volume=0,
                coverage=0.0,
                overall_score=0.0
            )
        
        # Completeness: Check if required fields are present
        completeness = self._assess_completeness(logs, expected_fields)
        
        # Freshness: Check how recent the logs are
        freshness = self._assess_freshness(logs)
        
        # Consistency: Check format consistency
        consistency = self._assess_consistency(logs)
        
        # Relevance: Assess relevance to security queries
        relevance = self._assess_relevance(logs)
        
        # Credibility: Get source credibility
        credibility_info = self._get_source_credibility(source_type)
        credibility = credibility_info.reliability_score if credibility_info else 0.5
        
        # Volume
        volume = len(logs)
        
        # Coverage: Time range coverage
        coverage = self._assess_coverage(logs)
        
        # Overall score (weighted)
        overall_score = (
            completeness * 0.20 +
            freshness * 0.15 +
            consistency * 0.15 +
            relevance * 0.20 +
            credibility * 0.20 +
            coverage * 0.10
        )
        
        return LogQualityMetrics(
            completeness=completeness,
            freshness=freshness,
            consistency=consistency,
            relevance=relevance,
            credibility=credibility,
            volume=volume,
            coverage=coverage,
            overall_score=overall_score
        )
    
    def _assess_completeness(self, logs: List[Dict[str, Any]], 
                            expected_fields: Optional[List[str]]) -> float:
        """Assess if required fields are present"""
        if not expected_fields:
            # Default expected fields for security logs
            expected_fields = ["TimeGenerated", "Source", "Message", "Severity"]
        
        if not logs:
            return 0.0
        
        complete_count = 0
        for log in logs:
            has_all = all(field in log for field in expected_fields)
            if has_all:
                complete_count += 1
        
        return complete_count / len(logs)
    
    def _assess_freshness(self, logs: List[Dict[str, Any]]) -> float:
        """Assess how recent the logs are"""
        if not logs:
            return 0.0
        
        now = datetime.utcnow()
        fresh_count = 0
        
        for log in logs:
            time_generated = log.get("TimeGenerated")
            if time_generated:
                if isinstance(time_generated, str):
                    try:
                        time_generated = datetime.fromisoformat(time_generated.replace('Z', '+00:00'))
                    except:
                        continue
                
                age_hours = (now - time_generated.replace(tzinfo=None)).total_seconds() / 3600
                
                # Logs less than 24 hours old are considered fresh
                if age_hours < 24:
                    fresh_count += 1
        
        return fresh_count / len(logs) if logs else 0.0
    
    def _assess_consistency(self, logs: List[Dict[str, Any]]) -> float:
        """Assess format consistency"""
        if not logs or len(logs) < 2:
            return 1.0
        
        # Check if all logs have same keys
        first_keys = set(logs[0].keys())
        consistent_count = 0
        
        for log in logs[1:]:
            if set(log.keys()) == first_keys:
                consistent_count += 1
        
        return consistent_count / (len(logs) - 1) if len(logs) > 1 else 1.0
    
    def _assess_relevance(self, logs: List[Dict[str, Any]]) -> float:
        """Assess relevance to security queries"""
        if not logs:
            return 0.0
        
        security_keywords = [
            "error", "failed", "denied", "blocked", "attack", "vulnerability",
            "injection", "xss", "sql", "unauthorized", "suspicious", "threat"
        ]
        
        relevant_count = 0
        for log in logs:
            log_text = str(log).lower()
            if any(keyword in log_text for keyword in security_keywords):
                relevant_count += 1
        
        return relevant_count / len(logs)
    
    def _assess_coverage(self, logs: List[Dict[str, Any]]) -> float:
        """Assess time range coverage"""
        if not logs or len(logs) < 2:
            return 1.0
        
        times = []
        for log in logs:
            time_generated = log.get("TimeGenerated")
            if time_generated:
                if isinstance(time_generated, str):
                    try:
                        time_generated = datetime.fromisoformat(time_generated.replace('Z', '+00:00'))
                    except:
                        continue
                times.append(time_generated)
        
        if not times or len(times) < 2:
            return 0.5
        
        time_span = (max(times) - min(times)).total_seconds() / 3600  # hours
        # Good coverage if spans at least 1 hour
        return min(1.0, time_span / 24.0)
    
    def _get_source_credibility(self, source_type: LogSourceType) -> Optional[LogSourceCredibility]:
        """Get credibility info for source type"""
        for cred in self.source_credibility.values():
            if cred.source_type == source_type:
                return cred
        return None
    
    def verify_source_credibility(self, source_name: str) -> Dict[str, Any]:
        """
        Verify credibility of a log source
        
        Returns:
            Dict with verification results
        """
        cred = self.source_credibility.get(source_name)
        if not cred:
            return {
                "verified": False,
                "reason": "Source not found in credibility registry"
            }
        
        return {
            "verified": cred.is_verified,
            "is_official": cred.is_official,
            "reliability_score": cred.reliability_score,
            "data_quality": cred.data_quality,
            "verification_method": cred.verification_method,
            "update_frequency": cred.update_frequency
        }


class APIQueryStrategy:
    """
    Determines which APIs to query and when
    """
    
    def __init__(self):
        """Initialize API query strategy"""
        self.api_priorities = {
            "osv": 1.0,  # Highest priority (unified, comprehensive)
            "nvd": 0.9,  # Official CVE database
            "github": 0.8,  # GitHub advisories
            "owasp": 0.7,  # Knowledge base
            "azure_logs": 0.95  # User's own logs (very high priority)
        }
    
    def should_query_all_apis(self, query: str) -> bool:
        """
        Determine if we should query all APIs
        
        Args:
            query: User query
        
        Returns:
            True if comprehensive search needed
        """
        comprehensive_keywords = [
            "all", "comprehensive", "complete", "everything", "full",
            "thorough", "detailed", "extensive"
        ]
        
        query_lower = query.lower()
        return any(keyword in query_lower for keyword in comprehensive_keywords)
    
    def select_apis_to_query(self, query: str, has_package: bool = False,
                            has_cve: bool = False) -> List[str]:
        """
        Select which APIs to query based on query context
        
        Args:
            query: User query
            has_package: Does query mention a package?
            has_cve: Does query mention a CVE?
        
        Returns:
            List of API names to query
        """
        apis_to_query = []
        
        # Always query OSV if package or CVE mentioned (unified source)
        if has_package or has_cve:
            apis_to_query.append("osv")
        
        # Query NVD for CVE details
        if has_cve:
            apis_to_query.append("nvd")
        
        # Query GitHub for package vulnerabilities
        if has_package:
            apis_to_query.append("github")
        
        # Query OWASP for general security guidance
        if "owasp" in query.lower() or "best practice" in query.lower():
            apis_to_query.append("owasp")
        
        # Query Azure logs if query mentions logs, events, or security events
        if any(keyword in query.lower() for keyword in ["log", "event", "security", "audit"]):
            apis_to_query.append("azure_logs")
        
        # If comprehensive query, query all
        if self.should_query_all_apis(query):
            apis_to_query = ["osv", "nvd", "github", "owasp", "azure_logs"]
        
        # Remove duplicates while preserving order
        return list(dict.fromkeys(apis_to_query))
    
    def get_query_priority(self, api_name: str) -> float:
        """Get priority score for an API"""
        return self.api_priorities.get(api_name, 0.5)



