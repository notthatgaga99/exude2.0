"""Dynamic Log Accessor - Direct access to all log sources."""

import logging
from typing import Dict, Any, List, Optional
from abc import ABC, abstractmethod
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class LogConnector(ABC):
    """Base class for log connectors."""
    
    @abstractmethod
    def connect(self, credentials: Dict[str, Any]) -> bool:
        """Connect to log source.
        
        Args:
            credentials: Connection credentials
        
        Returns:
            True if connected successfully
        """
        pass
    
    @abstractmethod
    def query(self, log_type: str, query: str, time_range: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Query logs.
        
        Args:
            log_type: Type of log to query
            query: Query string (KQL, CloudWatch query, etc.)
            time_range: Time range for query
        
        Returns:
            List of log entries
        """
        pass
    
    @abstractmethod
    def get_supported_log_types(self) -> List[str]:
        """Get supported log types.
        
        Returns:
            List of supported log type names
        """
        pass


class AzureLogAnalyticsConnector(LogConnector):
    """Azure Log Analytics connector for dynamic log access."""
    
    def __init__(self):
        """Initialize Azure Log Analytics connector."""
        self.client = None
        self.workspace_id = None
        self.connected = False
    
    def connect(self, credentials: Dict[str, Any]) -> bool:
        """Connect to Azure Log Analytics.
        
        Args:
            credentials: Dict with 'workspace_id' and optionally 'subscription_id'
        
        Returns:
            True if connected successfully
        """
        try:
            from azure.identity import DefaultAzureCredential
            from azure.monitor.query import LogsQueryClient
            
            self.credential = DefaultAzureCredential()
            self.client = LogsQueryClient(self.credential)
            self.workspace_id = credentials.get("workspace_id")
            
            if not self.workspace_id:
                logger.error("workspace_id required for Azure Log Analytics")
                return False
            
            self.connected = True
            logger.info("Connected to Azure Log Analytics")
            return True
            
        except ImportError:
            logger.error("Azure Monitor Query library not installed")
            return False
        except Exception as e:
            logger.error(f"Failed to connect to Azure Log Analytics: {e}")
            return False
    
    def query(self, log_type: str, query: str, time_range: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Query Azure Log Analytics.
        
        Args:
            log_type: Log table name (e.g., 'ApplicationGatewayFirewallLog')
            query: KQL query string (optional filters)
            time_range: Dict with 'hours' or 'start'/'end' datetime
        
        Returns:
            List of log entries as dictionaries
        """
        if not self.connected:
            raise ConnectionError("Not connected to Azure Log Analytics")
        
        try:
            # Build KQL query
            hours = time_range.get("hours", 24)
            kql_query = f"""
            {log_type}
            | where TimeGenerated >= ago({hours}h)
            """
            
            # Add custom query if provided
            if query:
                kql_query += f"\n| {query}"
            
            # Execute query
            response = self.client.query_workspace(
                workspace_id=self.workspace_id,
                query=kql_query,
                timespan=timedelta(hours=hours)
            )
            
            # Convert to list of dicts
            logs = []
            if response.tables and len(response.tables) > 0:
                table = response.tables[0]
                columns = [col.name for col in table.columns]
                
                for row in table.rows:
                    log_entry = dict(zip(columns, row))
                    logs.append(log_entry)
            
            logger.info(f"Retrieved {len(logs)} logs from {log_type}")
            return logs
            
        except Exception as e:
            logger.error(f"Error querying Azure Log Analytics: {e}")
            raise
    
    def get_supported_log_types(self) -> List[str]:
        """Get supported Azure log types."""
        return [
            "ApplicationGatewayAccessLog",
            "ApplicationGatewayFirewallLog",
            "ApplicationGatewayPerformanceLog",
            "AZFWNetworkRule",
            "AZFWApplicationRule",
            "AZFWNatRule",
            "AZFWThreatIntel",
            "AZFWIdpsSignature",
            "AZFWDnsQuery",
            "AZFWFlowTrace",
            "SigninLogs",
            "AuditLogs",
            "SecurityAlert",
            "AzureActivity",
            "AppServiceHTTPLogs",
            "AppServiceAppLogs",
            "StorageBlobLogs",
            "SQLSecurityAuditEvents",
            "SecurityEvent",
            "AADRiskEvents"
        ]


class DynamicLogAccessor:
    """Dynamically access logs from all sources."""
    
    def __init__(self):
        """Initialize dynamic log accessor."""
        self.connectors = {}
        logger.info("Dynamic log accessor initialized")
    
    def register_connector(self, source: str, connector: LogConnector, credentials: Dict[str, Any]):
        """Register and connect a log source.
        
        Args:
            source: Source identifier (e.g., 'azure', 'aws')
            connector: Connector instance
            credentials: Connection credentials
        """
        if connector.connect(credentials):
            self.connectors[source] = connector
            logger.info(f"Registered connector for source: {source}")
        else:
            logger.error(f"Failed to connect to source: {source}")
    
    def query_logs(self,
                   source: str,
                   log_type: str,
                   query: str = "",
                   time_range: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """Query logs from a specific source.
        
        Args:
            source: Log source identifier
            log_type: Type of log to query
            query: Optional query string (filters, etc.)
            time_range: Time range (default: 24 hours)
        
        Returns:
            List of log entries
        """
        if time_range is None:
            time_range = {"hours": 24}
        
        connector = self.connectors.get(source)
        if not connector:
            raise ValueError(f"Source not registered: {source}")
        
        return connector.query(log_type, query, time_range)
    
    def query_multiple_sources(self,
                               queries: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """Query multiple sources in parallel.
        
        Args:
            queries: List of query configs, each with:
                - source: Source identifier
                - log_type: Log type
                - query: Query string (optional)
                - time_range: Time range (optional)
        
        Returns:
            Dict mapping source names to log results
        """
        results = {}
        
        for query_config in queries:
            source = query_config["source"]
            try:
                results[source] = self.query_logs(
                    source=source,
                    log_type=query_config.get("log_type"),
                    query=query_config.get("query", ""),
                    time_range=query_config.get("time_range", {"hours": 24})
                )
            except Exception as e:
                logger.error(f"Error querying {source}: {e}")
                results[source] = []
        
        return results
    
    def get_available_sources(self) -> List[str]:
        """Get list of available/connected sources."""
        return list(self.connectors.keys())
    
    def get_supported_log_types(self, source: str) -> List[str]:
        """Get supported log types for a source.
        
        Args:
            source: Source identifier
        
        Returns:
            List of supported log types
        """
        connector = self.connectors.get(source)
        if not connector:
            return []
        
        return connector.get_supported_log_types()



