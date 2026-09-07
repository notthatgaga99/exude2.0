"""Azure Log Analytics Discovery & Prioritization System.

Uses Pareto Principle (80/20) to:
1. Discover all available log tables
2. Prioritize based on security value
3. Sample each prioritized table
4. Export and analyze
"""

import logging
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


class LogTablePriority(Enum):
    """Priority levels for log tables."""
    CRITICAL = "CRITICAL"  # Must analyze - highest security value
    HIGH = "HIGH"  # High security value
    MEDIUM = "MEDIUM"  # Moderate security value
    LOW = "LOW"  # Low security value
    SKIP = "SKIP"  # Skip for now


@dataclass
class LogTableInfo:
    """Information about a log table."""
    name: str
    category: str
    priority: LogTablePriority
    security_value: int  # 1-10
    description: str
    sample_query: str
    expected_columns: List[str]
    use_cases: List[str]


class LogAnalyticsDiscovery:
    """Discovers and prioritizes Azure Log Analytics tables."""
    
    # Known high-value security tables (based on Azure documentation)
    KNOWN_SECURITY_TABLES = {
        # Authentication & Access
        "SigninLogs": {
            "category": "Authentication",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 10,
            "description": "Azure AD sign-in events - authentication failures, suspicious logins",
            "use_cases": ["Brute force detection", "Account compromise", "Unusual access patterns"]
        },
        "AuditLogs": {
            "category": "Access Control",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 10,
            "description": "Azure AD audit events - administrative actions, permission changes",
            "use_cases": ["Privilege escalation", "Unauthorized access", "Configuration changes"]
        },
        "AADServicePrincipalSignInLogs": {
            "category": "Authentication",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Service principal sign-ins - application/service authentication",
            "use_cases": ["Service account compromise", "Application security"]
        },
        "AADManagedIdentitySignInLogs": {
            "category": "Authentication",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Managed identity sign-ins - system authentication",
            "use_cases": ["System compromise", "Identity abuse"]
        },
        
        # Security Alerts
        "SecurityAlert": {
            "category": "Threat Detection",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 10,
            "description": "Microsoft Defender security alerts - threats, vulnerabilities",
            "use_cases": ["Active threats", "Vulnerability detection", "Attack patterns"]
        },
        "SecurityEvent": {
            "category": "Threat Detection",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 9,
            "description": "Windows security events - logon, privilege use, object access",
            "use_cases": ["Windows security", "Privilege abuse", "File access"]
        },
        
        # Network Security
        "ApplicationGatewayAccessLog": {
            "category": "Network Security",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 9,
            "description": "Application Gateway access logs - HTTP requests, responses",
            "use_cases": ["Web attacks", "Traffic analysis", "Performance issues"]
        },
        "ApplicationGatewayFirewallLog": {
            "category": "Network Security",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 10,
            "description": "WAF firewall logs - blocked attacks, rule matches",
            "use_cases": ["Attack detection", "OWASP protection", "Threat intelligence"]
        },
        "AZFWNetworkRule": {
            "category": "Network Security",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Azure Firewall network rule matches - Layer 3/4",
            "use_cases": ["Network attacks", "Port scanning", "DDoS"]
        },
        "AZFWApplicationRule": {
            "category": "Network Security",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Azure Firewall application rule matches - Layer 7",
            "use_cases": ["Application attacks", "Protocol violations"]
        },
        "AZFWThreatIntel": {
            "category": "Threat Detection",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 9,
            "description": "Azure Firewall threat intelligence - known malicious IPs",
            "use_cases": ["Malicious IP detection", "Threat intelligence", "Blocked attacks"]
        },
        "AZFWIdpsSignature": {
            "category": "Threat Detection",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Azure Firewall IDPS signatures - intrusion detection",
            "use_cases": ["Intrusion detection", "Attack signatures", "Anomaly detection"]
        },
        
        # Application Security
        "AppServiceHTTPLogs": {
            "category": "Application Security",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "App Service HTTP logs - web requests, responses",
            "use_cases": ["Web application attacks", "API security", "Traffic analysis"]
        },
        "AppServiceAppLogs": {
            "category": "Application Security",
            "priority": LogTablePriority.MEDIUM,
            "security_value": 6,
            "description": "App Service application logs - application errors, traces",
            "use_cases": ["Application errors", "Debugging", "Error analysis"]
        },
        "AppServiceAuditLogs": {
            "category": "Application Security",
            "priority": LogTablePriority.HIGH,
            "security_value": 7,
            "description": "App Service audit logs - administrative actions",
            "use_cases": ["Configuration changes", "Access control", "Audit trail"]
        },
        
        # Storage Security
        "StorageBlobLogs": {
            "category": "Storage Security",
            "priority": LogTablePriority.HIGH,
            "security_value": 7,
            "description": "Blob storage access logs - file access, operations",
            "use_cases": ["Data access", "Unauthorized access", "Data exfiltration"]
        },
        "StorageFileLogs": {
            "category": "Storage Security",
            "priority": LogTablePriority.MEDIUM,
            "security_value": 6,
            "description": "File storage access logs",
            "use_cases": ["File access", "Access patterns"]
        },
        
        # Database Security
        "SQLSecurityAuditEvents": {
            "category": "Database Security",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 9,
            "description": "SQL database security audit - authentication, authorization, data access",
            "use_cases": ["SQL injection", "Unauthorized access", "Data breaches"]
        },
        "SQLRequests": {
            "category": "Database Security",
            "priority": LogTablePriority.HIGH,
            "security_value": 7,
            "description": "SQL query logs - query patterns, performance",
            "use_cases": ["Query analysis", "Performance", "Anomaly detection"]
        },
        
        # Activity & Compliance
        "AzureActivity": {
            "category": "Activity Monitoring",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Azure resource activity - resource changes, operations",
            "use_cases": ["Resource changes", "Compliance", "Audit trail"]
        },
        "AADRiskEvents": {
            "category": "Threat Detection",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Azure AD risk events - risky sign-ins, compromised accounts",
            "use_cases": ["Account compromise", "Risk assessment", "Threat detection"]
        },
        
        # DNS Security
        "AZFWDnsQuery": {
            "category": "Network Security",
            "priority": LogTablePriority.MEDIUM,
            "security_value": 6,
            "description": "Azure Firewall DNS queries - DNS resolution",
            "use_cases": ["DNS analysis", "Malicious domains", "Traffic analysis"]
        },
        
        # Flow & Tracing
        "AZFWFlowTrace": {
            "category": "Network Security",
            "priority": LogTablePriority.MEDIUM,
            "security_value": 6,
            "description": "Azure Firewall flow traces - packet flow analysis",
            "use_cases": ["Traffic analysis", "Debugging", "Flow analysis"]
        },
        
        # Front Door (if used)
        "FrontDoorAccessLog": {
            "category": "Network Security",
            "priority": LogTablePriority.HIGH,
            "security_value": 8,
            "description": "Front Door access logs - CDN requests",
            "use_cases": ["CDN attacks", "Traffic analysis", "Performance"]
        },
        "FrontDoorWebApplicationFirewallLog": {
            "category": "Network Security",
            "priority": LogTablePriority.CRITICAL,
            "security_value": 9,
            "description": "Front Door WAF logs - blocked attacks",
            "use_cases": ["WAF attacks", "Attack detection", "Threat intelligence"]
        }
    }
    
    def __init__(self):
        self.discovered_tables: Dict[str, LogTableInfo] = {}
    
    def get_list_all_tables_query(self) -> str:
        """Get KQL query to list all available tables."""
        return """
        // List all available tables in the workspace
        union *
        | getschema
        | distinct TableName
        | order by TableName asc
        """
    
    def get_table_schema_query(self, table_name: str) -> str:
        """Get KQL query to get table schema."""
        return f"""
        // Get schema for {table_name}
        {table_name}
        | getschema
        | project ColumnName, ColumnType
        | order by ColumnName asc
        """
    
    def get_table_sample_query(self, table_name: str, row_count: int = 10) -> str:
        """Get KQL query to sample table data."""
        return f"""
        // Sample {row_count} rows from {table_name}
        {table_name}
        | take {row_count}
        | order by TimeGenerated desc
        """
    
    def get_table_stats_query(self, table_name: str, time_range_days: int = 7) -> str:
        """Get KQL query to get table statistics."""
        return f"""
        // Statistics for {table_name}
        {table_name}
        | where TimeGenerated > ago({time_range_days}d)
        | summarize 
            TotalRows = count(),
            UniqueIPs = dcount(ClientIP),
            UniqueUsers = dcount(UserPrincipalName),
            EarliestTime = min(TimeGenerated),
            LatestTime = max(TimeGenerated)
        """
    
    def prioritize_table(self, table_name: str) -> LogTableInfo:
        """Prioritize a table based on known security value."""
        # Check if we know about this table
        if table_name in self.KNOWN_SECURITY_TABLES:
            info = self.KNOWN_SECURITY_TABLES[table_name]
            return LogTableInfo(
                name=table_name,
                category=info["category"],
                priority=info["priority"],
                security_value=info["security_value"],
                description=info["description"],
                sample_query=self.get_table_sample_query(table_name),
                expected_columns=self._get_expected_columns(table_name),
                use_cases=info["use_cases"]
            )
        
        # Unknown table - try to infer priority
        priority = self._infer_priority(table_name)
        return LogTableInfo(
            name=table_name,
            category="Unknown",
            priority=priority,
            security_value=self._infer_security_value(table_name),
            description=f"Unknown table: {table_name}",
            sample_query=self.get_table_sample_query(table_name),
            expected_columns=[],
            use_cases=[]
        )
    
    def _infer_priority(self, table_name: str) -> LogTablePriority:
        """Infer priority from table name."""
        name_lower = table_name.lower()
        
        # Critical keywords
        if any(kw in name_lower for kw in ["security", "audit", "firewall", "waf", "signin", "alert"]):
            return LogTablePriority.CRITICAL
        
        # High keywords
        if any(kw in name_lower for kw in ["access", "network", "application", "sql", "storage"]):
            return LogTablePriority.HIGH
        
        # Medium keywords
        if any(kw in name_lower for kw in ["log", "event", "activity", "trace", "flow"]):
            return LogTablePriority.MEDIUM
        
        return LogTablePriority.LOW
    
    def _infer_security_value(self, table_name: str) -> int:
        """Infer security value from table name."""
        priority = self._infer_priority(table_name)
        
        if priority == LogTablePriority.CRITICAL:
            return 9
        elif priority == LogTablePriority.HIGH:
            return 7
        elif priority == LogTablePriority.MEDIUM:
            return 5
        else:
            return 3
    
    def _get_expected_columns(self, table_name: str) -> List[str]:
        """Get expected columns for known tables."""
        # Common columns for all tables
        common = ["TimeGenerated", "ResourceId", "OperationName", "Category"]
        
        # Table-specific columns
        specific = {
            "SigninLogs": ["UserPrincipalName", "AppDisplayName", "IPAddress", "ResultType", "ResultDescription"],
            "AuditLogs": ["TargetResources", "InitiatedBy", "Result", "ActivityDisplayName"],
            "SecurityAlert": ["AlertName", "Severity", "Description", "CompromisedEntity"],
            "ApplicationGatewayFirewallLog": ["clientIP", "requestUri", "ruleId", "ruleGroup", "action", "message"],
            "ApplicationGatewayAccessLog": ["clientIP", "requestUri", "httpMethod", "responseCode", "timeTaken"],
            "AZFWThreatIntel": ["SourceIP", "DestinationIP", "ThreatID", "Description"],
            "SQLSecurityAuditEvents": ["server_principal_name", "database_name", "statement", "succeeded"]
        }
        
        if table_name in specific:
            return common + specific[table_name]
        
        return common
    
    def prioritize_tables(self, table_names: List[str]) -> List[LogTableInfo]:
        """Prioritize a list of tables."""
        prioritized = []
        
        for table_name in table_names:
            info = self.prioritize_table(table_name)
            prioritized.append(info)
        
        # Sort by priority and security value
        prioritized.sort(
            key=lambda x: (
                {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "SKIP": 4}[x.priority.value],
                -x.security_value
            )
        )
        
        return prioritized
    
    def generate_discovery_report(self, table_infos: List[LogTableInfo]) -> str:
        """Generate a discovery report."""
        report = []
        report.append("=" * 80)
        report.append("Azure Log Analytics Discovery Report")
        report.append("=" * 80)
        report.append("")
        
        # Summary
        by_priority = {}
        for info in table_infos:
            priority = info.priority.value
            if priority not in by_priority:
                by_priority[priority] = []
            by_priority[priority].append(info)
        
        report.append("Summary by Priority:")
        report.append("-" * 80)
        for priority in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SKIP"]:
            if priority in by_priority:
                count = len(by_priority[priority])
                report.append(f"  {priority}: {count} tables")
        report.append("")
        
        # Detailed list
        report.append("Prioritized Tables:")
        report.append("-" * 80)
        
        for info in table_infos:
            if info.priority == LogTablePriority.SKIP:
                continue
            
            report.append(f"\n{info.name}")
            report.append(f"  Priority: {info.priority.value}")
            report.append(f"  Security Value: {info.security_value}/10")
            report.append(f"  Category: {info.category}")
            report.append(f"  Description: {info.description}")
            if info.use_cases:
                report.append(f"  Use Cases: {', '.join(info.use_cases)}")
        
        return "\n".join(report)
    
    def generate_export_queries(self, table_infos: List[LogTableInfo], 
                               time_range_days: int = 7,
                               max_rows_per_table: int = 1000) -> Dict[str, str]:
        """Generate export queries for prioritized tables."""
        queries = {}
        
        for info in table_infos:
            if info.priority == LogTablePriority.SKIP:
                continue
            
            query = f"""
            // Export {info.name} - {info.description}
            {info.name}
            | where TimeGenerated > ago({time_range_days}d)
            | take {max_rows_per_table}
            | order by TimeGenerated desc
            """
            
            queries[info.name] = query
        
        return queries


if __name__ == "__main__":
    discovery = LogAnalyticsDiscovery()
    
    print("=" * 80)
    print("Azure Log Analytics Discovery System")
    print("=" * 80)
    print("\n1. Query to list all tables:")
    print(discovery.get_list_all_tables_query())
    
    print("\n2. Example: Prioritize known security tables:")
    known_tables = list(discovery.KNOWN_SECURITY_TABLES.keys())[:10]
    prioritized = discovery.prioritize_tables(known_tables)
    
    for info in prioritized[:5]:
        print(f"\n{info.name}: {info.priority.value} (Security Value: {info.security_value}/10)")
    
    print("\n3. Generate discovery report:")
    report = discovery.generate_discovery_report(prioritized)
    print(report[:500] + "...")



