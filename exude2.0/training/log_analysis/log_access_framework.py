"""Log Access and Analysis Framework - Secure log access for LLM analysis.

DESIGN: Framework for users to securely provide log access to LLM for analysis.
Includes: secure log ingestion, filtering, anonymization, and analysis.
"""

import json
import re
import hashlib
from typing import Dict, Any, List, Optional, Iterator
from pathlib import Path
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class LogAccessProvider:
    """Provides secure access to logs for LLM analysis."""
    
    def __init__(self):
        self.log_sources = {}  # source_id -> LogSource
        self.access_tokens = {}  # token -> AccessConfig
        self.anonymization_rules = {}  # source_id -> AnonymizationRules
    
    def register_log_source(self, source_id: str, source_type: str, 
                           config: Dict[str, Any]) -> str:
        """Register a log source.
        
        Args:
            source_id: Unique identifier for log source
            source_type: Type of log source (file, api, database, etc.)
            config: Configuration for log source
        
        Returns:
            Access token for this log source
        """
        source = LogSource(source_id, source_type, config)
        self.log_sources[source_id] = source
        
        # Generate access token
        token = self._generate_access_token(source_id)
        
        # Create access configuration
        access_config = AccessConfig(
            source_id=source_id,
            permissions=config.get("permissions", ["read"]),
            filters=config.get("filters", {}),
            anonymization_enabled=config.get("anonymize", True)
        )
        
        self.access_tokens[token] = access_config
        
        return token
    
    def _generate_access_token(self, source_id: str) -> str:
        """Generate secure access token."""
        raw = f"{source_id}{datetime.now().isoformat()}{hashlib.sha256(source_id.encode()).hexdigest()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]
    
    def get_logs(self, token: str, filters: Optional[Dict[str, Any]] = None) -> Iterator[Dict[str, Any]]:
        """Get logs using access token.
        
        Args:
            token: Access token
            filters: Additional filters to apply
        
        Yields:
            Log entries
        """
        if token not in self.access_tokens:
            raise ValueError("Invalid access token")
        
        access_config = self.access_tokens[token]
        source = self.log_sources[access_config.source_id]
        
        # Apply filters
        combined_filters = {**access_config.filters, **(filters or {})}
        
        # Get logs from source
        for log_entry in source.get_logs(combined_filters):
            # Apply anonymization if enabled
            if access_config.anonymization_enabled:
                log_entry = self._anonymize_log(log_entry, access_config.source_id)
            
            yield log_entry
    
    def _anonymize_log(self, log_entry: Dict[str, Any], source_id: str) -> Dict[str, Any]:
        """Anonymize sensitive data in log entry."""
        if source_id not in self.anonymization_rules:
            # Default anonymization rules
            rules = AnonymizationRules()
        else:
            rules = self.anonymization_rules[source_id]
        
        anonymized = log_entry.copy()
        
        # Anonymize IP addresses
        if "ip" in anonymized:
            anonymized["ip"] = rules.anonymize_ip(anonymized["ip"])
        
        # Anonymize email addresses
        if "email" in anonymized:
            anonymized["email"] = rules.anonymize_email(anonymized["email"])
        
        # Anonymize user IDs
        if "user_id" in anonymized:
            anonymized["user_id"] = rules.anonymize_user_id(anonymized["user_id"])
        
        # Anonymize sensitive fields
        for field in rules.sensitive_fields:
            if field in anonymized:
                anonymized[field] = "[REDACTED]"
        
        return anonymized


class LogSource:
    """Represents a log source."""
    
    def __init__(self, source_id: str, source_type: str, config: Dict[str, Any]):
        self.source_id = source_id
        self.source_type = source_type
        self.config = config
    
    def get_logs(self, filters: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """Get logs from this source."""
        if self.source_type == "file":
            yield from self._get_file_logs(filters)
        elif self.source_type == "api":
            yield from self._get_api_logs(filters)
        elif self.source_type == "database":
            yield from self._get_database_logs(filters)
        elif self.source_type == "stream":
            yield from self._get_stream_logs(filters)
    
    def _get_file_logs(self, filters: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """Get logs from file."""
        file_path = Path(self.config["path"])
        
        if not file_path.exists():
            return
        
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                log_entry = self._parse_log_line(line)
                if self._matches_filters(log_entry, filters):
                    yield log_entry
    
    def _get_api_logs(self, filters: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """Get logs from API endpoint."""
        import requests
        
        api_url = self.config["url"]
        headers = self.config.get("headers", {})
        
        response = requests.get(api_url, headers=headers, params=filters)
        for entry in response.json():
            yield entry
    
    def _get_database_logs(self, filters: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """Get logs from database."""
        # Would connect to database and query logs
        # For now, simulate
        yield {"timestamp": datetime.now().isoformat(), "message": "Simulated log"}
    
    def _get_stream_logs(self, filters: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """Get logs from stream (e.g., Kafka, RabbitMQ)."""
        # Would connect to stream and consume logs
        # For now, simulate
        yield {"timestamp": datetime.now().isoformat(), "message": "Stream log"}
    
    def _parse_log_line(self, line: str) -> Dict[str, Any]:
        """Parse log line into structured format."""
        # Simple JSON parsing (would be more sophisticated in production)
        try:
            return json.loads(line)
        except:
            # Fallback to simple format
            return {
                "timestamp": datetime.now().isoformat(),
                "message": line.strip(),
                "raw": line
            }
    
    def _matches_filters(self, log_entry: Dict[str, Any], filters: Dict[str, Any]) -> bool:
        """Check if log entry matches filters."""
        for key, value in filters.items():
            if key not in log_entry:
                return False
            if log_entry[key] != value:
                return False
        return True


class AccessConfig:
    """Configuration for log access."""
    
    def __init__(self, source_id: str, permissions: List[str], 
                 filters: Dict[str, Any], anonymization_enabled: bool):
        self.source_id = source_id
        self.permissions = permissions
        self.filters = filters
        self.anonymization_enabled = anonymization_enabled


class AnonymizationRules:
    """Rules for anonymizing sensitive data in logs."""
    
    def __init__(self):
        self.sensitive_fields = ["password", "token", "secret", "key", "ssn", "credit_card"]
        self.ip_salt = "ip_anonymization_salt"
        self.user_id_salt = "user_id_salt"
    
    def anonymize_ip(self, ip: str) -> str:
        """Anonymize IP address (keep first 3 octets)."""
        parts = ip.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.xxx"
        return "xxx.xxx.xxx.xxx"
    
    def anonymize_email(self, email: str) -> str:
        """Anonymize email address."""
        if '@' in email:
            local, domain = email.split('@', 1)
            return f"{local[0]}***@{domain}"
        return "***@***"
    
    def anonymize_user_id(self, user_id: str) -> str:
        """Anonymize user ID."""
        hash_obj = hashlib.sha256(f"{user_id}{self.user_id_salt}".encode())
        return f"user_{hash_obj.hexdigest()[:8]}"


class LogAnalyzer:
    """Analyzes logs using LLM."""
    
    def __init__(self, llm_client):
        self.llm_client = llm_client
        self.analysis_cache = {}  # query_hash -> analysis_result
    
    def analyze_logs(self, logs: List[Dict[str, Any]], query: str, 
                    analysis_type: str = "security") -> Dict[str, Any]:
        """Analyze logs using LLM.
        
        Args:
            logs: List of log entries
            query: Analysis query/question
            analysis_type: Type of analysis (security, performance, etc.)
        
        Returns:
            Analysis results
        """
        # Prepare log context
        log_context = self._prepare_log_context(logs)
        
        # Build prompt
        prompt = self._build_analysis_prompt(log_context, query, analysis_type)
        
        # Call LLM
        response = self.llm_client.generate_text(
            prompt=prompt,
            system_prompt=self._get_system_prompt(analysis_type),
            temperature=0.1,
            max_tokens=4000
        )
        
        return {
            "query": query,
            "analysis_type": analysis_type,
            "logs_analyzed": len(logs),
            "results": response,
            "timestamp": datetime.now().isoformat()
        }
    
    def _prepare_log_context(self, logs: List[Dict[str, Any]]) -> str:
        """Prepare log context for LLM."""
        # Limit to most recent/relevant logs
        recent_logs = logs[-100:]  # Last 100 entries
        
        # Format logs
        formatted_logs = []
        for log in recent_logs:
            formatted_logs.append(json.dumps(log, indent=2))
        
        return "\n\n".join(formatted_logs)
    
    def _build_analysis_prompt(self, log_context: str, query: str, 
                              analysis_type: str) -> str:
        """Build analysis prompt."""
        if analysis_type == "security":
            return f"""Analyze these logs for security issues:

{log_context}

Query: {query}

Focus on:
- Security events (failed logins, suspicious activity)
- Attack patterns
- Anomalies
- Potential breaches
- Compliance issues

Provide detailed analysis with specific log entries cited."""
        
        elif analysis_type == "performance":
            return f"""Analyze these logs for performance issues:

{log_context}

Query: {query}

Focus on:
- Slow requests
- Resource usage
- Error rates
- Bottlenecks

Provide detailed analysis."""
        
        else:
            return f"""Analyze these logs:

{log_context}

Query: {query}

Provide comprehensive analysis."""
    
    def _get_system_prompt(self, analysis_type: str) -> str:
        """Get system prompt for analysis type."""
        if analysis_type == "security":
            return """You are a security analyst expert in log analysis.
You identify security threats, attack patterns, and anomalies in logs.
You provide specific evidence from log entries with timestamps."""
        
        elif analysis_type == "performance":
            return """You are a performance analyst expert in log analysis.
You identify performance issues, bottlenecks, and optimization opportunities."""
        
        else:
            return "You are an expert log analyst."


class LogAccessAPI:
    """API for log access and analysis."""
    
    def __init__(self, log_provider: LogAccessProvider, log_analyzer: LogAnalyzer):
        self.log_provider = log_provider
        self.log_analyzer = log_analyzer
    
    def register_source(self, source_config: Dict[str, Any]) -> Dict[str, Any]:
        """Register a log source."""
        source_id = source_config["source_id"]
        source_type = source_config["source_type"]
        config = source_config.get("config", {})
        
        token = self.log_provider.register_log_source(source_id, source_type, config)
        
        return {
            "source_id": source_id,
            "access_token": token,
            "status": "registered"
        }
    
    def analyze_logs(self, token: str, query: str, 
                    analysis_type: str = "security",
                    filters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Analyze logs using LLM."""
        # Get logs
        logs = list(self.log_provider.get_logs(token, filters))
        
        # Analyze
        results = self.log_analyzer.analyze_logs(logs, query, analysis_type)
        
        return results

