"""Comprehensive Audit Logging for Security System."""

import logging
from typing import Dict, Any, Optional
from datetime import datetime
import json

logger = logging.getLogger(__name__)


class AuditLogger:
    """Comprehensive audit logging."""
    
    def __init__(self, storage_backend=None):
        """Initialize audit logger.
        
        Args:
            storage_backend: Storage backend (database, file, etc.)
        """
        self.storage = storage_backend
        self.audit_logs = []  # In-memory for now
    
    def log_access(self, user: str, resource: str, action: str, 
                   result: str = "success", metadata: Dict = None):
        """Log data access.
        
        Args:
            user: User identifier
            resource: Resource accessed
            action: Action performed (read, write, delete)
            result: Result (success, failure, denied)
            metadata: Additional metadata
        """
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "access",
            "user": user,
            "resource": resource,
            "action": action,
            "result": result,
            "metadata": metadata or {},
            "ip_address": metadata.get("ip_address") if metadata else None
        }
        
        self._store_log(log_entry)
        logger.info(f"Access logged: {user} {action} {resource} - {result}")
    
    def log_query(self, user: str, query: str, results_count: int,
                  query_type: str = "security_query", metadata: Dict = None):
        """Log queries and results.
        
        Args:
            user: User identifier
            query: Query string
            results_count: Number of results
            query_type: Type of query
            metadata: Additional metadata
        """
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "query",
            "user": user,
            "query": query[:500],  # Limit length
            "query_type": query_type,
            "results_count": results_count,
            "metadata": metadata or {}
        }
        
        self._store_log(log_entry)
        logger.info(f"Query logged: {user} - {query_type} - {results_count} results")
    
    def log_action(self, user: str, action: str, resource: str,
                   result: str = "success", metadata: Dict = None):
        """Log security actions.
        
        Args:
            user: User identifier
            action: Action performed
            resource: Resource affected
            result: Result (success, failure)
            metadata: Additional metadata
        """
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "action",
            "user": user,
            "action": action,
            "resource": resource,
            "result": result,
            "metadata": metadata or {}
        }
        
        self._store_log(log_entry)
        logger.info(f"Action logged: {user} {action} {resource} - {result}")
    
    def log_security_event(self, event_type: str, severity: str,
                          description: str, metadata: Dict = None):
        """Log security events.
        
        Args:
            event_type: Type of security event
            severity: Severity (critical, high, medium, low)
            description: Event description
            metadata: Additional metadata
        """
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "security_event",
            "security_event_type": event_type,
            "severity": severity,
            "description": description,
            "metadata": metadata or {}
        }
        
        self._store_log(log_entry)
        logger.warning(f"Security event: {event_type} - {severity} - {description}")
    
    def log_configuration_change(self, user: str, config_key: str,
                                old_value: Any, new_value: Any):
        """Log configuration changes.
        
        Args:
            user: User who made change
            config_key: Configuration key
            old_value: Old value
            new_value: New value
        """
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": "configuration_change",
            "user": user,
            "config_key": config_key,
            "old_value": str(old_value)[:500],
            "new_value": str(new_value)[:500]
        }
        
        self._store_log(log_entry)
        logger.info(f"Config change: {user} changed {config_key}")
    
    def _store_log(self, log_entry: Dict[str, Any]):
        """Store audit log entry."""
        # Store in-memory (replace with persistent storage)
        self.audit_logs.append(log_entry)
        
        # Also store in backend if available
        if self.storage:
            try:
                self.storage.store_audit_log(log_entry)
            except Exception as e:
                logger.error(f"Failed to store audit log: {e}")
    
    def get_audit_logs(self, user: str = None, start_time: datetime = None,
                       end_time: datetime = None, event_type: str = None) -> List[Dict]:
        """Retrieve audit logs.
        
        Args:
            user: Filter by user
            start_time: Start time filter
            end_time: End time filter
            event_type: Filter by event type
        
        Returns:
            List of audit log entries
        """
        logs = self.audit_logs
        
        # Apply filters
        if user:
            logs = [log for log in logs if log.get("user") == user]
        
        if start_time:
            logs = [log for log in logs 
                   if datetime.fromisoformat(log["timestamp"]) >= start_time]
        
        if end_time:
            logs = [log for log in logs 
                   if datetime.fromisoformat(log["timestamp"]) <= end_time]
        
        if event_type:
            logs = [log for log in logs if log.get("event_type") == event_type]
        
        return logs
    
    def export_audit_logs(self, format: str = "json") -> str:
        """Export audit logs.
        
        Args:
            format: Export format (json, csv)
        
        Returns:
            Exported audit logs
        """
        if format == "json":
            return json.dumps(self.audit_logs, indent=2)
        elif format == "csv":
            # Convert to CSV
            import csv
            import io
            
            output = io.StringIO()
            if self.audit_logs:
                writer = csv.DictWriter(output, fieldnames=self.audit_logs[0].keys())
                writer.writeheader()
                writer.writerows(self.audit_logs)
            
            return output.getvalue()
        
        return ""



