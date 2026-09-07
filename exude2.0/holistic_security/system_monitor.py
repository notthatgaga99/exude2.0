"""System Monitoring and Observability."""

import logging
import time
from typing import Dict, Any, List, Optional
from datetime import datetime
from collections import defaultdict
import threading

logger = logging.getLogger(__name__)


class SystemMonitor:
    """System monitoring and observability."""
    
    def __init__(self):
        """Initialize system monitor."""
        self.metrics = defaultdict(list)
        self.errors = []
        self.health_status = {}
        self.lock = threading.Lock()
    
    def track_metric(self, metric_name: str, value: float, 
                    tags: Dict[str, str] = None):
        """Track performance metric.
        
        Args:
            metric_name: Name of metric
            value: Metric value
            tags: Optional tags
        """
        with self.lock:
            metric_entry = {
                "timestamp": datetime.now().isoformat(),
                "value": value,
                "tags": tags or {}
            }
            self.metrics[metric_name].append(metric_entry)
            
            # Keep only last 1000 entries per metric
            if len(self.metrics[metric_name]) > 1000:
                self.metrics[metric_name] = self.metrics[metric_name][-1000:]
    
    def log_error(self, error: Exception, context: Dict[str, Any] = None):
        """Log error.
        
        Args:
            error: Exception object
            context: Additional context
        """
        error_entry = {
            "timestamp": datetime.now().isoformat(),
            "error_type": type(error).__name__,
            "error_message": str(error),
            "context": context or {},
            "traceback": self._get_traceback(error)
        }
        
        with self.lock:
            self.errors.append(error_entry)
            
            # Keep only last 1000 errors
            if len(self.errors) > 1000:
                self.errors = self.errors[-1000:]
        
        logger.error(f"Error logged: {error}")
    
    def health_check(self) -> Dict[str, Any]:
        """System health check.
        
        Returns:
            Health status dictionary
        """
        health = {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "components": {}
        }
        
        # Check each component
        components = [
            "llm_service",
            "vector_store",
            "graph_store",
            "cve_client",
            "log_accessor"
        ]
        
        for component in components:
            component_health = self._check_component_health(component)
            health["components"][component] = component_health
            
            if component_health["status"] != "healthy":
                health["status"] = "degraded"
        
        self.health_status = health
        return health
    
    def _check_component_health(self, component: str) -> Dict[str, Any]:
        """Check health of specific component."""
        # Placeholder - implement actual health checks
        return {
            "status": "healthy",
            "response_time": 0.0,
            "last_check": datetime.now().isoformat()
        }
    
    def alert(self, severity: str, message: str, component: str = None):
        """Alert on issues.
        
        Args:
            severity: Alert severity (critical, high, medium, low)
            message: Alert message
            component: Component name
        """
        alert_entry = {
            "timestamp": datetime.now().isoformat(),
            "severity": severity,
            "message": message,
            "component": component
        }
        
        logger.warning(f"ALERT [{severity}]: {message}")
        
        # TODO: Send to alerting system (email, Slack, etc.)
    
    def get_metrics(self, metric_name: str = None, 
                   start_time: datetime = None,
                   end_time: datetime = None) -> Dict[str, List[Dict]]:
        """Get metrics.
        
        Args:
            metric_name: Specific metric name (None for all)
            start_time: Start time filter
            end_time: End time filter
        
        Returns:
            Dictionary of metrics
        """
        with self.lock:
            if metric_name:
                metrics = {metric_name: self.metrics.get(metric_name, [])}
            else:
                metrics = dict(self.metrics)
        
        # Apply time filters
        if start_time or end_time:
            filtered_metrics = {}
            for name, values in metrics.items():
                filtered = values
                if start_time:
                    filtered = [v for v in filtered 
                               if datetime.fromisoformat(v["timestamp"]) >= start_time]
                if end_time:
                    filtered = [v for v in filtered 
                               if datetime.fromisoformat(v["timestamp"]) <= end_time]
                filtered_metrics[name] = filtered
            return filtered_metrics
        
        return metrics
    
    def get_error_summary(self, hours: int = 24) -> Dict[str, Any]:
        """Get error summary.
        
        Args:
            hours: Hours to look back
        
        Returns:
            Error summary
        """
        cutoff = datetime.now().timestamp() - (hours * 3600)
        
        with self.lock:
            recent_errors = [
                e for e in self.errors
                if datetime.fromisoformat(e["timestamp"]).timestamp() > cutoff
            ]
        
        error_types = defaultdict(int)
        for error in recent_errors:
            error_types[error["error_type"]] += 1
        
        return {
            "total_errors": len(recent_errors),
            "error_types": dict(error_types),
            "recent_errors": recent_errors[-10:]  # Last 10 errors
        }
    
    def _get_traceback(self, error: Exception) -> str:
        """Get traceback from exception."""
        import traceback
        return traceback.format_exc()


class PerformanceTracker:
    """Track performance of operations."""
    
    def __init__(self, monitor: SystemMonitor):
        """Initialize performance tracker.
        
        Args:
            monitor: System monitor instance
        """
        self.monitor = monitor
    
    def track_operation(self, operation_name: str):
        """Context manager to track operation performance."""
        return OperationTracker(operation_name, self.monitor)


class OperationTracker:
    """Track single operation."""
    
    def __init__(self, operation_name: str, monitor: SystemMonitor):
        """Initialize operation tracker.
        
        Args:
            operation_name: Name of operation
            monitor: System monitor instance
        """
        self.operation_name = operation_name
        self.monitor = monitor
        self.start_time = None
    
    def __enter__(self):
        """Start tracking."""
        self.start_time = time.time()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """End tracking."""
        duration = time.time() - self.start_time
        
        # Track metric
        self.monitor.track_metric(
            f"{self.operation_name}_duration",
            duration,
            tags={"operation": self.operation_name}
        )
        
        # Track success/failure
        status = "success" if exc_type is None else "failure"
        self.monitor.track_metric(
            f"{self.operation_name}_status",
            1 if status == "success" else 0,
            tags={"operation": self.operation_name, "status": status}
        )
        
        # Log error if failed
        if exc_type is not None:
            self.monitor.log_error(exc_val, {
                "operation": self.operation_name,
                "duration": duration
            })



