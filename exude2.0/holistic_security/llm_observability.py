"""LLM Observability System - Comprehensive Monitoring.

Features:
- Structured logging
- Performance tracking
- Error tracking
- Dependency tracking
- Health checks
- SLO monitoring
"""

import json
import logging
import time
import traceback
from typing import Dict, Any, List, Optional
from datetime import datetime
from contextlib import contextmanager
from enum import Enum

logger = logging.getLogger(__name__)


class LogLevel(Enum):
    """Log levels."""
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class StructuredLogger:
    """Structured logging for LLM operations."""
    
    def __init__(self, component: str):
        self.component = component
        self.logger = logging.getLogger(f"{__name__}.{component}")
    
    def log_operation(self, 
                     operation: str,
                     level: LogLevel,
                     message: str,
                     metadata: Optional[Dict[str, Any]] = None,
                     user_id: Optional[str] = None,
                     request_id: Optional[str] = None,
                     duration_ms: Optional[float] = None,
                     error: Optional[Exception] = None):
        """Log structured operation."""
        log_data = {
            "timestamp": datetime.now().isoformat(),
            "component": self.component,
            "operation": operation,
            "level": level.value,
            "message": message,
            "user_id": user_id,
            "request_id": request_id,
            "duration_ms": duration_ms
        }
        
        if metadata:
            log_data["metadata"] = metadata
        
        if error:
            log_data["error"] = {
                "type": type(error).__name__,
                "message": str(error),
                "traceback": traceback.format_exc()
            }
        
        # Log as JSON for structured logging
        log_message = json.dumps(log_data, default=str)
        
        if level == LogLevel.DEBUG:
            self.logger.debug(log_message)
        elif level == LogLevel.INFO:
            self.logger.info(log_message)
        elif level == LogLevel.WARNING:
            self.logger.warning(log_message)
        elif level == LogLevel.ERROR:
            self.logger.error(log_message)
        elif level == LogLevel.CRITICAL:
            self.logger.critical(log_message)
    
    @contextmanager
    def track_operation(self, operation: str, **metadata):
        """Context manager to track operation duration."""
        start_time = time.time()
        request_id = metadata.get("request_id", f"req_{int(time.time() * 1000)}")
        
        try:
            self.log_operation(
                operation=operation,
                level=LogLevel.INFO,
                message=f"Starting {operation}",
                metadata=metadata,
                request_id=request_id
            )
            
            yield request_id
            
            duration_ms = (time.time() - start_time) * 1000
            self.log_operation(
                operation=operation,
                level=LogLevel.INFO,
                message=f"Completed {operation}",
                metadata=metadata,
                request_id=request_id,
                duration_ms=duration_ms
            )
        
        except Exception as e:
            duration_ms = (time.time() - start_time) * 1000
            self.log_operation(
                operation=operation,
                level=LogLevel.ERROR,
                message=f"Failed {operation}",
                metadata=metadata,
                request_id=request_id,
                duration_ms=duration_ms,
                error=e
            )
            raise


class DependencyTracker:
    """Tracks external dependencies (APIs, databases, etc.)."""
    
    def __init__(self):
        self.dependencies: Dict[str, Dict[str, Any]] = {}
    
    def track_dependency(self, 
                        name: str,
                        dependency_type: str,
                        latency_ms: float,
                        success: bool,
                        error: Optional[Exception] = None):
        """Track dependency call."""
        if name not in self.dependencies:
            self.dependencies[name] = {
                "name": name,
                "type": dependency_type,
                "total_calls": 0,
                "successful_calls": 0,
                "failed_calls": 0,
                "total_latency_ms": 0.0,
                "avg_latency_ms": 0.0,
                "last_call": None,
                "last_error": None
            }
        
        dep = self.dependencies[name]
        dep["total_calls"] += 1
        dep["total_latency_ms"] += latency_ms
        dep["avg_latency_ms"] = dep["total_latency_ms"] / dep["total_calls"]
        dep["last_call"] = datetime.now().isoformat()
        
        if success:
            dep["successful_calls"] += 1
        else:
            dep["failed_calls"] += 1
            if error:
                dep["last_error"] = {
                    "type": type(error).__name__,
                    "message": str(error)
                }
    
    def get_dependency_health(self, name: str) -> Dict[str, Any]:
        """Get dependency health status."""
        if name not in self.dependencies:
            return {"status": "unknown", "name": name}
        
        dep = self.dependencies[name]
        success_rate = dep["successful_calls"] / dep["total_calls"] if dep["total_calls"] > 0 else 0.0
        
        if success_rate >= 0.99:
            status = "healthy"
        elif success_rate >= 0.95:
            status = "degraded"
        else:
            status = "unhealthy"
        
        return {
            "name": name,
            "type": dep["type"],
            "status": status,
            "success_rate": success_rate,
            "avg_latency_ms": dep["avg_latency_ms"],
            "total_calls": dep["total_calls"],
            "last_call": dep["last_call"],
            "last_error": dep.get("last_error")
        }
    
    def get_all_dependencies(self) -> List[Dict[str, Any]]:
        """Get all dependency health statuses."""
        return [self.get_dependency_health(name) for name in self.dependencies.keys()]


class SLOTracker:
    """Tracks Service Level Objectives."""
    
    def __init__(self):
        self.slos: Dict[str, Dict[str, Any]] = {}
    
    def define_slo(self, name: str, target: float, window_minutes: int = 60):
        """Define an SLO."""
        self.slos[name] = {
            "name": name,
            "target": target,  # e.g., 0.99 for 99% success rate
            "window_minutes": window_minutes,
            "measurements": []
        }
    
    def record_measurement(self, name: str, value: float):
        """Record SLO measurement."""
        if name not in self.slos:
            logger.warning(f"SLO {name} not defined")
            return
        
        self.slos[name]["measurements"].append({
            "timestamp": datetime.now().isoformat(),
            "value": value
        })
        
        # Keep only measurements within window
        window_start = datetime.now().timestamp() - (self.slos[name]["window_minutes"] * 60)
        self.slos[name]["measurements"] = [
            m for m in self.slos[name]["measurements"]
            if datetime.fromisoformat(m["timestamp"]).timestamp() >= window_start
        ]
    
    def get_slo_status(self, name: str) -> Dict[str, Any]:
        """Get SLO status."""
        if name not in self.slos:
            return {"status": "not_defined", "name": name}
        
        slo = self.slos[name]
        measurements = slo["measurements"]
        
        if not measurements:
            return {"status": "no_data", "name": name}
        
        # Calculate current value (e.g., success rate)
        avg_value = sum(m["value"] for m in measurements) / len(measurements)
        target = slo["target"]
        
        if avg_value >= target:
            status = "meeting"
        elif avg_value >= target * 0.95:  # Within 5% of target
            status = "at_risk"
        else:
            status = "violated"
        
        return {
            "name": name,
            "target": target,
            "current_value": avg_value,
            "status": status,
            "measurements_count": len(measurements),
            "window_minutes": slo["window_minutes"]
        }


class HealthChecker:
    """System health checker."""
    
    def __init__(self):
        self.checks: Dict[str, callable] = {}
        self.dependency_tracker = DependencyTracker()
        self.slo_tracker = SLOTracker()
    
    def register_check(self, name: str, check_func: callable):
        """Register a health check."""
        self.checks[name] = check_func
    
    def check_health(self) -> Dict[str, Any]:
        """Run all health checks."""
        results = {
            "timestamp": datetime.now().isoformat(),
            "overall_status": "healthy",
            "checks": {}
        }
        
        for name, check_func in self.checks.items():
            try:
                check_result = check_func()
                results["checks"][name] = {
                    "status": "healthy" if check_result.get("healthy", False) else "unhealthy",
                    "details": check_result
                }
                
                if not check_result.get("healthy", False):
                    results["overall_status"] = "degraded"
            
            except Exception as e:
                results["checks"][name] = {
                    "status": "error",
                    "error": str(e)
                }
                results["overall_status"] = "unhealthy"
        
        # Check dependencies
        dependencies = self.dependency_tracker.get_all_dependencies()
        results["dependencies"] = dependencies
        
        unhealthy_deps = [d for d in dependencies if d.get("status") == "unhealthy"]
        if unhealthy_deps:
            results["overall_status"] = "degraded"
        
        # Check SLOs
        slo_statuses = {}
        for slo_name in self.slo_tracker.slos.keys():
            slo_statuses[slo_name] = self.slo_tracker.get_slo_status(slo_name)
        
        results["slos"] = slo_statuses
        
        violated_slos = [s for s in slo_statuses.values() if s.get("status") == "violated"]
        if violated_slos:
            results["overall_status"] = "degraded"
        
        return results



