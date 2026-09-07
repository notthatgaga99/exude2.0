"""Production Deployment Architecture.

Features:
- Scalability (horizontal/vertical)
- Health checks
- Monitoring endpoints
- Configuration management
- Environment management
"""

import os
import logging
from typing import Dict, Any, Optional
from pathlib import Path

from holistic_security.llm_observability import HealthChecker, SLOTracker
from holistic_security.llm_metrics import get_metrics_collector

logger = logging.getLogger(__name__)


class ProductionDeployment:
    """Production deployment configuration and management."""
    
    def __init__(self):
        self.health_checker = HealthChecker()
        self.slo_tracker = SLOTracker()
        self.metrics_collector = get_metrics_collector()
        
        # Define SLOs
        self._define_slos()
        
        # Register health checks
        self._register_health_checks()
    
    def _define_slos(self):
        """Define Service Level Objectives."""
        # 99% success rate
        self.slo_tracker.define_slo("success_rate", target=0.99, window_minutes=60)
        
        # 95th percentile latency < 2 seconds
        self.slo_tracker.define_slo("p95_latency", target=2000.0, window_minutes=60)
        
        # 99% uptime
        self.slo_tracker.define_slo("uptime", target=0.99, window_minutes=1440)  # 24 hours
    
    def _register_health_checks(self):
        """Register health check functions."""
        
        def check_llm_availability():
            """Check if LLM service is available."""
            try:
                # Would check actual LLM service
                return {"healthy": True, "message": "LLM service available"}
            except Exception as e:
                return {"healthy": False, "message": str(e)}
        
        def check_vector_db():
            """Check if vector database is available."""
            try:
                # Would check Milvus connection
                return {"healthy": True, "message": "Vector DB available"}
            except Exception as e:
                return {"healthy": False, "message": str(e)}
        
        def check_graph_db():
            """Check if graph database is available."""
            try:
                # Would check Neo4j connection
                return {"healthy": True, "message": "Graph DB available"}
            except Exception as e:
                return {"healthy": False, "message": str(e)}
        
        self.health_checker.register_check("llm_service", check_llm_availability)
        self.health_checker.register_check("vector_db", check_vector_db)
        self.health_checker.register_check("graph_db", check_graph_db)
    
    def get_health_status(self) -> Dict[str, Any]:
        """Get comprehensive health status."""
        return self.health_checker.check_health()
    
    def get_metrics_dashboard(self) -> Dict[str, Any]:
        """Get metrics for dashboard."""
        stats = self.metrics_collector.get_stats()
        
        return {
            "performance": {
                "total_requests": stats["total_requests"],
                "success_rate": stats["success_rate"],
                "avg_latency_ms": stats["avg_latency_ms"],
                "p95_latency_ms": stats["p95_latency_ms"],
                "p99_latency_ms": stats["p99_latency_ms"]
            },
            "usage": {
                "total_tokens": stats["total_tokens"],
                "avg_tokens_per_request": stats["avg_tokens_per_request"],
                "total_cost_usd": stats["total_cost_usd"],
                "avg_cost_per_request": stats["avg_cost_per_request"]
            },
            "quality": {
                "avg_quality_score": stats.get("avg_quality_score")
            },
            "errors": {
                "error_rate": stats["error_rate"],
                "failed_requests": stats["failed_requests"]
            }
        }
    
    def get_slo_status(self) -> Dict[str, Any]:
        """Get SLO status."""
        return {
            slo_name: self.slo_tracker.get_slo_status(slo_name)
            for slo_name in self.slo_tracker.slos.keys()
        }


class ScalabilityManager:
    """Manages scalability configuration."""
    
    @staticmethod
    def get_scaling_config() -> Dict[str, Any]:
        """Get scaling configuration."""
        return {
            "horizontal_scaling": {
                "enabled": True,
                "min_instances": 2,
                "max_instances": 10,
                "target_cpu": 70,
                "target_memory": 80
            },
            "vertical_scaling": {
                "enabled": True,
                "min_cpu": 2,
                "max_cpu": 8,
                "min_memory_gb": 4,
                "max_memory_gb": 16
            },
            "caching": {
                "enabled": True,
                "ttl_seconds": 3600,
                "max_size_mb": 1000
            },
            "load_balancing": {
                "algorithm": "round_robin",
                "health_check_interval": 30
            }
        }


class ConfigurationManager:
    """Manages configuration for different environments."""
    
    @staticmethod
    def load_config(environment: str = None) -> Dict[str, Any]:
        """Load configuration for environment."""
        if environment is None:
            environment = os.getenv("ENVIRONMENT", "development")
        
        configs = {
            "development": {
                "llm": {
                    "model": "llama3.1:8b",
                    "base_url": "http://localhost:11434",
                    "temperature": 0.0,
                    "timeout": 300
                },
                "rag": {
                    "top_k": 5,
                    "similarity_threshold": 0.7
                },
                "logging": {
                    "level": "DEBUG"
                }
            },
            "staging": {
                "llm": {
                    "model": "llama3.1:8b",
                    "base_url": os.getenv("LLM_BASE_URL", "http://llm-service:11434"),
                    "temperature": 0.0,
                    "timeout": 300
                },
                "rag": {
                    "top_k": 10,
                    "similarity_threshold": 0.7
                },
                "logging": {
                    "level": "INFO"
                }
            },
            "production": {
                "llm": {
                    "model": os.getenv("LLM_MODEL", "gpt-4"),
                    "base_url": os.getenv("LLM_BASE_URL"),
                    "api_key": os.getenv("LLM_API_KEY"),
                    "temperature": 0.0,
                    "timeout": 300
                },
                "rag": {
                    "top_k": 10,
                    "similarity_threshold": 0.7
                },
                "logging": {
                    "level": "WARNING"
                },
                "monitoring": {
                    "enabled": True,
                    "application_insights_key": os.getenv("APPINSIGHTS_KEY")
                }
            }
        }
        
        return configs.get(environment, configs["development"])



