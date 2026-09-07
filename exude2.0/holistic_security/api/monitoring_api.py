"""Monitoring API Endpoints for Production.

Provides:
- Health check endpoint
- Metrics endpoint
- Performance dashboard
- SLO status
"""

from fastapi import APIRouter, HTTPException
from typing import Dict, Any
import logging

from holistic_security.production_deployment import ProductionDeployment
from holistic_security.llm_metrics import get_metrics_collector

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/monitoring", tags=["monitoring"])

# Initialize deployment manager
deployment = ProductionDeployment()
metrics_collector = get_metrics_collector()


@router.get("/health")
async def health_check() -> Dict[str, Any]:
    """Health check endpoint."""
    try:
        health_status = deployment.get_health_status()
        return health_status
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/metrics")
async def get_metrics(time_window_minutes: int = 60) -> Dict[str, Any]:
    """Get performance metrics."""
    try:
        stats = metrics_collector.get_stats(time_window_minutes=time_window_minutes)
        return {
            "time_window_minutes": time_window_minutes,
            "metrics": stats
        }
    except Exception as e:
        logger.error(f"Metrics retrieval failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/dashboard")
async def get_dashboard() -> Dict[str, Any]:
    """Get metrics dashboard data."""
    try:
        dashboard = deployment.get_metrics_dashboard()
        health = deployment.get_health_status()
        slos = deployment.get_slo_status()
        
        return {
            "health": health,
            "metrics": dashboard,
            "slos": slos
        }
    except Exception as e:
        logger.error(f"Dashboard data retrieval failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/slos")
async def get_slos() -> Dict[str, Any]:
    """Get SLO status."""
    try:
        return deployment.get_slo_status()
    except Exception as e:
        logger.error(f"SLO status retrieval failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))



