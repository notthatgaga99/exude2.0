"""Rate limiting for API endpoints."""

import time
from collections import defaultdict
from typing import Optional
from fastapi import Request, HTTPException, status

# Simple in-memory rate limiter (for production, use Redis)
_rate_limits = defaultdict(list)
_rate_limit_config = {
    "requests_per_minute": 10,
    "requests_per_hour": 100
}


def check_rate_limit(request: Request) -> None:
    """Check if request exceeds rate limit.
    
    Args:
        request: FastAPI request object
        
    Raises:
        HTTPException: If rate limit exceeded
    """
    # Get client identifier (IP address or API key)
    client_id = request.client.host if request.client else "unknown"
    
    # Check API key if available
    api_key = request.headers.get("X-API-Key") or request.headers.get("Authorization")
    if api_key:
        client_id = f"api_key_{api_key[:8]}"  # Use first 8 chars as identifier
    
    current_time = time.time()
    
    # Clean old entries (older than 1 hour)
    _rate_limits[client_id] = [
        timestamp for timestamp in _rate_limits[client_id]
        if current_time - timestamp < 3600
    ]
    
    # Check per-minute limit
    recent_requests = [
        timestamp for timestamp in _rate_limits[client_id]
        if current_time - timestamp < 60
    ]
    
    if len(recent_requests) >= _rate_limit_config["requests_per_minute"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "Rate limit exceeded",
                "message": f"Maximum {_rate_limit_config['requests_per_minute']} requests per minute allowed",
                "retry_after": 60 - int(current_time - recent_requests[0])
            }
        )
    
    # Check per-hour limit
    if len(_rate_limits[client_id]) >= _rate_limit_config["requests_per_hour"]:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": "Rate limit exceeded",
                "message": f"Maximum {_rate_limit_config['requests_per_hour']} requests per hour allowed",
                "retry_after": 3600
            }
        )
    
    # Record this request
    _rate_limits[client_id].append(current_time)


def get_rate_limit_stats(client_id: str) -> dict:
    """Get rate limit statistics for a client.
    
    Args:
        client_id: Client identifier
        
    Returns:
        Dictionary with rate limit stats
    """
    current_time = time.time()
    
    # Clean old entries
    _rate_limits[client_id] = [
        timestamp for timestamp in _rate_limits[client_id]
        if current_time - timestamp < 3600
    ]
    
    recent_requests = [
        timestamp for timestamp in _rate_limits[client_id]
        if current_time - timestamp < 60
    ]
    
    return {
        "requests_last_minute": len(recent_requests),
        "requests_last_hour": len(_rate_limits[client_id]),
        "limit_per_minute": _rate_limit_config["requests_per_minute"],
        "limit_per_hour": _rate_limit_config["requests_per_hour"],
        "remaining_per_minute": max(0, _rate_limit_config["requests_per_minute"] - len(recent_requests)),
        "remaining_per_hour": max(0, _rate_limit_config["requests_per_hour"] - len(_rate_limits[client_id]))
    }
