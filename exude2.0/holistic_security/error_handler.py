"""Error Handling & Resilience - Graceful degradation."""

import logging
import time
from typing import Callable, Any, Optional, TypeVar, List
from functools import wraps
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

T = TypeVar('T')


class ErrorHandler:
    """Handles errors gracefully with retry and fallback."""
    
    def __init__(self, max_retries: int = 3, backoff_factor: float = 2.0):
        """Initialize error handler.
        
        Args:
            max_retries: Maximum number of retries
            backoff_factor: Exponential backoff factor
        """
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
    
    def retry_with_backoff(self, func: Callable[[], T], *args, **kwargs) -> Optional[T]:
        """Retry function with exponential backoff.
        
        Args:
            func: Function to retry
            *args: Function arguments
            **kwargs: Function keyword arguments
        
        Returns:
            Function result or None if all retries failed
        """
        last_exception = None
        
        for attempt in range(self.max_retries):
            try:
                return func(*args, **kwargs)
            except Exception as e:
                last_exception = e
                if attempt < self.max_retries - 1:
                    wait_time = self.backoff_factor ** attempt
                    logger.warning(
                        f"Attempt {attempt + 1} failed: {e}. "
                        f"Retrying in {wait_time}s..."
                    )
                    time.sleep(wait_time)
                else:
                    logger.error(f"All {self.max_retries} attempts failed: {e}")
        
        return None
    
    def safe_execute(self, func: Callable[[], T], default: T = None, *args, **kwargs) -> T:
        """Execute function safely with default fallback.
        
        Args:
            func: Function to execute
            default: Default value if function fails
            *args: Function arguments
            **kwargs: Function keyword arguments
        
        Returns:
            Function result or default
        """
        try:
            return func(*args, **kwargs)
        except Exception as e:
            logger.error(f"Error executing function: {e}")
            return default


def retry_on_failure(max_retries: int = 3, backoff_factor: float = 2.0):
    """Decorator for retry on failure.
    
    Args:
        max_retries: Maximum number of retries
        backoff_factor: Exponential backoff factor
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            handler = ErrorHandler(max_retries, backoff_factor)
            return handler.retry_with_backoff(func, *args, **kwargs)
        return wrapper
    return decorator


def safe_execute(default: Any = None):
    """Decorator for safe execution with default fallback.
    
    Args:
        default: Default value if function fails
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            handler = ErrorHandler()
            return handler.safe_execute(func, default, *args, **kwargs)
        return wrapper
    return decorator


class CircuitBreaker:
    """Circuit breaker pattern for resilience."""
    
    def __init__(self, failure_threshold: int = 5, timeout: int = 60):
        """Initialize circuit breaker.
        
        Args:
            failure_threshold: Number of failures before opening circuit
            timeout: Time in seconds before trying again
        """
        self.failure_threshold = failure_threshold
        self.timeout = timeout
        self.failures = 0
        self.last_failure_time = None
        self.state = "closed"  # closed, open, half-open
    
    def call(self, func: Callable[[], T], *args, **kwargs) -> Optional[T]:
        """Call function through circuit breaker.
        
        Args:
            func: Function to call
            *args: Function arguments
            **kwargs: Function keyword arguments
        
        Returns:
            Function result or None if circuit is open
        """
        # Check if circuit should be closed again
        if self.state == "open":
            if self.last_failure_time:
                elapsed = (datetime.now() - self.last_failure_time).total_seconds()
                if elapsed >= self.timeout:
                    self.state = "half-open"
                    logger.info("Circuit breaker: Moving to half-open state")
                else:
                    logger.warning("Circuit breaker: Circuit is open")
                    return None
        
        # Try to execute
        try:
            result = func(*args, **kwargs)
            
            # Success - reset failures
            if self.state == "half-open":
                self.state = "closed"
                logger.info("Circuit breaker: Moving to closed state")
            
            self.failures = 0
            return result
            
        except Exception as e:
            self.failures += 1
            self.last_failure_time = datetime.now()
            
            if self.failures >= self.failure_threshold:
                self.state = "open"
                logger.error(
                    f"Circuit breaker: Opening circuit after {self.failures} failures"
                )
            
            raise


class GracefulDegradation:
    """Implements graceful degradation pattern."""
    
    def __init__(self):
        """Initialize graceful degradation."""
        self.fallbacks = {}
    
    def register_fallback(self, service: str, fallback_func: Callable):
        """Register fallback function for a service.
        
        Args:
            service: Service name
            fallback_func: Fallback function
        """
        self.fallbacks[service] = fallback_func
    
    def execute_with_fallback(self, service: str, primary_func: Callable, *args, **kwargs):
        """Execute primary function with fallback.
        
        Args:
            service: Service name
            primary_func: Primary function
            *args: Function arguments
            **kwargs: Function keyword arguments
        
        Returns:
            Result from primary or fallback function
        """
        try:
            return primary_func(*args, **kwargs)
        except Exception as e:
            logger.warning(f"Primary function failed for {service}: {e}. Using fallback.")
            fallback = self.fallbacks.get(service)
            if fallback:
                return fallback(*args, **kwargs)
            else:
                raise



