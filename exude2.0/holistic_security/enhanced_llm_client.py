"""Enhanced LLM Client with Observability, Metrics, and Resilience.

Features:
- Performance metrics tracking
- Cost tracking
- Quality scoring
- Retry logic with exponential backoff
- Circuit breakers
- Timeout handling
- Structured logging
"""

import time
import logging
import uuid
from typing import Dict, Any, List, Optional, Callable
from datetime import datetime
from functools import wraps

from shared.llm.llm_client import LLMClient
from holistic_security.llm_metrics import (
    LLMMetric, LLMMetricsCollector, LLMCostCalculator, LLMQualityScorer,
    get_metrics_collector
)
from holistic_security.llm_observability import (
    StructuredLogger, DependencyTracker, LogLevel
)

logger = logging.getLogger(__name__)


class CircuitBreaker:
    """Circuit breaker pattern for LLM calls."""
    
    def __init__(self, failure_threshold: int = 5, recovery_timeout: int = 60):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.failure_count = 0
        self.last_failure_time = None
        self.state = "closed"  # closed, open, half_open
    
    def record_success(self):
        """Record successful call."""
        self.failure_count = 0
        self.state = "closed"
    
    def record_failure(self):
        """Record failed call."""
        self.failure_count += 1
        self.last_failure_time = time.time()
        
        if self.failure_count >= self.failure_threshold:
            self.state = "open"
    
    def can_proceed(self) -> bool:
        """Check if call can proceed."""
        if self.state == "closed":
            return True
        
        if self.state == "open":
            # Check if recovery timeout has passed
            if self.last_failure_time and (time.time() - self.last_failure_time) >= self.recovery_timeout:
                self.state = "half_open"
                return True
            return False
        
        # half_open state
        return True


class EnhancedLLMClient(LLMClient):
    """Enhanced LLM client with observability and resilience."""
    
    def __init__(self, config: Dict[str, Any] = None):
        super().__init__(config)
        
        self.metrics_collector = get_metrics_collector()
        self.structured_logger = StructuredLogger("llm_client")
        self.dependency_tracker = DependencyTracker()
        self.circuit_breaker = CircuitBreaker()
        
        # Token counting (simplified - would use actual tokenizer in production)
        self.avg_chars_per_token = 4  # Approximate
        
        logger.info("Enhanced LLM client initialized with observability")
    
    def _count_tokens(self, text: str) -> int:
        """Count tokens (simplified - use actual tokenizer in production)."""
        return len(text) // self.avg_chars_per_token
    
    def _calculate_cost(self, model: str, input_tokens: int, output_tokens: int) -> float:
        """Calculate API cost."""
        return LLMCostCalculator.calculate_cost(model, input_tokens, output_tokens)
    
    def _retry_with_backoff(self, func: Callable, max_retries: int = 3, 
                           initial_delay: float = 1.0) -> Any:
        """Retry function with exponential backoff."""
        for attempt in range(max_retries):
            try:
                return func()
            except Exception as e:
                if attempt == max_retries - 1:
                    raise
                
                delay = initial_delay * (2 ** attempt)
                logger.warning(f"Retry attempt {attempt + 1}/{max_retries} after {delay}s: {e}")
                time.sleep(delay)
        
        raise Exception("Max retries exceeded")
    
    def generate_text(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: Optional[float] = None,
        verbose: bool = True,
        user_id: Optional[str] = None,
        track_quality: bool = True
    ) -> str:
        """Generate text with full observability."""
        request_id = str(uuid.uuid4())
        start_time = time.time()
        
        # Check circuit breaker
        if not self.circuit_breaker.can_proceed():
            error_msg = "Circuit breaker is open - LLM service unavailable"
            self.structured_logger.log_operation(
                operation="generate_text",
                level=LogLevel.ERROR,
                message=error_msg,
                metadata={"model": self.model_name},
                request_id=request_id,
                user_id=user_id
            )
            raise Exception(error_msg)
        
        try:
            with self.structured_logger.track_operation(
                "generate_text",
                model=self.model_name,
                prompt_length=len(prompt),
                request_id=request_id,
                user_id=user_id
            ):
                # Track dependency
                dep_start = time.time()
                
                # Retry with backoff
                result = self._retry_with_backoff(
                    lambda: super().generate_text(prompt, system_prompt, temperature, verbose)
                )
                
                dep_latency = (time.time() - dep_start) * 1000
                self.dependency_tracker.track_dependency(
                    name=f"llm_{self.model_name}",
                    dependency_type="llm_api",
                    latency_ms=dep_latency,
                    success=True
                )
                
                self.circuit_breaker.record_success()
                
                # Calculate metrics
                latency_ms = (time.time() - start_time) * 1000
                input_tokens = self._count_tokens(prompt)
                output_tokens = self._count_tokens(result)
                total_tokens = input_tokens + output_tokens
                cost = self._calculate_cost(self.model_name, input_tokens, output_tokens)
                
                # Quality scoring
                quality_score = None
                if track_quality:
                    quality_score = LLMQualityScorer.score_quality(result, prompt, [])
                
                # Record metric
                metric = LLMMetric(
                    timestamp=datetime.now().isoformat(),
                    operation="generate_text",
                    model=self.model_name,
                    prompt_tokens=input_tokens,
                    completion_tokens=output_tokens,
                    total_tokens=total_tokens,
                    latency_ms=latency_ms,
                    cost_usd=cost,
                    success=True,
                    quality_score=quality_score,
                    user_id=user_id,
                    request_id=request_id
                )
                self.metrics_collector.record_metric(metric)
                
                # Log success
                self.structured_logger.log_operation(
                    operation="generate_text",
                    level=LogLevel.INFO,
                    message="Text generation successful",
                    metadata={
                        "model": self.model_name,
                        "tokens": total_tokens,
                        "latency_ms": latency_ms,
                        "cost_usd": cost,
                        "quality_score": quality_score
                    },
                    request_id=request_id,
                    user_id=user_id,
                    duration_ms=latency_ms
                )
                
                return result
        
        except Exception as e:
            latency_ms = (time.time() - start_time) * 1000
            
            # Track dependency failure
            self.dependency_tracker.track_dependency(
                name=f"llm_{self.model_name}",
                dependency_type="llm_api",
                latency_ms=latency_ms,
                success=False,
                error=e
            )
            
            self.circuit_breaker.record_failure()
            
            # Record failure metric
            metric = LLMMetric(
                timestamp=datetime.now().isoformat(),
                operation="generate_text",
                model=self.model_name,
                prompt_tokens=self._count_tokens(prompt),
                completion_tokens=0,
                total_tokens=self._count_tokens(prompt),
                latency_ms=latency_ms,
                cost_usd=0.0,
                success=False,
                error_type=type(e).__name__,
                error_message=str(e),
                user_id=user_id,
                request_id=request_id
            )
            self.metrics_collector.record_metric(metric)
            
            # Log error
            self.structured_logger.log_operation(
                operation="generate_text",
                level=LogLevel.ERROR,
                message=f"Text generation failed: {e}",
                metadata={"model": self.model_name},
                request_id=request_id,
                user_id=user_id,
                duration_ms=latency_ms,
                error=e
            )
            
            raise
    
    def generate_with_rag(
        self,
        query: str,
        context: List[str],
        system_prompt: Optional[str] = None,
        user_id: Optional[str] = None,
        track_quality: bool = True
    ) -> str:
        """Generate with RAG and full observability."""
        request_id = str(uuid.uuid4())
        start_time = time.time()
        
        try:
            with self.structured_logger.track_operation(
                "generate_with_rag",
                model=self.model_name,
                query_length=len(query),
                context_count=len(context),
                request_id=request_id,
                user_id=user_id
            ):
                # Generate with RAG
                result = super().generate_with_rag(query, context, system_prompt)
                
                # Calculate metrics
                latency_ms = (time.time() - start_time) * 1000
                input_tokens = self._count_tokens(query) + sum(self._count_tokens(c) for c in context)
                output_tokens = self._count_tokens(result)
                total_tokens = input_tokens + output_tokens
                cost = self._calculate_cost(self.model_name, input_tokens, output_tokens)
                
                # Quality scoring (with context)
                quality_score = None
                if track_quality:
                    quality_score = LLMQualityScorer.score_quality(result, query, context)
                
                # Record metric
                metric = LLMMetric(
                    timestamp=datetime.now().isoformat(),
                    operation="generate_with_rag",
                    model=self.model_name,
                    prompt_tokens=input_tokens,
                    completion_tokens=output_tokens,
                    total_tokens=total_tokens,
                    latency_ms=latency_ms,
                    cost_usd=cost,
                    success=True,
                    quality_score=quality_score,
                    user_id=user_id,
                    request_id=request_id
                )
                self.metrics_collector.record_metric(metric)
                
                # Log success
                self.structured_logger.log_operation(
                    operation="generate_with_rag",
                    level=LogLevel.INFO,
                    message="RAG generation successful",
                    metadata={
                        "model": self.model_name,
                        "tokens": total_tokens,
                        "latency_ms": latency_ms,
                        "cost_usd": cost,
                        "quality_score": quality_score,
                        "context_used": len(context)
                    },
                    request_id=request_id,
                    user_id=user_id,
                    duration_ms=latency_ms
                )
                
                return result
        
        except Exception as e:
            latency_ms = (time.time() - start_time) * 1000
            
            # Record failure
            metric = LLMMetric(
                timestamp=datetime.now().isoformat(),
                operation="generate_with_rag",
                model=self.model_name,
                prompt_tokens=self._count_tokens(query),
                completion_tokens=0,
                total_tokens=self._count_tokens(query),
                latency_ms=latency_ms,
                cost_usd=0.0,
                success=False,
                error_type=type(e).__name__,
                error_message=str(e),
                user_id=user_id,
                request_id=request_id
            )
            self.metrics_collector.record_metric(metric)
            
            # Log error
            self.structured_logger.log_operation(
                operation="generate_with_rag",
                level=LogLevel.ERROR,
                message=f"RAG generation failed: {e}",
                metadata={"model": self.model_name},
                request_id=request_id,
                user_id=user_id,
                duration_ms=latency_ms,
                error=e
            )
            
            raise
    
    def get_performance_stats(self, time_window_minutes: int = 60) -> Dict[str, Any]:
        """Get performance statistics."""
        return self.metrics_collector.get_stats(
            operation="generate_text",
            model=self.model_name,
            time_window_minutes=time_window_minutes
        )
    
    def get_health_status(self) -> Dict[str, Any]:
        """Get health status."""
        dep_health = self.dependency_tracker.get_dependency_health(f"llm_{self.model_name}")
        
        return {
            "model": self.model_name,
            "circuit_breaker": {
                "state": self.circuit_breaker.state,
                "failure_count": self.circuit_breaker.failure_count
            },
            "dependency": dep_health,
            "recent_stats": self.get_performance_stats(time_window_minutes=5)
        }



