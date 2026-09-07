"""LLM Performance Metrics & Observability System.

Tracks:
- Response times
- Token usage
- Cost tracking
- Error rates
- Quality metrics
- SLO compliance
"""

import time
import json
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from threading import Lock

logger = logging.getLogger(__name__)


@dataclass
class LLMMetric:
    """Single LLM operation metric."""
    timestamp: str
    operation: str  # 'generate_text', 'generate_with_rag', 'query'
    model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    latency_ms: float
    cost_usd: float
    success: bool
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    quality_score: Optional[float] = None
    user_id: Optional[str] = None
    request_id: Optional[str] = None


class LLMMetricsCollector:
    """Collects and aggregates LLM metrics."""
    
    def __init__(self, max_history: int = 10000):
        self.metrics: deque = deque(maxlen=max_history)
        self.lock = Lock()
        self.aggregates = defaultdict(lambda: {
            "total_requests": 0,
            "successful_requests": 0,
            "failed_requests": 0,
            "total_tokens": 0,
            "total_cost": 0.0,
            "total_latency": 0.0,
            "min_latency": float('inf'),
            "max_latency": 0.0
        })
    
    def record_metric(self, metric: LLMMetric):
        """Record a metric."""
        with self.lock:
            self.metrics.append(metric)
            
            # Update aggregates
            key = f"{metric.operation}_{metric.model}"
            agg = self.aggregates[key]
            agg["total_requests"] += 1
            if metric.success:
                agg["successful_requests"] += 1
            else:
                agg["failed_requests"] += 1
            agg["total_tokens"] += metric.total_tokens
            agg["total_cost"] += metric.cost_usd
            agg["total_latency"] += metric.latency_ms
            agg["min_latency"] = min(agg["min_latency"], metric.latency_ms)
            agg["max_latency"] = max(agg["max_latency"], metric.latency_ms)
    
    def get_stats(self, operation: Optional[str] = None, 
                  model: Optional[str] = None,
                  time_window_minutes: int = 60) -> Dict[str, Any]:
        """Get aggregated statistics."""
        cutoff_time = datetime.now() - timedelta(minutes=time_window_minutes)
        
        with self.lock:
            filtered = [
                m for m in self.metrics
                if datetime.fromisoformat(m.timestamp) >= cutoff_time
                and (operation is None or m.operation == operation)
                and (model is None or m.model == model)
            ]
        
        if not filtered:
            return {
                "total_requests": 0,
                "success_rate": 0.0,
                "avg_latency_ms": 0.0,
                "p95_latency_ms": 0.0,
                "p99_latency_ms": 0.0,
                "total_tokens": 0,
                "avg_tokens_per_request": 0.0,
                "total_cost_usd": 0.0,
                "avg_cost_per_request": 0.0,
                "error_rate": 0.0
            }
        
        successful = [m for m in filtered if m.success]
        latencies = sorted([m.latency_ms for m in successful])
        
        return {
            "total_requests": len(filtered),
            "successful_requests": len(successful),
            "failed_requests": len(filtered) - len(successful),
            "success_rate": len(successful) / len(filtered) if filtered else 0.0,
            "error_rate": (len(filtered) - len(successful)) / len(filtered) if filtered else 0.0,
            "avg_latency_ms": sum(latencies) / len(latencies) if latencies else 0.0,
            "p50_latency_ms": latencies[len(latencies) // 2] if latencies else 0.0,
            "p95_latency_ms": latencies[int(len(latencies) * 0.95)] if latencies else 0.0,
            "p99_latency_ms": latencies[int(len(latencies) * 0.99)] if latencies else 0.0,
            "min_latency_ms": min(latencies) if latencies else 0.0,
            "max_latency_ms": max(latencies) if latencies else 0.0,
            "total_tokens": sum(m.total_tokens for m in filtered),
            "avg_tokens_per_request": sum(m.total_tokens for m in filtered) / len(filtered) if filtered else 0.0,
            "total_cost_usd": sum(m.cost_usd for m in filtered),
            "avg_cost_per_request": sum(m.cost_usd for m in filtered) / len(filtered) if filtered else 0.0,
            "avg_quality_score": sum(m.quality_score for m in filtered if m.quality_score) / len([m for m in filtered if m.quality_score]) if any(m.quality_score for m in filtered) else None
        }


class LLMCostCalculator:
    """Calculates LLM API costs based on token usage."""
    
    # Pricing per 1M tokens (as of 2024, approximate)
    PRICING = {
        "llama3.1:8b": {
            "input": 0.0,  # Local model - no cost
            "output": 0.0
        },
        "gpt-4": {
            "input": 30.0,  # $30 per 1M input tokens
            "output": 60.0  # $60 per 1M output tokens
        },
        "gpt-3.5-turbo": {
            "input": 0.5,
            "output": 1.5
        },
        "claude-3-opus": {
            "input": 15.0,
            "output": 75.0
        }
    }
    
    @classmethod
    def calculate_cost(cls, model: str, input_tokens: int, output_tokens: int) -> float:
        """Calculate cost in USD."""
        pricing = cls.PRICING.get(model, cls.PRICING["llama3.1:8b"])
        
        input_cost = (input_tokens / 1_000_000) * pricing["input"]
        output_cost = (output_tokens / 1_000_000) * pricing["output"]
        
        return input_cost + output_cost


class LLMQualityScorer:
    """Scores LLM response quality."""
    
    @staticmethod
    def score_relevance(response: str, query: str, context: List[str]) -> float:
        """Score relevance (0-1)."""
        # Simple heuristic: check if response contains query keywords
        query_words = set(query.lower().split())
        response_words = set(response.lower().split())
        
        if not query_words:
            return 0.0
        
        overlap = len(query_words & response_words) / len(query_words)
        
        # Check context usage
        context_usage = 0.0
        if context:
            context_text = " ".join(context).lower()
            context_words = set(context_text.split())
            context_overlap = len(query_words & context_words) / len(query_words) if query_words else 0.0
            context_usage = min(1.0, context_overlap * 1.5)  # Bonus for using context
        
        return min(1.0, (overlap * 0.7 + context_usage * 0.3))
    
    @staticmethod
    def score_completeness(response: str, query: str) -> float:
        """Score completeness (0-1)."""
        # Check if response addresses the query
        question_indicators = ['what', 'how', 'why', 'when', 'where', 'who', 'which']
        query_lower = query.lower()
        
        is_question = any(indicator in query_lower for indicator in question_indicators)
        
        if is_question:
            # Check if response has sufficient length
            min_length = 50
            if len(response) < min_length:
                return 0.3
            
            # Check for answer indicators
            answer_indicators = ['because', 'due to', 'result', 'solution', 'recommendation']
            has_answer = any(indicator in response.lower() for indicator in answer_indicators)
            
            return 0.9 if has_answer else 0.6
        
        return 0.8  # Default for non-questions
    
    @staticmethod
    def score_quality(response: str, query: str, context: List[str]) -> float:
        """Overall quality score (0-1)."""
        relevance = LLMQualityScorer.score_relevance(response, query, context)
        completeness = LLMQualityScorer.score_completeness(response, query)
        
        return (relevance * 0.6 + completeness * 0.4)


# Global metrics collector
_metrics_collector = LLMMetricsCollector()


def get_metrics_collector() -> LLMMetricsCollector:
    """Get global metrics collector."""
    return _metrics_collector



