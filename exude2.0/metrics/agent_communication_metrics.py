"""
Agent Communication Metrics
Tracks effectiveness of cross-agent communication
"""

from typing import Dict, List
from datetime import datetime
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)

class AgentCommunicationMetrics:
    """Metrics for cross-agent communication"""
    
    def __init__(self):
        self.message_counts: Dict[str, int] = defaultdict(int)
        self.response_times: List[float] = []
        self.timeout_count = 0
        self.acknowledgment_count = 0
        self.total_messages = 0
        self.clarification_count = 0
        self.error_count = 0
        self.start_time = datetime.now()
    
    def record_message(self, from_agent: str, to_agent: str):
        """Record a message sent"""
        key = f"{from_agent}->{to_agent}"
        self.message_counts[key] += 1
        self.total_messages += 1
    
    def record_response_time(self, time_seconds: float):
        """Record response time"""
        self.response_times.append(time_seconds)
        logger.debug(f"Response time recorded: {time_seconds:.2f}s")
    
    def record_timeout(self):
        """Record a timeout"""
        self.timeout_count += 1
        logger.warning("Communication timeout recorded")
    
    def record_acknowledgment(self, acknowledged: bool = True):
        """Record acknowledgment"""
        if acknowledged:
            self.acknowledgment_count += 1
    
    def record_clarification(self):
        """Record clarification request"""
        self.clarification_count += 1
        logger.debug("Clarification request recorded")
    
    def record_error(self):
        """Record communication error"""
        self.error_count += 1
        logger.error("Communication error recorded")
    
    def get_metrics(self) -> Dict:
        """Get all communication metrics"""
        avg_response_time = (
            sum(self.response_times) / len(self.response_times)
            if self.response_times else 0
        )
        
        acknowledgment_rate = (
            self.acknowledgment_count / self.total_messages
            if self.total_messages > 0 else 0.0
        )
        
        timeout_rate = (
            self.timeout_count / self.total_messages
            if self.total_messages > 0 else 0.0
        )
        
        error_rate = (
            self.error_count / self.total_messages
            if self.total_messages > 0 else 0.0
        )
        
        return {
            "total_messages": self.total_messages,
            "message_distribution": dict(self.message_counts),
            "average_response_time": avg_response_time,
            "min_response_time": min(self.response_times) if self.response_times else 0,
            "max_response_time": max(self.response_times) if self.response_times else 0,
            "timeout_count": self.timeout_count,
            "timeout_rate": timeout_rate,
            "acknowledgment_count": self.acknowledgment_count,
            "acknowledgment_rate": acknowledgment_rate,
            "clarification_count": self.clarification_count,
            "error_count": self.error_count,
            "error_rate": error_rate,
            "communication_health_score": self._calculate_health_score(),
            "uptime_seconds": (datetime.now() - self.start_time).total_seconds()
        }
    
    def _calculate_health_score(self) -> float:
        """Calculate overall communication health score (0-1)"""
        if self.total_messages == 0:
            return 1.0
        
        score = 1.0
        
        # Penalize timeouts (up to -0.3)
        timeout_penalty = min(self.timeout_count / max(self.total_messages, 1) * 3, 0.3)
        score -= timeout_penalty
        
        # Penalize errors (up to -0.3)
        error_penalty = min(self.error_count / max(self.total_messages, 1) * 3, 0.3)
        score -= error_penalty
        
        # Reward acknowledgments (up to +0.2)
        ack_bonus = min(self.acknowledgment_count / max(self.total_messages, 1) * 2, 0.2)
        score += ack_bonus
        
        # Penalize slow responses (if avg > 10s, up to -0.2)
        if self.response_times:
            avg_time = sum(self.response_times) / len(self.response_times)
            if avg_time > 10:
                time_penalty = min((avg_time - 10) / 50, 0.2)
                score -= time_penalty
        
        return max(0.0, min(1.0, score))
    
    def reset(self):
        """Reset all metrics"""
        self.message_counts.clear()
        self.response_times.clear()
        self.timeout_count = 0
        self.acknowledgment_count = 0
        self.total_messages = 0
        self.clarification_count = 0
        self.error_count = 0
        self.start_time = datetime.now()
        logger.info("Communication metrics reset")


