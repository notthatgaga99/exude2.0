"""
Metrics Aggregator
Combines all metrics into comprehensive reports
"""

from typing import Dict, List
from datetime import datetime
import logging

from metrics.agent_communication_metrics import AgentCommunicationMetrics
from metrics.detection_metrics import DetectionMetrics
from metrics.bias_metrics import BiasMetrics

logger = logging.getLogger(__name__)

class MetricsAggregator:
    """Aggregates all metrics"""
    
    def __init__(self):
        self.communication_metrics = AgentCommunicationMetrics()
        self.detection_metrics = DetectionMetrics()
        self.bias_metrics = BiasMetrics()
        self.start_time = datetime.now()
    
    def get_comprehensive_report(self) -> Dict:
        """Get comprehensive metrics report"""
        return {
            "timestamp": datetime.now().isoformat(),
            "uptime_seconds": (datetime.now() - self.start_time).total_seconds(),
            "communication": self.communication_metrics.get_metrics(),
            "detection": self.detection_metrics.get_metrics(),
            "bias": self.bias_metrics.get_metrics(),
            "overall_score": self._calculate_overall_score(),
            "recommendations": self._generate_recommendations()
        }
    
    def _calculate_overall_score(self) -> float:
        """Calculate overall system effectiveness score"""
        comm_score = self.communication_metrics._calculate_health_score()
        detection_score = self.detection_metrics.get_f1_score()
        bias_score = self.bias_metrics._calculate_bias_score(
            self.bias_metrics.detect_bias()
        )
        
        # Weighted average
        overall = (
            comm_score * 0.3 +      # Communication is important
            detection_score * 0.5 +  # Detection is most important
            bias_score * 0.2         # Bias matters for fairness
        )
        
        return overall
    
    def _generate_recommendations(self) -> List[str]:
        """Generate recommendations based on metrics"""
        recommendations = []
        
        # Communication recommendations
        comm_health = self.communication_metrics._calculate_health_score()
        if comm_health < 0.8:
            recommendations.append(
                f"Communication health is {comm_health:.1%}. "
                "Improve agent response times and reduce timeouts."
            )
        
        # Detection recommendations
        precision = self.detection_metrics.get_precision()
        recall = self.detection_metrics.get_recall()
        if precision < 0.8:
            recommendations.append(
                f"Precision is {precision:.1%}. Too many false positives. "
                "Review detection patterns."
            )
        if recall < 0.8:
            recommendations.append(
                f"Recall is {recall:.1%}. Missing vulnerabilities. "
                "Improve detection coverage."
            )
        
        # Bias recommendations
        biases = self.bias_metrics.detect_bias()
        if biases.get("language_bias", {}).get("detected"):
            recommendations.append(biases["language_bias"]["recommendation"])
        if biases.get("framework_bias", {}).get("detected"):
            recommendations.append(biases["framework_bias"]["recommendation"])
        
        if not recommendations:
            recommendations.append("System is performing well! Keep monitoring.")
        
        return recommendations
    
    def reset_all(self):
        """Reset all metrics"""
        self.communication_metrics.reset()
        self.detection_metrics.reset()
        self.bias_metrics.reset()
        self.start_time = datetime.now()
        logger.info("All metrics reset")

