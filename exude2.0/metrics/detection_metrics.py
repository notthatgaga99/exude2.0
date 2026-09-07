"""
Detection Effectiveness Metrics
Measures how well the system detects vulnerabilities
"""

from typing import Dict, List
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)

class DetectionMetrics:
    """Metrics for vulnerability detection effectiveness"""
    
    def __init__(self):
        self.true_positives = 0
        self.false_positives = 0
        self.false_negatives = 0
        self.true_negatives = 0
        
        self.detection_by_type: Dict[str, Dict] = defaultdict(lambda: {
            "tp": 0, "fp": 0, "fn": 0, "tn": 0
        })
    
    def record_detection(
        self,
        detected: bool,
        actual: bool,
        vuln_type: str = "unknown"
    ):
        """Record a detection result"""
        if detected and actual:
            self.true_positives += 1
            self.detection_by_type[vuln_type]["tp"] += 1
        elif detected and not actual:
            self.false_positives += 1
            self.detection_by_type[vuln_type]["fp"] += 1
        elif not detected and actual:
            self.false_negatives += 1
            self.detection_by_type[vuln_type]["fn"] += 1
        else:
            self.true_negatives += 1
            self.detection_by_type[vuln_type]["tn"] += 1
    
    def get_precision(self) -> float:
        """Calculate precision"""
        total_detected = self.true_positives + self.false_positives
        return self.true_positives / total_detected if total_detected > 0 else 0.0
    
    def get_recall(self) -> float:
        """Calculate recall"""
        total_actual = self.true_positives + self.false_negatives
        return self.true_positives / total_actual if total_actual > 0 else 0.0
    
    def get_f1_score(self) -> float:
        """Calculate F1 score"""
        precision = self.get_precision()
        recall = self.get_recall()
        return (
            2 * (precision * recall) / (precision + recall)
            if (precision + recall) > 0 else 0.0
        )
    
    def get_accuracy(self) -> float:
        """Calculate accuracy"""
        total = (
            self.true_positives + self.false_positives +
            self.false_negatives + self.true_negatives
        )
        correct = self.true_positives + self.true_negatives
        return correct / total if total > 0 else 0.0
    
    def get_metrics(self) -> Dict:
        """Get all detection metrics"""
        return {
            "precision": self.get_precision(),
            "recall": self.get_recall(),
            "f1_score": self.get_f1_score(),
            "accuracy": self.get_accuracy(),
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "by_type": {
                vuln_type: {
                    "precision": (
                        stats["tp"] / (stats["tp"] + stats["fp"])
                        if (stats["tp"] + stats["fp"]) > 0 else 0
                    ),
                    "recall": (
                        stats["tp"] / (stats["tp"] + stats["fn"])
                        if (stats["tp"] + stats["fn"]) > 0 else 0
                    ),
                    "f1": (
                        2 * (stats["tp"] / (stats["tp"] + stats["fp"]) * stats["tp"] / (stats["tp"] + stats["fn"])) /
                        (stats["tp"] / (stats["tp"] + stats["fp"]) + stats["tp"] / (stats["tp"] + stats["fn"]))
                        if (stats["tp"] + stats["fp"]) > 0 and (stats["tp"] + stats["fn"]) > 0 else 0
                    )
                }
                for vuln_type, stats in self.detection_by_type.items()
            }
        }
    
    def reset(self):
        """Reset all metrics"""
        self.true_positives = 0
        self.false_positives = 0
        self.false_negatives = 0
        self.true_negatives = 0
        self.detection_by_type.clear()
        logger.info("Detection metrics reset")


