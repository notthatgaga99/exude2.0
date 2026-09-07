"""
Bias Detection Metrics
Detects and measures bias in security analysis
"""

from typing import Dict, List
from collections import defaultdict, Counter
import logging

logger = logging.getLogger(__name__)

class BiasMetrics:
    """Metrics for detecting and measuring bias"""
    
    def __init__(self):
        self.language_bias: Dict[str, int] = defaultdict(int)
        self.framework_bias: Dict[str, int] = defaultdict(int)
        self.vulnerability_type_bias: Dict[str, int] = defaultdict(int)
        self.severity_bias: Dict[str, int] = defaultdict(int)
        
        self.false_positive_patterns: List[Dict] = []
        self.false_negative_patterns: List[Dict] = []
    
    def record_detection(
        self,
        language: str = "unknown",
        framework: str = "unknown",
        vuln_type: str = "unknown",
        severity: str = "unknown",
        is_false_positive: bool = False,
        is_false_negative: bool = False
    ):
        """Record a detection with context"""
        self.language_bias[language] += 1
        self.framework_bias[framework] += 1
        self.vulnerability_type_bias[vuln_type] += 1
        self.severity_bias[severity] += 1
        
        if is_false_positive:
            self.false_positive_patterns.append({
                "language": language,
                "framework": framework,
                "vuln_type": vuln_type,
                "severity": severity
            })
        
        if is_false_negative:
            self.false_negative_patterns.append({
                "language": language,
                "framework": framework,
                "vuln_type": vuln_type,
                "severity": severity
            })
    
    def detect_bias(self) -> Dict:
        """Detect bias patterns"""
        biases = {}
        
        # Language bias
        total_lang = sum(self.language_bias.values())
        if total_lang > 0:
            lang_distribution = {
                lang: count / total_lang
                for lang, count in self.language_bias.items()
            }
            # Check if one language dominates (>70%)
            max_lang_ratio = max(lang_distribution.values()) if lang_distribution else 0
            if max_lang_ratio > 0.7:
                dominant_lang = max(lang_distribution, key=lang_distribution.get)
                biases["language_bias"] = {
                    "detected": True,
                    "dominant_language": dominant_lang,
                    "ratio": max_lang_ratio,
                    "recommendation": f"Test with more diverse languages. {dominant_lang} dominates with {max_lang_ratio:.1%}"
                }
            else:
                biases["language_bias"] = {"detected": False}
        
        # Framework bias
        total_framework = sum(self.framework_bias.values())
        if total_framework > 0:
            framework_distribution = {
                fw: count / total_framework
                for fw, count in self.framework_bias.items()
            }
            max_fw_ratio = max(framework_distribution.values()) if framework_distribution else 0
            if max_fw_ratio > 0.7:
                dominant_fw = max(framework_distribution, key=framework_distribution.get)
                biases["framework_bias"] = {
                    "detected": True,
                    "dominant_framework": dominant_fw,
                    "ratio": max_fw_ratio,
                    "recommendation": f"Test with more diverse frameworks. {dominant_fw} dominates with {max_fw_ratio:.1%}"
                }
            else:
                biases["framework_bias"] = {"detected": False}
        
        # False positive patterns
        if self.false_positive_patterns:
            fp_languages = [p["language"] for p in self.false_positive_patterns]
            fp_frameworks = [p["framework"] for p in self.false_positive_patterns]
            fp_types = [p["vuln_type"] for p in self.false_positive_patterns]
            
            lang_counts = Counter(fp_languages)
            fw_counts = Counter(fp_frameworks)
            type_counts = Counter(fp_types)
            
            biases["false_positive_patterns"] = {
                "common_languages": dict(lang_counts.most_common(3)),
                "common_frameworks": dict(fw_counts.most_common(3)),
                "common_types": dict(type_counts.most_common(3)),
                "total_false_positives": len(self.false_positive_patterns)
            }
        
        # False negative patterns
        if self.false_negative_patterns:
            fn_languages = [p["language"] for p in self.false_negative_patterns]
            fn_frameworks = [p["framework"] for p in self.false_negative_patterns]
            fn_types = [p["vuln_type"] for p in self.false_negative_patterns]
            
            lang_counts = Counter(fn_languages)
            fw_counts = Counter(fn_frameworks)
            type_counts = Counter(fn_types)
            
            biases["false_negative_patterns"] = {
                "common_languages": dict(lang_counts.most_common(3)),
                "common_frameworks": dict(fw_counts.most_common(3)),
                "common_types": dict(type_counts.most_common(3)),
                "total_false_negatives": len(self.false_negative_patterns)
            }
        
        return biases
    
    def get_metrics(self) -> Dict:
        """Get all bias metrics"""
        biases = self.detect_bias()
        
        return {
            "language_distribution": dict(self.language_bias),
            "framework_distribution": dict(self.framework_bias),
            "vulnerability_type_distribution": dict(self.vulnerability_type_bias),
            "severity_distribution": dict(self.severity_bias),
            "detected_biases": biases,
            "false_positive_count": len(self.false_positive_patterns),
            "false_negative_count": len(self.false_negative_patterns),
            "bias_score": self._calculate_bias_score(biases)
        }
    
    def _calculate_bias_score(self, biases: Dict) -> float:
        """Calculate overall bias score (lower is better, but we invert for consistency)"""
        score = 1.0
        
        # Penalize detected biases
        if biases.get("language_bias", {}).get("detected"):
            score -= 0.2
        if biases.get("framework_bias", {}).get("detected"):
            score -= 0.2
        
        # Penalize false positives/negatives
        if self.false_positive_patterns:
            score -= 0.1 * min(len(self.false_positive_patterns) / 10, 1.0)
        if self.false_negative_patterns:
            score -= 0.1 * min(len(self.false_negative_patterns) / 10, 1.0)
        
        return max(0.0, min(1.0, score))
    
    def reset(self):
        """Reset all metrics"""
        self.language_bias.clear()
        self.framework_bias.clear()
        self.vulnerability_type_bias.clear()
        self.severity_bias.clear()
        self.false_positive_patterns.clear()
        self.false_negative_patterns.clear()
        logger.info("Bias metrics reset")


