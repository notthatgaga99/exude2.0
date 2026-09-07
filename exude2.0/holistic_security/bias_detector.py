"""
Bias Detector
Detects bias in security analysis and provides recommendations
"""

from typing import Dict, List, Any
from collections import defaultdict, Counter
import logging

logger = logging.getLogger(__name__)

class BiasDetector:
    """Detects bias in security analysis"""
    
    def __init__(self):
        self.detection_history: List[Dict] = []
        self.pattern_analysis: Dict[str, Any] = {}
    
    def analyze_detection_patterns(self, detections: List[Dict]) -> Dict[str, Any]:
        """Analyze detection patterns for bias"""
        
        # Group by various dimensions
        by_language = defaultdict(list)
        by_framework = defaultdict(list)
        by_vulnerability_type = defaultdict(list)
        by_severity = defaultdict(list)
        
        for detection in detections:
            lang = detection.get("language", "unknown")
            framework = detection.get("framework", "unknown")
            vuln_type = detection.get("type", "unknown")
            severity = detection.get("severity", "unknown")
            
            by_language[lang].append(detection)
            by_framework[framework].append(detection)
            by_vulnerability_type[vuln_type].append(detection)
            by_severity[severity].append(detection)
        
        # Detect imbalances
        biases = {}
        
        # Language bias
        total = len(detections)
        if total > 0:
            lang_distribution = {
                lang: len(detections) / total
                for lang, detections in by_language.items()
            }
            max_ratio = max(lang_distribution.values()) if lang_distribution else 0
            if max_ratio > 0.7:  # More than 70% in one language
                dominant = max(lang_distribution, key=lang_distribution.get)
                biases["language_bias"] = {
                    "detected": True,
                    "dominant": dominant,
                    "ratio": max_ratio,
                    "recommendation": f"Test with more diverse codebases. {dominant} dominates with {max_ratio:.1%}"
                }
            else:
                biases["language_bias"] = {"detected": False}
        
        # Framework bias
        framework_distribution = {
            fw: len(detections) / total
            for fw, detections in by_framework.items()
        }
        max_fw_ratio = max(framework_distribution.values()) if framework_distribution else 0
        if max_fw_ratio > 0.7:
            dominant = max(framework_distribution, key=framework_distribution.get)
            biases["framework_bias"] = {
                "detected": True,
                "dominant": dominant,
                "ratio": max_fw_ratio,
                "recommendation": f"Expand framework coverage. {dominant} dominates with {max_fw_ratio:.1%}"
            }
        else:
            biases["framework_bias"] = {"detected": False}
        
        # Vulnerability type distribution
        vuln_distribution = {
            vuln: len(detections) / total
            for vuln, detections in by_vulnerability_type.items()
        }
        biases["vulnerability_type_distribution"] = vuln_distribution
        
        return {
            "biases_detected": biases,
            "distribution": {
                "languages": {lang: len(detections) for lang, detections in by_language.items()},
                "frameworks": {fw: len(detections) for fw, detections in by_framework.items()},
                "vulnerability_types": {
                    vuln: len(detections)
                    for vuln, detections in by_vulnerability_type.items()
                },
                "severities": {
                    sev: len(detections)
                    for sev, detections in by_severity.items()
                }
            }
        }
    
    def detect_false_positive_patterns(
        self,
        detections: List[Dict],
        ground_truth: List[Dict]
    ) -> Dict[str, Any]:
        """Detect patterns in false positives"""
        
        # Create sets for comparison
        detected_ids = {d.get("id", str(i)) for i, d in enumerate(detections)}
        actual_ids = {d.get("id", str(i)) for i, d in enumerate(ground_truth)}
        
        false_positives = detected_ids - actual_ids
        false_negatives = actual_ids - detected_ids
        
        # Analyze false positive patterns
        fp_patterns = []
        for i, detection in enumerate(detections):
            if str(i) in false_positives or detection.get("id") in false_positives:
                fp_patterns.append({
                    "type": detection.get("type", "unknown"),
                    "language": detection.get("language", "unknown"),
                    "framework": detection.get("framework", "unknown"),
                    "pattern": str(detection.get("code_snippet", ""))[:100]
                })
        
        # Find common patterns
        if fp_patterns:
            type_counts = Counter(p["type"] for p in fp_patterns)
            lang_counts = Counter(p["language"] for p in fp_patterns)
            
            return {
                "false_positive_count": len(false_positives),
                "false_negative_count": len(false_negatives),
                "false_positive_patterns": {
                    "common_types": dict(type_counts.most_common(5)),
                    "common_languages": dict(lang_counts.most_common(5))
                },
                "recommendations": self._generate_bias_recommendations(fp_patterns)
            }
        else:
            return {
                "false_positive_count": len(false_positives),
                "false_negative_count": len(false_negatives),
                "false_positive_patterns": {},
                "recommendations": ["No significant false positive patterns detected"]
            }
    
    def _generate_bias_recommendations(self, fp_patterns: List[Dict]) -> List[str]:
        """Generate recommendations to reduce bias"""
        recommendations = []
        
        if not fp_patterns:
            return ["No bias patterns detected"]
        
        # Analyze patterns
        type_counts = Counter(p["type"] for p in fp_patterns)
        lang_counts = Counter(p["language"] for p in fp_patterns)
        
        # Type-specific recommendations
        if type_counts:
            most_common_type, count = type_counts.most_common(1)[0]
            recommendations.append(
                f"High false positives for {most_common_type} ({count} cases). "
                "Review detection patterns for this vulnerability type."
            )
        
        # Language-specific recommendations
        if lang_counts:
            most_common_lang, count = lang_counts.most_common(1)[0]
            recommendations.append(
                f"High false positives for {most_common_lang} ({count} cases). "
                "Improve language-specific analysis patterns."
            )
        
        return recommendations


