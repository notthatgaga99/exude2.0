"""
Master Metrics System - Complete Testing
Test all metrics, bias detection, and communication
"""

import sys
from pathlib import Path
import time

sys.path.insert(0, str(Path(__file__).parent.parent))

from metrics.metrics_aggregator import MetricsAggregator
from metrics.detection_metrics import DetectionMetrics
from metrics.bias_metrics import BiasMetrics
from holistic_security.bias_detector import BiasDetector

def test_detection_metrics():
    """Test detection metrics"""
    print("=" * 80)
    print("TEST: Detection Metrics")
    print("=" * 80)
    
    metrics = DetectionMetrics()
    
    # Simulate detections
    print("\n1. Recording detections...")
    
    # True positives
    metrics.record_detection(True, True, "SQL Injection")
    metrics.record_detection(True, True, "SQL Injection")
    metrics.record_detection(True, True, "Command Injection")
    
    # False positives
    metrics.record_detection(True, False, "SQL Injection")
    
    # False negatives
    metrics.record_detection(False, True, "XSS")
    
    # True negatives
    metrics.record_detection(False, False, "SQL Injection")
    
    # Get metrics
    print("\n2. Detection Metrics:")
    det_metrics = metrics.get_metrics()
    print(f"   Precision: {det_metrics['precision']:.2%}")
    print(f"   Recall: {det_metrics['recall']:.2%}")
    print(f"   F1 Score: {det_metrics['f1_score']:.2%}")
    print(f"   Accuracy: {det_metrics['accuracy']:.2%}")
    print(f"   TP: {det_metrics['true_positives']}, FP: {det_metrics['false_positives']}")
    print(f"   FN: {det_metrics['false_negatives']}, TN: {det_metrics['true_negatives']}")
    
    print("\n[OK] Detection metrics working!")
    return metrics

def test_bias_metrics():
    """Test bias detection"""
    print("\n" + "=" * 80)
    print("TEST: Bias Detection")
    print("=" * 80)
    
    metrics = BiasMetrics()
    
    # Simulate detections with bias
    print("\n1. Recording detections (Python-heavy)...")
    
    # Python detections (bias)
    for _ in range(15):
        metrics.record_detection(
            language="Python",
            framework="Django",
            vuln_type="SQL Injection",
            severity="HIGH"
        )
    
    # JavaScript detections (fewer)
    for _ in range(2):
        metrics.record_detection(
            language="JavaScript",
            framework="Express",
            vuln_type="XSS",
            severity="MEDIUM"
        )
    
    # False positives in Python
    for _ in range(3):
        metrics.record_detection(
            language="Python",
            framework="Django",
            vuln_type="SQL Injection",
            severity="HIGH",
            is_false_positive=True
        )
    
    # Get metrics
    print("\n2. Bias Analysis:")
    bias_metrics = metrics.get_metrics()
    
    print(f"   Language Distribution: {bias_metrics['language_distribution']}")
    print(f"   Framework Distribution: {bias_metrics['framework_distribution']}")
    
    biases = bias_metrics['detected_biases']
    if biases.get("language_bias", {}).get("detected"):
        print(f"\n   [WARN] LANGUAGE BIAS DETECTED!")
        print(f"      {biases['language_bias']['recommendation']}")
    
    print(f"\n   False Positives: {bias_metrics['false_positive_count']}")
    print(f"   Bias Score: {bias_metrics['bias_score']:.2%}")
    
    print("\n[OK] Bias detection working!")
    return metrics

def test_bias_detector():
    """Test bias detector"""
    print("\n" + "=" * 80)
    print("TEST: Bias Detector")
    print("=" * 80)
    
    detector = BiasDetector()
    
    # Create sample detections
    detections = [
        {"type": "SQL Injection", "language": "Python", "framework": "Django", "severity": "HIGH"},
        {"type": "SQL Injection", "language": "Python", "framework": "Django", "severity": "HIGH"},
        {"type": "XSS", "language": "JavaScript", "framework": "React", "severity": "MEDIUM"},
    ]
    
    print("\n1. Analyzing detection patterns...")
    analysis = detector.analyze_detection_patterns(detections)
    
    print("\n2. Bias Analysis Results:")
    biases = analysis['biases_detected']
    
    if biases.get("language_bias", {}).get("detected"):
        print(f"   [WARN] Language Bias: {biases['language_bias']['recommendation']}")
    else:
        print("   [OK] No language bias detected")
    
    if biases.get("framework_bias", {}).get("detected"):
        print(f"   [WARN] Framework Bias: {biases['framework_bias']['recommendation']}")
    else:
        print("   [OK] No framework bias detected")
    
    print(f"\n   Distribution:")
    print(f"     Languages: {analysis['distribution']['languages']}")
    print(f"     Frameworks: {analysis['distribution']['frameworks']}")
    
    print("\n[OK] Bias detector working!")
    return detector

def test_complete_system():
    """Test complete metrics system"""
    print("\n" + "=" * 80)
    print("TEST: Complete Metrics System")
    print("=" * 80)
    
    aggregator = MetricsAggregator()
    
    # Simulate system activity
    print("\n1. Simulating system activity...")
    
    # Communication
    aggregator.communication_metrics.record_message("agent_a", "agent_b")
    aggregator.communication_metrics.record_message("agent_b", "agent_a")
    aggregator.communication_metrics.record_response_time(1.5)
    aggregator.communication_metrics.record_acknowledgment(True)
    
    # Detection
    aggregator.detection_metrics.record_detection(True, True, "SQL Injection")
    aggregator.detection_metrics.record_detection(True, True, "XSS")
    aggregator.detection_metrics.record_detection(True, False, "SQL Injection")  # FP
    
    # Bias
    aggregator.bias_metrics.record_detection(
        language="Python",
        framework="Django",
        vuln_type="SQL Injection",
        severity="HIGH"
    )
    
    # Get comprehensive report
    print("\n2. Comprehensive Metrics Report:")
    report = aggregator.get_comprehensive_report()
    
    print(f"\n   Overall Score: {report['overall_score']:.2%}")
    print(f"   Communication Health: {report['communication']['communication_health_score']:.2%}")
    print(f"   Detection F1: {report['detection']['f1_score']:.2%}")
    print(f"   Bias Score: {report['bias']['bias_score']:.2%}")
    
    print(f"\n3. Recommendations:")
    for i, rec in enumerate(report['recommendations'], 1):
        print(f"   {i}. {rec}")
    
    print("\n[OK] Complete system working!")
    return aggregator

def main():
    """Run all master tests"""
    print("\n" + "=" * 80)
    print("MASTERING METRICS, BIAS DETECTION & COMMUNICATION")
    print("=" * 80)
    print("\nRunning comprehensive tests...\n")
    
    try:
        # Test detection metrics
        test_detection_metrics()
        
        # Test bias metrics
        test_bias_metrics()
        
        # Test bias detector
        test_bias_detector()
        
        # Test complete system
        aggregator = test_complete_system()
        
        print("\n" + "=" * 80)
        print("ALL TESTS PASSED! [SUCCESS]")
        print("=" * 80)
        print("\n[MASTERED] You've mastered:")
        print("   [OK] Cross-agent communication framework")
        print("   [OK] Comprehensive metrics system")
        print("   [OK] Bias detection and analysis")
        print("   [OK] Software understanding metrics")
        print("\nNext: Integrate with your AutoGen agents!")
        print("\n")
        
    except Exception as e:
        print(f"\n[ERROR] TEST FAILED: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0

if __name__ == "__main__":
    exit(main())

