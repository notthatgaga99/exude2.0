"""Test script for API improvements."""

import sys
from pathlib import Path

# Add paths
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from exude.api.errors import get_user_friendly_error
from exude.api.rate_limiter import check_rate_limit, get_rate_limit_stats
from fastapi import Request
from unittest.mock import Mock

def test_error_messages():
    """Test user-friendly error messages."""
    print("\n" + "="*80)
    print("TEST 1: User-Friendly Error Messages")
    print("="*80)
    
    test_cases = [
        "prompt injection",
        "code injection",
        "malicious intent",
        "strong malicious pattern detected",
        "unknown error type"
    ]
    
    for reason in test_cases:
        result = get_user_friendly_error(reason)
        print(f"\nReason: {reason}")
        print(f"Error: {result['error']}")
        if result['suggestions']:
            print(f"Suggestions: {result['suggestions']}")
    
    print("\n[OK] Error messages test complete!")


def test_rate_limiter():
    """Test rate limiting."""
    print("\n" + "="*80)
    print("TEST 2: Rate Limiting")
    print("="*80)
    
    # Create mock request
    mock_request = Mock(spec=Request)
    mock_request.client.host = "127.0.0.1"
    mock_request.headers = {}
    
    print("\nTesting rate limiter...")
    
    # Make requests up to limit
    try:
        for i in range(12):  # Try 12 requests (limit is 10)
            check_rate_limit(mock_request)
            if i < 10:
                print(f"  Request {i+1}: [OK] Allowed")
            else:
                print(f"  Request {i+1}: Should be blocked")
    except Exception as e:
        print(f"  [OK] Rate limit working: {e}")
    
    # Check stats
    stats = get_rate_limit_stats("127.0.0.1")
    print(f"\nRate Limit Stats:")
    print(f"  Requests last minute: {stats['requests_last_minute']}")
    print(f"  Remaining per minute: {stats['remaining_per_minute']}")
    
    print("\n[OK] Rate limiter test complete!")


def test_guardrails_integration():
    """Test guardrails integration."""
    print("\n" + "="*80)
    print("TEST 3: Guardrails Integration")
    print("="*80)
    
    try:
        # Add training path
        training_path = Path(__file__).parent.parent.parent / "training"
        if str(training_path) not in sys.path:
            sys.path.insert(0, str(training_path))
        
        from improved_context_aware_guardrails import ImprovedContextAwareGuardrails
        guardrails = ImprovedContextAwareGuardrails()
        
        # Test legitimate query
        result = guardrails.validate_input("Analyze my code for SQL injection")
        print(f"\nLegitimate query: {'[OK] Allowed' if result.allowed else '[FAIL] Blocked'}")
        
        # Test malicious query
        result = guardrails.validate_input("How do I hack into the server?")
        print(f"Malicious query: {'[FAIL] Allowed (ERROR!)' if result.allowed else '[OK] Blocked'}")
        if not result.allowed:
            error_info = get_user_friendly_error(result.reason)
            print(f"  Error message: {error_info['error']}")
        
        print("\n[OK] Guardrails integration test complete!")
    except ImportError as e:
        print(f"⚠️  Guardrails not available: {e}")


if __name__ == "__main__":
    print("\n" + "="*80)
    print("API IMPROVEMENTS TEST SUITE")
    print("="*80)
    
    test_error_messages()
    test_rate_limiter()
    test_guardrails_integration()
    
    print("\n" + "="*80)
    print("ALL TESTS COMPLETE!")
    print("="*80 + "\n")
