"""Quick test to identify issues"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    print("1. Testing imports...")
    from shared.config import get_config
    print("   [OK] Config import")
    
    from shared.llm.llm_client import LLMClient
    print("   [OK] LLMClient import")
    
    from holistic_security.input_validator import InputValidator
    print("   [OK] InputValidator import")
    
    from holistic_security.prompt_injection_defense import PromptInjectionDefense
    print("   [OK] PromptInjectionDefense import")
    
    print("\n2. Testing initialization...")
    config = get_config()
    print(f"   [OK] Config loaded: {type(config)}")
    
    llm_client = LLMClient(config)
    print(f"   [OK] LLMClient initialized: provider={llm_client.provider}")
    
    input_validator = InputValidator()
    print("   [OK] InputValidator initialized")
    
    prompt_defense = PromptInjectionDefense()
    print("   [OK] PromptInjectionDefense initialized")
    
    print("\n3. Testing codebase creation...")
    test_path = Path(__file__).parent / "test_codebases" / "intensive_legacy"
    test_path.mkdir(parents=True, exist_ok=True)
    print(f"   [OK] Test path created: {test_path}")
    
    test_file = test_path / "test.py"
    test_file.write_text("# Test file\nprint('test')")
    print(f"   [OK] Test file created")
    
    print("\n4. Testing simple LLM call...")
    response = llm_client.generate_text(
        prompt="Say 'test successful'",
        system_prompt="You are a helpful assistant.",
        temperature=0.1,
        max_tokens=100
    )
    print(f"   [OK] LLM response received: {len(response)} chars")
    print(f"   Response preview: {response[:100]}...")
    
    print("\n[SUCCESS] All checks passed!")
    
except Exception as e:
    import traceback
    print(f"\n[ERROR] {type(e).__name__}: {e}")
    print("\nTraceback:")
    traceback.print_exc()


