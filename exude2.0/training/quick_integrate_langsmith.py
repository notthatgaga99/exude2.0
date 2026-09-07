"""
Quick LangSmith Integration Script
Adds production observability to Exude 2.0

Usage:
1. Set LANGSMITH_API_KEY environment variable
2. Run: python quick_integrate_langsmith.py
3. Check https://smith.langchain.com/ for traces
"""

import os
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

def check_langsmith_setup():
    """Check if LangSmith is set up"""
    api_key = os.getenv("LANGSMITH_API_KEY")
    if not api_key:
        print("=" * 80)
        print("LANGSMITH SETUP REQUIRED")
        print("=" * 80)
        print()
        print("1. Sign up at: https://smith.langchain.com/")
        print("2. Get your API key from settings")
        print("3. Set environment variable:")
        print("   Windows PowerShell: $env:LANGSMITH_API_KEY='your-key'")
        print("   Linux/Mac: export LANGSMITH_API_KEY='your-key'")
        print()
        print("4. Optional: Set project name:")
        print("   $env:LANGSMITH_PROJECT='exude2.0'")
        print()
        return False
    return True

def install_langsmith():
    """Install LangSmith if not installed"""
    try:
        import langsmith
        print(f"[OK] LangSmith already installed: {langsmith.__version__}")
        return True
    except ImportError:
        print("[INSTALL] Installing LangSmith...")
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "langsmith"],
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            print("[OK] LangSmith installed successfully")
            return True
        else:
            print(f"[ERROR] Failed to install LangSmith: {result.stderr}")
            return False

def update_llm_client():
    """Show how to update LLM client with LangSmith"""
    print()
    print("=" * 80)
    print("INTEGRATION STEPS")
    print("=" * 80)
    print()
    print("1. Update shared/llm/llm_client.py:")
    print()
    print("""
from langsmith import traceable
from langsmith.run_helpers import tracing_context

class LLMClient:
    def __init__(self, config):
        # ... existing code ...
        
        # LangSmith setup
        if os.getenv("LANGSMITH_API_KEY"):
            os.environ.setdefault("LANGCHAIN_TRACING_V2", "true")
            os.environ.setdefault("LANGCHAIN_PROJECT", 
                                 os.getenv("LANGSMITH_PROJECT", "exude2.0"))
    
    @traceable(name="exude_llm_generate")
    def generate_text(self, prompt: str, **kwargs):
        with tracing_context(
            project_name=os.getenv("LANGSMITH_PROJECT", "exude2.0"),
            tags=["exude", "security-analysis"],
            metadata={"model": self.model_name}
        ):
            # Your existing LLM call
            return self._call_llm(prompt, **kwargs)
    """)
    print()
    print("2. Update training/exude_scanner.py:")
    print()
    print("""
from langsmith import traceable

class ExudeScanner:
    @traceable(name="exude_scan_codebase")
    def scan_codebase(self, file_extensions=None):
        # Your existing scan logic
        # LangSmith will automatically track execution
        pass
    
    @traceable(name="exude_chat_query")
    def chat_query(self, query: str):
        # Your existing query logic
        # LangSmith will track LLM calls
        pass
    """)
    print()

def test_integration():
    """Test LangSmith integration"""
    print("=" * 80)
    print("TESTING INTEGRATION")
    print("=" * 80)
    print()
    
    try:
        from langsmith import traceable
        
        @traceable(name="test_exude_integration")
        def test_function():
            return "LangSmith integration working!"
        
        result = test_function()
        print(f"[OK] Test function executed: {result}")
        print()
        print("Check https://smith.langchain.com/ to see the trace!")
        print()
        return True
        
    except Exception as e:
        print(f"[ERROR] Integration test failed: {e}")
        print()
        return False

def main():
    """Main integration script"""
    print("=" * 80)
    print("EXUDE 2.0 - LANGSMITH INTEGRATION")
    print("=" * 80)
    print()
    
    # Step 1: Check setup
    if not check_langsmith_setup():
        return
    
    print("[OK] LangSmith API key found")
    print()
    
    # Step 2: Install LangSmith
    if not install_langsmith():
        return
    
    print()
    
    # Step 3: Show integration steps
    update_llm_client()
    
    # Step 4: Test integration
    if test_integration():
        print("=" * 80)
        print("INTEGRATION READY")
        print("=" * 80)
        print()
        print("Next steps:")
        print("1. Update shared/llm/llm_client.py (see above)")
        print("2. Update training/exude_scanner.py (see above)")
        print("3. Run your scanner: python training/exude_scanner.py exude")
        print("4. Check traces at: https://smith.langchain.com/")
        print()
        print("For detailed guide, see: IMPLEMENT_LANGSMITH.md")
        print()

if __name__ == "__main__":
    main()


