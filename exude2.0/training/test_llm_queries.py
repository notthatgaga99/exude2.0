#!/usr/bin/env python
"""
Test LLM queries - writes all output to test_llm_output.txt
"""
import sys
import json
import time
from pathlib import Path
from datetime import datetime

# Setup
base = Path(__file__).parent.parent
sys.path.insert(0, str(base))

output_file = Path(__file__).parent / "test_llm_output.txt"
output_file.write_text("", encoding='utf-8')

def write(msg):
    with open(output_file, 'a', encoding='utf-8') as f:
        f.write(msg + "\n")
        f.flush()

write("=" * 70)
write("LLM QUERY TEST")
write(f"Time: {datetime.now()}")
write("=" * 70)
write("")

try:
    write("Step 1: Loading query test suite...")
    from training.query_test_suite import QueryTestSuite
    suite = QueryTestSuite()
    write(f"✅ Loaded {len(suite.query_cases)} test cases")
    write("")
    
    write("Step 2: Checking system availability...")
    system = None
    try:
        from holistic_security.enhanced_autogen_system import EnhancedAutoGenSecuritySystem
        write("  Attempting to initialize system...")
        system = EnhancedAutoGenSecuritySystem()
        write("  ✅ System initialized")
    except ImportError as e:
        write(f"  ⚠️  Import error: {e}")
        write("  AutoGen may not be installed")
    except Exception as e:
        write(f"  ⚠️  Error: {e}")
    write("")
    
    if system:
        write("Step 3: Running test queries...")
        write("")
        
        # Run first 3 queries
        for i, qc in enumerate(suite.query_cases[:3], 1):
            write(f"Query {i}: {qc.query_id} ({qc.query_type})")
            write(f"  Query: {qc.query[:60]}...")
            
            try:
                start = time.time()
                result = suite.run_query_test(qc, system)
                elapsed = time.time() - start
                
                write(f"  Status: {result.status}")
                write(f"  Time: {elapsed:.2f}s")
                write(f"  Response: {len(result.response)} chars")
                write(f"  Findings: {result.findings_count}")
                write("")
            except Exception as e:
                write(f"  ❌ Error: {e}")
                write("")
    else:
        write("⚠️  System not available - cannot run LLM queries")
        write("   Install AutoGen: pip install pyautogen")
        write("   Configure ELI API in shared/config/config.yaml")
    
    write("=" * 70)
    write("TEST COMPLETE")
    write("=" * 70)
    
except Exception as e:
    write("")
    write("=" * 70)
    write("ERROR")
    write("=" * 70)
    write(f"Error: {e}")
    import traceback
    write(traceback.format_exc())

print(f"Test complete! Check: {output_file}")


