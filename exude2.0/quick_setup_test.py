"""Quick setup test - prints to console and file"""

import sys
import os

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

results = []

def check(name, test_func):
    """Run a test and record result"""
    try:
        result = test_func()
        results.append(f"✅ {name}: {result}")
        return True
    except Exception as e:
        results.append(f"❌ {name}: {str(e)}")
        return False

# Test 1: Python version
check("Python Version", lambda: sys.version.split()[0])

# Test 2: AutoGen
check("AutoGen", lambda: "OK" if __import__("autogen") else "NOT FOUND")

# Test 3: httpx
check("httpx", lambda: "OK" if __import__("httpx") else "NOT FOUND")

# Test 4: yaml
check("PyYAML", lambda: "OK" if __import__("yaml") else "NOT FOUND")

# Test 5: Our modules
check("SharedContextMemory", lambda: "OK" if __import__("holistic_security.advanced_autogen_security_system") else "NOT FOUND")

# Test 6: Config file
check("Config File", lambda: "EXISTS" if os.path.exists("shared/config/config.yaml") else "NOT FOUND")

# Print results
print("\n" + "=" * 70)
print("SETUP CHECK RESULTS")
print("=" * 70)
for result in results:
    print(result)
print("=" * 70)

# Write to file
with open("setup_status.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(results))

print("\nResults also saved to: setup_status.txt")




