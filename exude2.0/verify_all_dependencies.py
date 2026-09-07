"""
Comprehensive dependency verification script
Checks all required libraries for Agent Framework POC
"""

import sys
import importlib.util
from pathlib import Path

# Add current directory to path
sys.path.insert(0, str(Path(__file__).parent))

print("=" * 70)
print("Agent Framework POC - Dependency Verification")
print("=" * 70)
print()

# Required dependencies
required_packages = {
    # Core dependencies
    'yaml': 'pyyaml',
    'httpx': 'httpx',
    'langchain_community': 'langchain-community',
    'langchain_core': 'langchain-core',
    'langchain': 'langchain',
    
    # Exude2.0 dependencies
    'networkx': 'networkx',
    'requests': 'requests',
    'packaging': 'packaging',
    
    # Optional but recommended
    'numpy': 'numpy',
    'pandas': 'pandas',
}

# Exude2.0 component imports to test
exude_components = [
    ('shared.config', 'shared.config'),
    ('shared.llm.llm_client', 'shared.llm.llm_client'),
    ('exude.ast_parser.ast_parser', 'exude.ast_parser.ast_parser'),
    ('holistic_security.data_flow_analyzer', 'holistic_security.data_flow_analyzer'),
    ('holistic_security.exploitability_grader', 'holistic_security.exploitability_grader'),
    ('exude.dependency_resolver.dependency_resolver', 'exude.dependency_resolver.dependency_resolver'),
]

results = {
    'installed': [],
    'missing': [],
    'errors': []
}

print("1. Checking Core Dependencies...")
print("-" * 70)

for module_name, package_name in required_packages.items():
    try:
        spec = importlib.util.find_spec(module_name)
        if spec is not None:
            # Try to actually import it
            __import__(module_name)
            results['installed'].append((package_name, module_name))
            print(f"✅ {package_name:30s} ({module_name})")
        else:
            results['missing'].append((package_name, module_name))
            print(f"❌ {package_name:30s} ({module_name}) - NOT INSTALLED")
    except ImportError as e:
        results['missing'].append((package_name, module_name))
        print(f"❌ {package_name:30s} ({module_name}) - IMPORT ERROR: {e}")
    except Exception as e:
        results['errors'].append((package_name, module_name, str(e)))
        print(f"⚠️  {package_name:30s} ({module_name}) - ERROR: {e}")

print()
print("2. Checking Exude2.0 Components...")
print("-" * 70)

for display_name, import_path in exude_components:
    try:
        __import__(import_path)
        print(f"✅ {display_name}")
    except ImportError as e:
        print(f"❌ {display_name} - {e}")
        results['errors'].append((display_name, import_path, str(e)))
    except Exception as e:
        print(f"⚠️  {display_name} - {e}")
        results['errors'].append((display_name, import_path, str(e)))

print()
print("3. Testing Agent Framework POC Import...")
print("-" * 70)

try:
    from holistic_security.agent_framework_poc import (
        ExudeAgentFrameworkPOC,
        SecurityAgent,
        AgentTool,
        AgentWorkflow
    )
    print("✅ Agent Framework POC - All imports successful")
    
    # Try to initialize
    try:
        poc = ExudeAgentFrameworkPOC()
        print(f"✅ Agent Framework POC - Initialization successful")
        print(f"   - Agents created: {len(poc.agents)}")
        print(f"   - Agent names: {[a.name for a in poc.agents]}")
    except Exception as e:
        print(f"⚠️  Agent Framework POC - Initialization failed: {e}")
        results['errors'].append(('ExudeAgentFrameworkPOC', 'initialization', str(e)))
        
except ImportError as e:
    print(f"❌ Agent Framework POC - Import failed: {e}")
    results['errors'].append(('Agent Framework POC', 'import', str(e)))
except Exception as e:
    print(f"⚠️  Agent Framework POC - Error: {e}")
    results['errors'].append(('Agent Framework POC', 'general', str(e)))

print()
print("=" * 70)
print("Summary")
print("=" * 70)
print(f"✅ Installed: {len(results['installed'])}/{len(required_packages)}")
print(f"❌ Missing: {len(results['missing'])}")
print(f"⚠️  Errors: {len(results['errors'])}")
print()

if results['missing']:
    print("Missing Packages (install with pip):")
    for package_name, module_name in results['missing']:
        print(f"  pip install {package_name}")
    print()

if results['errors']:
    print("Errors Found:")
    for item in results['errors']:
        if len(item) == 3:
            print(f"  - {item[0]}: {item[2]}")
        else:
            print(f"  - {item}")
    print()

if not results['missing'] and not results['errors']:
    print("🎉 All dependencies are installed and working!")
    print()
    print("Next steps:")
    print("  1. Run: python quick_test_poc.py")
    print("  2. Run: python test_agent_framework_poc.py")
    print("  3. Test with codebase: python test_agent_framework_poc.py ./exude")
    sys.exit(0)
else:
    print("⚠️  Some dependencies are missing or have errors.")
    print("Please install missing packages and fix errors before testing.")
    sys.exit(1)







