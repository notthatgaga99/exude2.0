"""Quick dependency check - simple and reliable"""

import sys

print("Checking dependencies...")
print("=" * 50)

checks = [
    ('yaml', 'pyyaml'),
    ('httpx', 'httpx'),
    ('langchain_community', 'langchain-community'),
    ('langchain_core', 'langchain-core'),
    ('langchain', 'langchain'),
    ('networkx', 'networkx'),
    ('requests', 'requests'),
]

missing = []
installed = []

for module_name, package_name in checks:
    try:
        __import__(module_name)
        installed.append(package_name)
        print(f"✅ {package_name}")
    except ImportError:
        missing.append(package_name)
        print(f"❌ {package_name} - MISSING")

print("=" * 50)
print(f"\nInstalled: {len(installed)}/{len(checks)}")
print(f"Missing: {len(missing)}")

if missing:
    print(f"\n⚠️  Missing packages. Install with:")
    print(f"pip install {' '.join(missing)}")
    sys.exit(1)
else:
    print("\n✅ All dependencies installed!")
    sys.exit(0)







