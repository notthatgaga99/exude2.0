"""
Install all required dependencies for Agent Framework POC
"""

import subprocess
import sys

def install_package(package):
    """Install a package using pip"""
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", package, "--quiet"])
        return True
    except subprocess.CalledProcessError:
        return False

print("=" * 70)
print("Installing All Required Dependencies")
print("=" * 70)
print()

# Core dependencies
core_packages = [
    "langchain>=0.1.0",
    "langchain-community>=0.0.20",
    "langchain-core>=0.1.0",
    "httpx>=0.25.0",
    "pyyaml>=6.0",
]

# Exude2.0 dependencies
exude_packages = [
    "networkx==3.2.1",
    "pyvis==0.3.2",
    "aiofiles==23.2.1",
    "packaging>=23.0",
    "requests>=2.31.0",
]

print("1. Installing core dependencies...")
for package in core_packages:
    print(f"   Installing {package}...", end=" ")
    if install_package(package):
        print("✅")
    else:
        print("❌ FAILED")

print()
print("2. Installing Exude2.0 dependencies...")
for package in exude_packages:
    print(f"   Installing {package}...", end=" ")
    if install_package(package):
        print("✅")
    else:
        print("❌ FAILED")

print()
print("=" * 70)
print("Installation complete!")
print("=" * 70)
print()
print("Verifying installation...")
print()

# Verify
import importlib.util

required = {
    'yaml': 'pyyaml',
    'httpx': 'httpx',
    'langchain_community': 'langchain-community',
    'langchain_core': 'langchain-core',
    'networkx': 'networkx',
    'requests': 'requests',
}

all_ok = True
for module, package in required.items():
    try:
        spec = importlib.util.find_spec(module)
        if spec:
            __import__(module)
            print(f"✅ {package}")
        else:
            print(f"❌ {package} - NOT FOUND")
            all_ok = False
    except Exception as e:
        print(f"❌ {package} - ERROR: {e}")
        all_ok = False

print()
if all_ok:
    print("🎉 All dependencies installed successfully!")
    print()
    print("Next: Run 'python verify_all_dependencies.py' to verify everything")
else:
    print("⚠️  Some dependencies failed to install")
    print("Please install manually: pip install <package-name>")







