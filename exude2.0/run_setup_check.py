"""Simple setup check that writes to file"""

import sys
import os

# Redirect output to file
output_file = open("setup_check_results.txt", "w", encoding="utf-8")

def log(msg):
    print(msg)
    output_file.write(msg + "\n")
    output_file.flush()

log("=" * 70)
log("SETUP CHECK FOR ADVANCED AUTOGEN SECURITY SYSTEM")
log("=" * 70)
log("")

# Check Python version
log(f"Python version: {sys.version}")
log("")

# Check required packages
log("Checking required packages...")
log("-" * 70)

packages = [
    ("autogen", "AutoGen"),
    ("httpx", "httpx"),
    ("yaml", "PyYAML"),
    ("dotenv", "python-dotenv"),
]

all_ok = True

for module_name, package_name in packages:
    try:
        __import__(module_name)
        log(f"✅ {package_name} is installed")
    except ImportError:
        log(f"❌ {package_name} is NOT installed")
        log(f"   Install with: pip install {package_name.lower()}")
        all_ok = False

log("")

# Check our modules
log("Checking our modules...")
log("-" * 70)

try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from holistic_security.advanced_autogen_security_system import (
        SharedContextMemory,
        SecurityFinding,
        AdvancedRAGRouter
    )
    log("✅ Advanced AutoGen Security System modules can be imported")
    log("   - SharedContextMemory")
    log("   - SecurityFinding")
    log("   - AdvancedRAGRouter")
except ImportError as e:
    log(f"❌ Cannot import our modules: {e}")
    all_ok = False

log("")

# Check config
log("Checking configuration...")
log("-" * 70)

config_path = "shared/config/config.yaml"
if os.path.exists(config_path):
    log(f"✅ Config file exists: {config_path}")
    
    try:
        import yaml
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
        
        eli_config = config.get('eli', {})
        if eli_config.get('api_key') or eli_config.get('client_id'):
            log("✅ ELI API credentials found in config")
        else:
            log("⚠️  ELI API credentials not found")
            log("   Add credentials to shared/config/config.yaml")
    except Exception as e:
        log(f"⚠️  Could not read config: {e}")
else:
    log(f"❌ Config file not found: {config_path}")

log("")

# Summary
log("=" * 70)
log("SUMMARY")
log("=" * 70)

if all_ok:
    log("✅ All core dependencies are available!")
    log("   System is ready to use (if ELI credentials are configured)")
else:
    log("⚠️  Some dependencies are missing")
    log("   Install missing packages and try again")

log("")
log("Next steps:")
log("1. Install missing packages if any")
log("2. Configure ELI API credentials in shared/config/config.yaml")
log("3. Run: python test_advanced_comprehensive.py")
log("4. Check test_results.txt for results")

output_file.close()

print("\n✅ Setup check complete! Results written to: setup_check_results.txt")
print("   Review the file for detailed status.")




