"""
Quick setup script for Advanced AutoGen Security System
Checks dependencies and provides setup instructions
"""

import sys
import subprocess
import os

def check_package(package_name, import_name=None):
    """Check if a package is installed"""
    if import_name is None:
        import_name = package_name
    
    try:
        __import__(import_name)
        return True
    except ImportError:
        return False

def install_package(package_name):
    """Install a package using pip"""
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", package_name])
        return True
    except subprocess.CalledProcessError:
        return False

def main():
    print("=" * 70)
    print("ADVANCED AUTOGEN SECURITY SYSTEM - SETUP CHECK")
    print("=" * 70)
    print()
    
    # Check required packages
    required_packages = [
        ("pyautogen", "autogen"),
        ("httpx", "httpx"),
        ("pyyaml", "yaml"),
        ("python-dotenv", "dotenv"),
        ("pydantic-settings", "pydantic_settings"),
    ]
    
    missing_packages = []
    
    print("Checking dependencies...")
    print("-" * 70)
    
    for package_name, import_name in required_packages:
        if check_package(package_name, import_name):
            print(f"✅ {package_name} is installed")
        else:
            print(f"❌ {package_name} is NOT installed")
            missing_packages.append(package_name)
    
    print()
    
    # Install missing packages
    if missing_packages:
        print("=" * 70)
        print("INSTALLING MISSING PACKAGES")
        print("=" * 70)
        print()
        
        for package in missing_packages:
            print(f"Installing {package}...")
            if install_package(package):
                print(f"✅ {package} installed successfully")
            else:
                print(f"❌ Failed to install {package}")
                print(f"   Try manually: pip install {package}")
            print()
    
    # Check config file
    print("=" * 70)
    print("CONFIGURATION CHECK")
    print("=" * 70)
    print()
    
    config_path = "shared/config/config.yaml"
    if os.path.exists(config_path):
        print(f"✅ Config file found: {config_path}")
        
        # Check if ELI credentials are set
        try:
            import yaml
            with open(config_path, 'r') as f:
                config = yaml.safe_load(f)
            
            eli_config = config.get('eli', {})
            if eli_config.get('api_key') or eli_config.get('client_id'):
                print("✅ ELI API credentials are configured")
            else:
                print("⚠️  ELI API credentials not found in config")
                print("   Add your credentials to shared/config/config.yaml")
        except Exception as e:
            print(f"⚠️  Could not read config file: {e}")
    else:
        print(f"❌ Config file not found: {config_path}")
        print("   Create the file with your ELI API credentials")
    
    print()
    
    # Final status
    print("=" * 70)
    print("SETUP STATUS")
    print("=" * 70)
    print()
    
    if not missing_packages:
        print("✅ All dependencies are installed!")
    else:
        print(f"⚠️  {len(missing_packages)} package(s) need to be installed")
        print("   Run: pip install " + " ".join(missing_packages))
    
    print()
    print("Next steps:")
    print("1. Ensure ELI API credentials are in shared/config/config.yaml")
    print("2. Run: python test_advanced_comprehensive.py")
    print("3. Check test_results.txt for results")
    print()
    print("For learning roadmap, see: LEARNING_ROADMAP.md")
    print("For setup details, see: SETUP_GUIDE.md")

if __name__ == "__main__":
    main()




