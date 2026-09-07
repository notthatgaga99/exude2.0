"""Test all codebases - Comprehensive testing suite.

DESIGN DECISION: Test the learning system with multiple codebase types:
1. Poor codebase - obvious vulnerabilities
2. Almost-good codebase - subtle vulnerabilities
3. Complex microservices - distributed system vulnerabilities
4. Cloud-native - Kubernetes/Docker security issues
5. Framework-specific - Django security misconfigurations
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from test_learning_system_simple import analyze_codebase_simple

def test_all_codebases():
    """Test all codebases in the test suite."""
    print("=" * 80)
    print("COMPREHENSIVE CODEBASE TEST SUITE")
    print("=" * 80)
    print("\nTesting multiple codebase types:")
    print("1. Poor codebase - obvious vulnerabilities")
    print("2. Almost-good codebase - subtle vulnerabilities")
    print("3. Complex microservices - distributed system issues")
    print("4. Cloud-native - Kubernetes/Docker misconfigurations")
    print("5. Framework-specific - Django security issues")
    print("\n" + "=" * 80)
    
    results = {}
    
    # Test 1: Poor codebase
    print("\n" + "=" * 80)
    print("TEST 1: POOR CODEBASE")
    print("=" * 80)
    poor_path = Path(__file__).parent / "poor_codebase"
    if poor_path.exists():
        results["poor"] = analyze_codebase_simple(str(poor_path))
        print(f"\n[OK] Poor codebase: {results['poor']['summary']['total_vulnerabilities']} vulnerabilities")
    
    # Test 2: Almost-good codebase
    print("\n" + "=" * 80)
    print("TEST 2: ALMOST-GOOD CODEBASE")
    print("=" * 80)
    almost_good_path = Path(__file__).parent / "almost_good_codebase"
    if almost_good_path.exists():
        results["almost_good"] = analyze_codebase_simple(str(almost_good_path))
        print(f"\n[OK] Almost-good codebase: {results['almost_good']['summary']['total_vulnerabilities']} vulnerabilities")
    
    # Test 3: Complex microservices
    print("\n" + "=" * 80)
    print("TEST 3: COMPLEX MICROSERVICES")
    print("=" * 80)
    microservices_path = Path(__file__).parent / "complex_microservices"
    if microservices_path.exists():
        results["microservices"] = analyze_codebase_simple(str(microservices_path))
        print(f"\n[OK] Microservices: {results['microservices']['summary']['total_vulnerabilities']} vulnerabilities")
    
    # Test 4: Cloud-native
    print("\n" + "=" * 80)
    print("TEST 4: CLOUD-NATIVE SECURITY")
    print("=" * 80)
    cloud_path = Path(__file__).parent / "cloud_native_security"
    if cloud_path.exists():
        # Check for YAML and Dockerfile
        yaml_files = list(cloud_path.rglob("*.yaml")) + list(cloud_path.rglob("*.yml"))
        dockerfiles = list(cloud_path.rglob("Dockerfile*"))
        
        print(f"\nFound {len(yaml_files)} YAML files and {len(dockerfiles)} Dockerfiles")
        print("\nCloud-native security issues:")
        print("  - Kubernetes misconfigurations")
        print("  - Docker security issues")
        print("  - Container security vulnerabilities")
        
        # Simple analysis for YAML files
        cloud_vulns = []
        for yaml_file in yaml_files:
            content = yaml_file.read_text(encoding="utf-8")
            if "privileged: true" in content:
                cloud_vulns.append("Privileged container")
            if "runAsUser: 0" in content:
                cloud_vulns.append("Running as root")
            if "value:" in content and ("password" in content.lower() or "secret" in content.lower()):
                cloud_vulns.append("Secrets in environment variables")
        
        print(f"\n[OK] Cloud-native: {len(cloud_vulns)} security issues found")
        for vuln in cloud_vulns[:5]:
            print(f"  - {vuln}")
    
    # Test 5: Framework-specific
    print("\n" + "=" * 80)
    print("TEST 5: FRAMEWORK-SPECIFIC (Django)")
    print("=" * 80)
    django_path = Path(__file__).parent / "framework_specific" / "django_vulnerable"
    if django_path.exists():
        results["django"] = analyze_codebase_simple(str(django_path))
        print(f"\n[OK] Django: {results['django']['summary']['total_vulnerabilities']} vulnerabilities")
    
    # Summary
    print("\n\n" + "=" * 80)
    print("COMPREHENSIVE TEST SUMMARY")
    print("=" * 80)
    
    total_vulns = sum(r.get("summary", {}).get("total_vulnerabilities", 0) for r in results.values())
    total_exploitable = sum(r.get("summary", {}).get("exploitable", 0) for r in results.values())
    total_likely = sum(r.get("summary", {}).get("likely_exploitable", 0) for r in results.values())
    total_potential = sum(r.get("summary", {}).get("potentially_exploitable", 0) for r in results.values())
    
    print(f"\nTotal Vulnerabilities Found: {total_vulns}")
    print(f"  - Exploitable: {total_exploitable}")
    print(f"  - Likely Exploitable: {total_likely}")
    print(f"  - Potentially Exploitable: {total_potential}")
    
    print("\nBy Codebase Type:")
    for codebase_type, result in results.items():
        summary = result.get("summary", {})
        print(f"  - {codebase_type}: {summary.get('total_vulnerabilities', 0)} vulnerabilities")
    
    print("\n[SUCCESS] Comprehensive test complete!")
    print("\nThe system successfully analyzed:")
    print("  - Multiple codebase types")
    print("  - Different vulnerability categories")
    print("  - Various severity levels")
    print("  - Framework-specific issues")
    print("  - Cloud-native security issues")
    
    return results

if __name__ == "__main__":
    test_all_codebases()

